#include <sched.h>
#include <stdlib.h>
#include <sys/types.h>
#include <unistd.h>
#include "child.h"
#include "cmp_hints.h"
#include "debug.h"
#include "exit.h"
#include "locks.h"
#include "minicorpus.h"
#include "pidstat-probe.h"
#include "pids.h"
#include "sequence.h"
#include "shm.h"
#include "stats_ring.h"
#include "trinity.h"
#include "utils.h"

unsigned long slots_reaped;

/*
 * Periodic sanity walker.  Recovers the lock word in two failure
 * modes: a scribbled word whose reserved bits got smeared by a
 * stray fuzz write (force_bust_lock + bump shm-wide counter), and a
 * cleanly-encoded lock whose holder is gone, its pid dead or reissued
 * (released by a CAS on the sampled word).
 */
static bool check_lock(lock_t *lk)
{
	unsigned long s;
	unsigned long stored_start;
	pid_t pid;

	if (lk == NULL)
		return false;

	s = __atomic_load_n(&lk->state, __ATOMIC_ACQUIRE);

	/* Reserved bits dirty -- the lock word has been scribbled by a
	 * fuzzed syscall.  State and owner are both untrustworthy now;
	 * recover by clearing the whole word and surface the event on a
	 * dedicated counter so an operator can tell scribble activity
	 * apart from the regular dead-pid reaper signal.  Reset the
	 * load-path dirty_logged latch so a fresh scribble after this
	 * recovery can log again. */
	if (LOCK_RESERVED_DIRTY(s)) {
		force_bust_lock(lk);
		parent_stats.lock_word_scribbled++;
		__atomic_store_n(&lk->dirty_logged, false, __ATOMIC_RELAXED);
		return true;
	}

	/* We don't care about unlocked locks */
	if (LOCK_STATE(s) != LOCKED)
		return false;

	pid = LOCK_OWNER(s);

	/* LOCKED + owner <= 0 is a corrupt encoding: pid 0 is the kernel
	 * swapper, -1 is the kill-all sentinel, and negative pids cannot
	 * own anything, so no process will ever release it.  Treat as
	 * scribbled: force-clear and bump the same counter as the
	 * LOCK_RESERVED_DIRTY recovery, since both paths recover an
	 * impossible lock word with no live owner. */
	if (pid <= 0) {
		force_bust_lock(lk);
		parent_stats.lock_word_scribbled++;
		return true;
	}

	/* Judge the holder by its owner_start_time fingerprint, not by
	 * whether its pid answers: once the pid is reissued a liveness
	 * probe says alive on every pass, and the parent's lock() spin,
	 * which calls nothing else, would wait forever on a lock no
	 * process will release.  pidstat_identity_gone() says gone for a
	 * pid with no task, a zombie, or a task whose start_time differs
	 * from the stamped one, and when /proc could not say only if
	 * kill(pid, 0) says ESRCH or the holder is a child of ours that
	 * has exited.  A lock that recorded no usable start_time (a
	 * holder between its CAS and its stamp, or one whose own /proc
	 * read failed) has no fingerprint to compare, so a task that is
	 * still there is its holder.  It decides for
	 * try_release_dead_holder() and force_bust_lock() as well.  Only
	 * a holder writes a start time, so a live one always reads as
	 * itself (see owner_start_time in include/locks.h). */
	stored_start = __atomic_load_n(&lk->owner_start_time, __ATOMIC_ACQUIRE);
	if (!pidstat_identity_gone(pid, stored_start))
		return false;

	debugf("Found a lock held by dead pid %d. Freeing.\n", pid);
	/* A lost CAS is progress too: someone else updated the word, and
	 * the holder is gone either way.  The fingerprint goes first, as
	 * in unlock(). */
	__atomic_store_n(&lk->owner_start_time, 0, __ATOMIC_RELAXED);
	__atomic_compare_exchange_n(&lk->state, &s, 0, 0,
				    __ATOMIC_RELEASE, __ATOMIC_RELAXED);
	return true;
}

/* Return true if any lock was found held by a dead owner and repaired. */
bool check_all_locks(void)
{
	static unsigned long last_seen_reaps;
	unsigned int i;
	bool ret = false;
	unsigned long reaps;
	bool recalibrate;

	ret |= check_lock(&shm->syscalltable_lock);

	/* check_parent_pid (child.c) is the only taker; held briefly on the
	 * EXIT_REPARENT_PROBLEM fatal path.  A second child entering reparent
	 * recovery while the first died mid-update would otherwise spin until
	 * the in-primitive dead-holder recovery fires.  Same shm struct as
	 * syscalltable_lock above — no NULL gate needed. */
	ret |= check_lock(&shm->buglock);

	/* Preserve ret: shm->syscalltable_lock and shm->buglock above are
	 * children-array-independent, and a repair to either must surface
	 * as a true return so the caller's "any repair happened" contract
	 * holds.  Discarding ret here broke that contract on the very
	 * early-init window where children[] is still NULL. */
	if (children == NULL)
		return ret;

	/* Reap-driven recalibration.  The held_count fast-path gate below
	 * stays accurate only as long as every lock acquire is paired with
	 * a release.  A child that dies holding a pool/ring lock leaks
	 * held_count by one (the acquire's increment was never paired), and
	 * the family-skip gate then never fires for that family for the
	 * rest of the run.  Track the parent-private slots_reaped counter as
	 * a coarse "could a dead-holder leak have happened since last tick"
	 * indicator: whenever it advances, force a full family scan and
	 * rebuild held_count from the observed LOCK_STATE of every lock.
	 * After the recalibrate tick, held_count matches ground truth and
	 * the gate resumes firing normally.  reap_child() bumps the counter
	 * for every death, and it lives in parent memory, out of a child's
	 * reach: a count in shm could be held still by a stray write. */
	reaps = slots_reaped;
	recalibrate = (reaps != last_seen_reaps);
	last_seen_reaps = reaps;

	/* Per-syscall cmp_hints pools each have their own lock_t.  These
	 * are acquired by children from generate-args.c during cmp-mode
	 * argument generation, so a SIGSEGV/SIGABRT mid-pool-update leaves
	 * the lock held by a dead child.  Without this scan, that lock has
	 * no reaper at all — child-side try_release_dead_holder is the only
	 * fallback, and it only fires after a million-spin starvation.
	 *
	 * Fast-path gate: when held_count == 0, no child is currently
	 * inside any pool lock, so every check_lock() below would return
	 * false anyway.  Skipping the ~2048-entry walk avoids the acquire-
	 * load cacheline traffic on the parent tick.  Suppressed on a
	 * recalibrate tick so the rebuild below can re-anchor held_count
	 * even if a prior leak left it spuriously non-zero. */
	if (cmp_hints_shm != NULL && !recalibrate &&
	    __atomic_load_n(&cmp_hints_shm->held_count, __ATOMIC_RELAXED) == 0) {
		if (shm->debug)
			outputerr("check_all_locks: skipping cmp_hints (held_count==0)\n");
		goto skip_cmp_hints;
	}
	if (cmp_hints_shm != NULL) {
		unsigned int a;

		if (recalibrate) {
			unsigned long rebuilt = 0;

			for (i = 0; i < ARRAY_SIZE(cmp_hints_shm->pools); i++) {
				for (a = 0; a < 2; a++) {
					lock_t *lk = &cmp_hints_shm->pools[i][a].lock;

					ret |= check_lock(lk);
					if (LOCK_STATE(__atomic_load_n(&lk->state, __ATOMIC_RELAXED)) == LOCKED)
						rebuilt++;
				}
			}
			__atomic_store_n(&cmp_hints_shm->held_count, rebuilt, __ATOMIC_RELAXED);
		} else {
			for (i = 0; i < ARRAY_SIZE(cmp_hints_shm->pools); i++)
				for (a = 0; a < 2; a++)
					ret |= check_lock(&cmp_hints_shm->pools[i][a].lock);
		}
	}
skip_cmp_hints:;

	/* Per-syscall minicorpus rings.  Writers are children on the hot
	 * save/replay path; the parent also takes every ring lock at
	 * shutdown via minicorpus_save_file, so a leaked ring lock wedges
	 * the shutdown save and burns the accumulated corpus.  Same
	 * per-array idiom as the cmp_hints walk above.  Same held_count
	 * fast-path gate (and same recalibrate suppression) as cmp_hints. */
	if (minicorpus_shm != NULL && !recalibrate &&
	    __atomic_load_n(&minicorpus_shm->held_count, __ATOMIC_RELAXED) == 0) {
		if (shm->debug)
			outputerr("check_all_locks: skipping minicorpus (held_count==0)\n");
		goto skip_minicorpus;
	}
	if (minicorpus_shm != NULL) {
		if (recalibrate) {
			unsigned long rebuilt = 0;

			for (i = 0; i < ARRAY_SIZE(minicorpus_shm->rings); i++) {
				lock_t *lk = &minicorpus_shm->rings[i].lock;

				ret |= check_lock(lk);
				if (LOCK_STATE(__atomic_load_n(&lk->state, __ATOMIC_RELAXED)) == LOCKED)
					rebuilt++;
			}
			__atomic_store_n(&minicorpus_shm->held_count, rebuilt, __ATOMIC_RELAXED);
		} else {
			for (i = 0; i < ARRAY_SIZE(minicorpus_shm->rings); i++)
				ret |= check_lock(&minicorpus_shm->rings[i].lock);
		}
	}
skip_minicorpus:;

	/* Global chain-corpus ring lock.  Written by children only
	 * (chain_corpus_save); readers are lockless.  No parent-side
	 * caller today, but the lock has no other reaper — without this
	 * scan a SIGSEGV inside chain_corpus_save leaves the ring wedged
	 * for every subsequent child saver until the million-spin
	 * try_release_dead_holder eventually fires. */
	if (chain_corpus_shm != NULL)
		ret |= check_lock(&chain_corpus_shm->lock);

	/* The shared cmp tier's lock.  Children take it through plain lock(),
	 * which held_count does not count, so no gate above covers it, and a
	 * holder that died with it leaves every later taker spinning. */
	if (cmp_hints_shm != NULL)
		ret |= check_lock(&cmp_hints_shm->shared_tier_lock);

	return ret;
}

bool trylock(lock_t *lk)
{
	unsigned long current = __atomic_load_n(&lk->state, __ATOMIC_RELAXED);
	unsigned long desired = MAKE_LOCK(cached_pid, LOCKED);
	bool won;

	/* Scribbled reserved bits on the live word.  One-shot diagnostic
	 * per lock instance: the exchange returns the previous value of
	 * the latch, so only the first caller to see dirty bits logs --
	 * subsequent acquires on the same persistently-corrupted word stay
	 * quiet until check_lock() recovers and clears the latch.
	 * Acquire still proceeds on the sampled word below; the diagnostic
	 * here is for visibility, not correctness. */
	if (LOCK_RESERVED_DIRTY(current)) {
		if (!__atomic_exchange_n(&lk->dirty_logged, true, __ATOMIC_RELAXED))
			outputerr("trylock: lock word scribbled (state=0x%lx) -- reserved bits 0x%lx\n",
				  current, LOCK_RESERVED_DIRTY(current));
	}

	/* Acquire on any word with the state bit clear, even if the
	 * reserved or owner bits are dirty.  A corrupted-but-unlocked
	 * word (e.g. a stray write from a fuzzed syscall scribbling
	 * through an aliased iov_base into shared lock memory) is
	 * logically unlocked -- treating it as held would spin trylock
	 * forever waiting for an unlock that never comes because
	 * nobody actually owns it.  The CAS uses the sampled current
	 * value, so a concurrent acquirer that flips the state bit
	 * between our load and our CAS just makes the CAS fail; the
	 * caller loops, same as before.
	 *
	 * Single CAS still sets state and owner together, so a death
	 * after this point leaves the lock cleanly held by us, and the
	 * next check_lock scan will release it. */
	if (LOCK_STATE(current) != UNLOCKED)
		return false;

	/* Only the winner stamps its start_time, after the CAS: a loser
	 * that stamped could land after the winner and leave a live
	 * holder reading as a recycled pid.  Until the stamp lands the
	 * field holds the 0 the last release left, so recovery judges
	 * the new holder by liveness (see owner_start_time in
	 * include/locks.h). */
	won = __atomic_compare_exchange_n(&lk->state, &current, desired,
					  0, __ATOMIC_ACQUIRE,
					  __ATOMIC_RELAXED);
	if (won)
		__atomic_store_n(&lk->owner_start_time, cached_start_time,
				 __ATOMIC_RELEASE);
	return won;
}

/*
 * If a child held this lock and got killed (SIGABRT, SIGSEGV, etc.),
 * the lock is permanently held by a dead pid. Detect that case and
 * release. We need ABA protection: between sampling owner=A and
 * checking liveness, the lock could have been released and re-acquired
 * by a recycled pid that reuses A's numeric pid value -- the state
 * word looks identical to ours but is a different acquisition.  The
 * (pid, start_time) fingerprint catches that: a recycled pid will have
 * a different /proc/<pid>/stat field 22 even if the numeric pid
 * matches.  We compare against the stored owner_start_time and treat
 * mismatch as "the original holder is gone".  A lock that stored none
 * (0, or PID_START_TIME_UNKNOWN) cannot be told from a recycle that way,
 * so there the holder is gone only when its task is.
 *
 * Ask pidstat_identity_gone() rather than a raw kill(pid, 0): a zombie
 * holder still has a task struct (kill returns 0) but cannot release the
 * lock, so a naive kill-only check leaves us spinning forever waiting for
 * a corpse that hasn't been reaped yet.
 */
static void try_release_dead_holder(lock_t *lk)
{
	unsigned long sampled = __atomic_load_n(&lk->state, __ATOMIC_ACQUIRE);
	unsigned long stored_start;
	pid_t owner = LOCK_OWNER(sampled);

	if (LOCK_STATE(sampled) != LOCKED || owner == 0)
		return;

	stored_start = __atomic_load_n(&lk->owner_start_time, __ATOMIC_ACQUIRE);
	if (!pidstat_identity_gone(owner, stored_start))
		return;

	/* Either the holder is gone or its pid was recycled.  Try to release
	 * ONLY if the state word hasn't changed since we sampled -- a CAS to
	 * 0 with the sampled state as expected, so a fresh acquirer who
	 * CAS'd in between doesn't get clobbered.  The fingerprint goes
	 * first, as in unlock(). */
	__atomic_store_n(&lk->owner_start_time, 0, __ATOMIC_RELAXED);
	__atomic_compare_exchange_n(&lk->state, &sampled, 0,
				    0, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
}

void lock(lock_t *lk)
{
	pid_t pid = cached_pid;
	unsigned int spins = 0;

	while (!trylock(lk)) {
		unsigned long s = __atomic_load_n(&lk->state, __ATOMIC_ACQUIRE);

		if (LOCK_OWNER(s) == pid) {
			debugf("lol, already have lock!\n");
			/* cached_pid is not process-unique across fork(); see force_bust_lock() */
			show_backtrace();
			panic(EXIT_LOCKING_CATASTROPHE);
			_exit(EXIT_LOCKING_CATASTROPHE);
		}

		/* The parent can call lock() while reporting stuck-syscall
		 * state.  If a child holds the target lock and the parent
		 * blocks here, the parent will never reach check_lock() to
		 * recover the dead-owner case.  Run an explicit owner check
		 * while spinning in the parent.
		 */
		if (pid == mainpid) {
			check_lock(lk);
		} else {
			enum exit_reasons reason = __atomic_load_n(&shm->exit_reason, __ATOMIC_RELAXED);

			/* Child-side spin bailout: if the run hit its syscall
			 * count, exit cleanly rather than wait on a lock. */
			if (reason == EXIT_REACHED_COUNT)
				_exit(EXIT_SUCCESS);

			/* Honor global exit state instead of spinning
			 * indefinitely while the run is shutting down. */
			if (reason != STILL_RUNNING)
				_exit(reason);

			/* After spinning a long time, check if the holder
			 * died. Children can't rely on parent's check_lock()
			 * because the parent might be busy or stuck itself. */
			if (++spins > 1000000) {
				try_release_dead_holder(lk);
				spins = 0;
			}
		}

		sched_yield();
	}
}

void unlock(lock_t *lk)
{
	/* Re-check reserved-bit scribble at release.  trylock() catches a
	 * scribble that landed before acquire; this catches scribbles that
	 * landed DURING the hold-time window (a fuzzed syscall scribbling
	 * through aliased shared memory while we held the lock).  Bump a
	 * shm-wide counter that surfaces in dump_stats -- one increment is
	 * enough evidence; we still release rather than refuse, because
	 * refusing on the release path would deadlock every subsequent
	 * waiter on a lock that legitimately needs to be freed. */
	unsigned long s = __atomic_load_n(&lk->state, __ATOMIC_RELAXED);
	if (LOCK_RESERVED_DIRTY(s))
		__atomic_fetch_add(&shm->stats.diag.lock_held_scribble, 1,
				   __ATOMIC_RELAXED);

	/* The fingerprint is cleared first: the release store below
	 * publishes the 0 to the next acquirer, which holds the lock with
	 * no fingerprint until it stamps its own, rather than with ours.
	 * Single store clears both lock state and owner atomically.
	 * No torn unlock state possible. */
	__atomic_store_n(&lk->owner_start_time, 0, __ATOMIC_RELAXED);
	__atomic_store_n(&lk->state, 0, __ATOMIC_RELEASE);
}

/*
 * Cross-pid orphan release, for a word check_lock() cannot judge by its
 * holder: one with scribbled reserved bits, or held by a pid of 0 or
 * below.
 *
 * Note: cached_pid is stamped at init time and COW-inherited across fork()
 * without being refreshed, so it is NOT process-unique in a grandchild.
 * A grandchild's lock() call would record the parent's pid as owner, which
 * would misfire the self-deadlock guard in lock() and prevent
 * force_bust_lock() from recovering an orphan held by a dead grandchild.
 * So a grandchild must not take a lock.  do_extrafork()'s grandchild runs
 * __do_syscall(), whose one lock() is the IA32 auto-disable in syscall32(),
 * skipped unless getpid() == mypid(); the userns_run_in_ns() grandchildren
 * (lib/userns-bootstrap.c) have no lock() call sites in their worker
 * bodies.
 *
 * Confirm the holder is truly dead before clearing.  Releasing a lock
 * owned by a live process would let two waiters enter the critical
 * section and is a UAF source, so on a live owner we log once and
 * bail -- that's a real lock-acquisition bug, not something to paper
 * over here.  pid_alive() alone is insufficient: a long fuzz run
 * recycles PIDs, and a recycled pid matching the dead lock-owner's
 * numeric value would keep the bust refused forever.  Compare the
 * stored owner_start_time against the live /proc/<pid>/stat field 22
 * -- mismatch means the original owner is gone (process exited and a
 * different process now holds that pid).  Match on a live task means the
 * original lock-acquiring process is still alive; log once and bail.  A
 * zombie holder is gone either way, since it can never release the lock,
 * and one with no stored start_time is judged by its task alone.
 * ABA-CAS on the sampled state mirrors try_release_dead_holder() so a
 * sibling child grabbing shm->syscalltable_lock during the bust window
 * isn't clobbered.
 */
void force_bust_lock(lock_t *lk)
{
	unsigned long s = __atomic_load_n(&lk->state, __ATOMIC_ACQUIRE);
	unsigned long stored_start;
	pid_t owner;

	/* Scribbled reserved bits: the encoded state and owner are both
	 * untrustworthy, so the fingerprint gate below cannot help.  Clear
	 * the whole word back to a known-good zero unconditionally; ABA
	 * via a fresh acquirer racing us just gets clobbered (acceptable
	 * -- the alternative is leaving the scribble in place for the
	 * next acquirer to inherit). */
	if (LOCK_RESERVED_DIRTY(s)) {
		__atomic_store_n(&lk->owner_start_time, 0, __ATOMIC_RELAXED);
		__atomic_store_n(&lk->state, 0, __ATOMIC_RELEASE);
		return;
	}

	if (LOCK_STATE(s) != LOCKED)
		return;

	owner = LOCK_OWNER(s);
	stored_start = __atomic_load_n(&lk->owner_start_time, __ATOMIC_ACQUIRE);
	/* cached_pid COW caveat: see the note above this function */
	if (!pidstat_identity_gone(owner, stored_start)) {
		static bool warned;
		if (!warned) {
			warned = true;
			outputerr("force_bust_lock: refusing to release lock held by live pid %d\n",
				  owner);
		}
		return;
	}

	__atomic_store_n(&lk->owner_start_time, 0, __ATOMIC_RELAXED);
	__atomic_compare_exchange_n(&lk->state, &s, 0,
				    0, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
}
