#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>

#include "child.h"
#include "child-api.h"
#include "debug.h"
#include "locks.h"
#include "params.h"
#include "pids.h"
#include "shm.h"
#include "stats.h"
#include "stats_ring.h"
#include "syscall.h"
#include "syscall_record.h"
#include "sysv-msg.h"
#include "sysv-sem.h"
#include "sysv-shm.h"
#include "tables.h"
#include "trinity.h"
#include "utils.h"
#include "main-internal.h"
#include "reap-internal.h"

/*
 * Parent-local tracking of slots whose former occupant the kernel has
 * not released yet: an unkillable D-state task, or a stopped child.  We
 * have already cleared the pid slot (via reap_child), but the kernel may
 * still run the task and let it write back into our shared childdata.
 * If we hand the slot to a freshly-forked replacement child before the
 * kernel has fully torn the zombie down, those late writes corrupt
 * fields the new child owns (tp, fd_event_ring head/tail, etc.).
 *
 * zombie_pids[childno] holds the pid we are still waiting on, or
 * EMPTY_PIDSLOT if the slot is not in zombie-pending state.
 * zombie_since[childno] is the CLOCK_MONOTONIC second at which we
 * registered the zombie, used to bound the wait.
 */
pid_t *zombie_pids;
time_t *zombie_since;
bool *zombie_quarantined;

/*
 * Live (non-quarantined) slot count.  Starts at max_children and is
 * decremented each time a slot is quarantined; reset_epoch_state()
 * re-derives it from zombie_quarantined[], so a slot quarantined in an
 * earlier epoch stays out of it.  The main loop gates fork_children()
 * on this value so a depleted fleet does not trigger an endless scan
 * that can never find a free slot.
 */
unsigned int live_child_slots;

/* If the kernel still hasn't released a zombie task after this long,
 * the slot is quarantined: removed from the active fleet for the rest
 * of the run rather than recycled.  Recycling without proof of task
 * teardown risks the late-write corruption described above. */
#define ZOMBIE_REAP_TIMEOUT_SEC 300

/*
 * Run-wide quarantine count that triggers EXIT_KERNEL_STUCK.  A hard
 * constant of 4 was too lax at small fleet sizes (half the fleet at
 * -C 8) and too eager at large ones (kills a healthy 64-child campaign
 * after a handful of D-state events over a long run).  Scale with
 * max_children: max(2, max_children/8) gives a threshold that is ~12%
 * of the fleet regardless of size, with a floor of 2 so tiny fleets
 * still get at least one grace event before stopping.
 *
 * The count is cumulative over the run.  A quarantined slot stays out
 * of service until exit, epoch resets included, so the capacity the
 * fleet loses to quarantine only accumulates.  The check reads it as
 * the live_child_slots deficit (max_children - live_child_slots), kept
 * in parent memory, rather than the shm quarantined counter a stray
 * child write can scribble.
 */
static inline unsigned int zombie_quarantine_threshold(void)
{
	unsigned int t = max_children / 8U;
	return (t < 2U) ? 2U : t;
}

/*
 * Move a slot into zombie-pending state.  The kernel still owns the
 * task struct and may run it again.  @reason goes into the log line:
 * an unkillable (D-state) task the watchdog or the shutdown wait gave
 * up on is a wedge, a stopped child is not, and triage has to be able
 * to tell them apart.  Clear the slot so stats stay sensible, but do
 * NOT spawn a replacement: we have to wait until waitpid confirms the
 * kernel released the task, otherwise the zombie's last writes will
 * land in the replacement child's childdata.
 */
void register_zombie_slot(int childno, pid_t pid, const char *reason)
{
	struct timespec now;
	pid_t wpid;

	/*
	 * Catch the silent-leak shape directly: re-registering an
	 * already-zombie slot would overwrite zombie_pids[childno] and
	 * leave the prior pid waiting on a waitpid() nobody runs any
	 * more, while zombie_slots_pending double-counts.  The slot
	 * stays parked in zombie-pending state forever and the kernel's
	 * task struct is never released.  pids[childno] is cleared by
	 * reap_child() before we get here, so no fresh signal/death
	 * event can target the slot until process_zombie_pending()
	 * clears zombie_pids[childno] -- a non-empty value at entry is
	 * a state-machine violation, not a legitimate race.
	 */
	BUG_ON(zombie_pids[childno] != EMPTY_PIDSLOT);

	/* Fast path: it's not uncommon for the kernel to release a
	 * transient D-state task between our kill loop giving up and
	 * us reaching this function.  A non-blocking waitpid here
	 * tells us if the task is already gone — if so, skip the whole
	 * deferral machinery and just reap+replace immediately and
	 * silently.  Saves the deferral log + stack/syscall dump +
	 * zombie_pids[] bookkeeping that would otherwise fire and then
	 * unwind on the very next process_zombie_pending() pass. */
	wpid = waitpid_eintr(pid, NULL, WNOHANG);
	if (wpid == pid || (wpid == -1 && errno == ECHILD)) {
		if (pidstatfiles[childno] >= 0) {
			close(pidstatfiles[childno]);
			pidstatfiles[childno] = -1;
		}
		reap_child(children[childno], childno, true);
		replace_child(childno);
		__atomic_add_fetch(&shm->stats.zombie_reaper.reaped, 1,
				   __ATOMIC_RELAXED);
		return;
	}

	{
		struct syscallrecord *rec = &children[childno]->syscall;
		struct syscallentry *entry;
		unsigned int nr = 0;
		bool do32 = false;
		char nrstr[16] = "?";
		const char *name = "?";
		bool got;

		/* The task is not released yet, and may have died or stopped
		 * inside a publish, so read the pair as a snapshot and name
		 * neither on a give-up. */
		SREC_SNAPSHOT(rec, {
			nr = rec->nr;
			do32 = rec->do32bit;
		}, got);
		if (got) {
			entry = get_syscall_entry(nr, do32);
			if (entry != NULL)
				name = entry->name;
			snprintf(nrstr, sizeof(nrstr), "%u", nr);
		} else {
			parent_stats.srec_snapshot_giveups++;
		}

		output(0, "child %d (pid %u) %s in nr=%s (%s)%s, "
			"deferring slot reuse until the kernel releases "
			"the task.\n",
			childno, pid, reason, nrstr, name, do32 ? " (32bit)" : "");
	}

	/* /proc/$pid/stack and /proc/$pid/syscall reads can block for up
	 * to ~12s waiting on the kernel when the task is wedged in D-state.
	 * The parent main loop is single-threaded, so a stall here halves
	 * the fleet iter rate for the rest of the 10k-iter window.  Gate
	 * these diagnostics on shm->debug, matching stuck_syscall_info().
	 */
	if (shm->debug == true) {
		dump_pid_stack(pid);
		dump_pid_syscall(pid);
	}

	if (pidstatfiles[childno] >= 0) {
		close(pidstatfiles[childno]);
		pidstatfiles[childno] = -1;
	}

	/* Child still alive here (D-state / stopped / signaled-but-running):
	 * the WNOHANG waitpid above returned 0.  Pass child_dead=false so the
	 * shm-ring drain is deferred to process_zombie_pending(); everything
	 * else reap_child() does is safe to run against the frozen slot now. */
	reap_child(children[childno], childno, false);

	clock_gettime(CLOCK_MONOTONIC, &now);
	zombie_pids[childno] = pid;
	zombie_since[childno] = now.tv_sec;
	__atomic_add_fetch(&shm->stats.zombie_reaper.slots_pending, 1, __ATOMIC_RELAXED);
}

/*
 * Walk the zombie-pending slots and try to retire each one.
 * waitpid(WNOHANG) returns the pid once the kernel has fully torn down
 * the task — at that point no further writes to the slot are possible
 * and we can safely spawn a replacement.  If the wait times out
 * (ZOMBIE_REAP_TIMEOUT_SEC) WITHOUT proof of task teardown, the slot
 * is quarantined: removed from the active fleet permanently so the
 * D-state task's late writes cannot corrupt a replacement child's
 * childdata.  Once zombie_quarantine_threshold() slots have been
 * quarantined over the run, or no live slot is left, it stops with
 * EXIT_KERNEL_STUCK.
 *
 * Every call walks zombie_pids[], which is parent memory.  The
 * slots_pending gauge in shm is for display and a child can scribble it,
 * so it must not decide whether the walk runs; the walk recounts it.
 */
void process_zombie_pending(void)
{
	struct timespec now;
	unsigned long pending = 0;
	unsigned int i;

	if (zombie_pids == NULL)
		return;

	clock_gettime(CLOCK_MONOTONIC, &now);

	for_each_child(i) {
		pid_t pid = zombie_pids[i];
		pid_t wpid;
		bool retire = false;
		bool timed_out = false;

		if (pid == EMPTY_PIDSLOT)
			continue;

		wpid = waitpid_eintr(pid, NULL, WNOHANG);
		if (wpid == pid) {
			retire = true;
		} else if (wpid == -1 && errno == ECHILD) {
			/* Kernel has no record of this pid as our child
			 * — it's gone (already reaped or never existed in
			 * a way we can wait on).  Safe to reuse the slot. */
			retire = true;
		} else if ((now.tv_sec - zombie_since[i]) >= ZOMBIE_REAP_TIMEOUT_SEC) {
			retire = true;
			timed_out = true;
		}

		if (!retire) {
			pending++;
			continue;
		}

		if (timed_out) {
			struct childdata *child =
				__atomic_load_n(&children[i], __ATOMIC_ACQUIRE);
			bool from_bug = (child != NULL &&
				__atomic_load_n(&child->hit_bug, __ATOMIC_ACQUIRE));
			unsigned long qcount;

			/* No bug_text, bug_file or bug_func here: the child
			 * writes those pointers, and dump_child_bug() already
			 * printed the strings once it had checked them. */
			if (from_bug) {
				output(0, "child %d zombie (pid %u) still pending "
					"after %d seconds — child hit __BUG() "
					"and exited (see its BUG! report); "
					"kernel is finishing the SIGKILL "
					"teardown. Not a kernel bug.\n",
					i, pid, ZOMBIE_REAP_TIMEOUT_SEC);
			} else {
				output(0, "child %d zombie (pid %u) still pending "
					"after %d seconds — D-state task not "
					"released; quarantining slot.\n",
					i, pid, ZOMBIE_REAP_TIMEOUT_SEC);
			}
			__atomic_add_fetch(&shm->stats.zombie_reaper.timed_out, 1,
					   __ATOMIC_RELAXED);

			/* Clear slot bookkeeping before quarantine. */
			zombie_pids[i] = EMPTY_PIDSLOT;
			zombie_since[i] = 0;

			/*
			 * Quarantine: do NOT recycle the slot.  The kernel
			 * has not released the D-state task; handing the
			 * slot to a replacement child allows the old task's
			 * late writes to corrupt the new child's childdata
			 * (tp, fd_event_ring head/tail, syscall record).
			 * Shrink the effective fleet and keep this slot
			 * permanently out of service for the rest of the run.
			 *
			 * Skip classify and sysv drains: the old task may
			 * still be live inside the kernel.  Classifying
			 * risks a torn bug-log read; draining sysv resources
			 * risks racing the task's own cleanup path.  Count
			 * beacon loss instead of skipping silently.
			 */
			if (child != NULL &&
			    __atomic_load_n(&child->fault_beacon.written,
					    __ATOMIC_RELAXED))
				beacon_loss_count_skipped_timed_out();

			zombie_quarantined[i] = true;
			live_child_slots--;
			qcount = __atomic_add_fetch(
					&shm->stats.zombie_reaper.quarantined,
					1, __ATOMIC_RELAXED);
			output(0, "child %d (pid %u) slot quarantined "
				"(%lu total); continuing with smaller fleet.\n",
				i, pid, qcount);
			{
				unsigned int quarantined =
					max_children - live_child_slots;
				unsigned int thresh = zombie_quarantine_threshold();

				/* No live slot left means nothing can fork
				 * again, even when the fleet is smaller than
				 * the threshold. */
				if (quarantined >= thresh || live_child_slots == 0) {
					output(0, "kernel-stuck: %u D-state slots "
						"quarantined this run "
						"(threshold %u = max(%u/8,2), "
						"%u live) — stopping.\n",
						quarantined, thresh, max_children,
						live_child_slots);
					panic(EXIT_KERNEL_STUCK);
				}
			}
			continue;
		}

		/* Confirmed dead: waitpid returned the pid or ECHILD.
		 * reap_child() at the deferral point ran with
		 * child_dead=false; finish the work it skipped.
		 *
		 * classify_child_buglog: pid is passed explicitly from the
		 * local variable captured above; pids[i] is already
		 * EMPTY_PIDSLOT (cleared by reap_child at the deferral
		 * point) so the function cannot reconstruct it from
		 * pids[child->num].
		 * reap_child() did NOT zero fault_beacon.written on the
		 * child_dead=false path (that store is gated on child_dead),
		 * so classify_child_buglog can read the beacon here.
		 *
		 * shm/msg/sem drains: child_dead=false deferred these to
		 * avoid racing a still-alive child registering new ids.
		 * waitpid above confirms death; drain now before
		 * replace_child recycles the slot and clean_childdata()
		 * zeroes the rings.
		 *
		 * Scratch dirs: reap_child() swept them at the deferral,
		 * while the task, or io-wq workers it left behind, could
		 * still make files in them.  Nothing can now, and no later
		 * run sweeps these prefixes, so a dir left here stays. */
		{
			long elapsed = (long)(now.tv_sec - zombie_since[i]);
			/* Only report when the kernel actually held the
			 * zombie around long enough to be operationally
			 * interesting.  Sub-second hold times are normal
			 * when the D-state was transient and the kernel
			 * reaped between our kill loop giving up and the
			 * next process_zombie_pending() pass — silent
			 * stats counter is enough. */
			if (elapsed >= 1)
				output(0, "child %d zombie (pid %u) finally "
					"released by kernel after %ld seconds; "
					"reusing slot.\n", i, pid, elapsed);
			__atomic_add_fetch(&shm->stats.zombie_reaper.reaped, 1,
					   __ATOMIC_RELAXED);
		}

		/* The task is gone only now, and may have died holding a
		 * pool lock: have check_all_locks() recount held_count. */
		slots_reaped++;

		zombie_pids[i] = EMPTY_PIDSLOT;
		zombie_since[i] = 0;

		classify_child_buglog(children[i], pid);
		reap_child_sysv_shm(children[i]);
		reap_child_sysv_msg(children[i]);
		reap_child_sysv_sem(children[i]);
		inode_spewer_reap(pid);
		io_uring_churn_reap(pid);

		replace_child(i);
	}

	__atomic_store_n(&shm->stats.zombie_reaper.slots_pending, pending,
			 __ATOMIC_RELAXED);
}

/*
 * Pick a slot for a freshly-forked child.  A slot is only usable when
 * BOTH the live-pid slot and the zombie-pending slot are empty: a
 * pids[i] == EMPTY_PIDSLOT alone does not mean the kernel has finished
 * tearing down the previous occupant.  If the previous occupant is
 * still in the kernel as a D-state task, handing the slot to a new
 * child lets the dying task's late writes corrupt the new child's
 * childdata (same race shape documented at the top of this file).
 *
 * @skip, if not NULL, flags slots the caller is passing over for now:
 * fork_children() flags a slot whose spawns kept failing, so that it
 * moves on instead of getting the same lowest free slot back.
 *
 * Returns CHILD_NOT_FOUND when no slot is available; the caller
 * decides whether that means "pid map exhausted" (fatal) or "all empty
 * slots are zombie-pending or skipped" (transient, retry once
 * process_zombie_pending() has run or on a later call).
 */
int find_free_childno(const bool *skip)
{
	unsigned int i;

	for_each_child(i) {
		if (skip != NULL && skip[i])
			continue;
		if (__atomic_load_n(&pids[i], __ATOMIC_RELAXED) != EMPTY_PIDSLOT)
			continue;
		if (zombie_pids[i] != EMPTY_PIDSLOT)
			continue;
		/* Quarantined slots stay out of service for the entire
		 * run: the kernel D-state task was never confirmed dead
		 * and may still write into the slot's childdata. */
		if (zombie_quarantined[i])
			continue;
		return i;
	}
	return CHILD_NOT_FOUND;
}

/*
 * Count quarantined slots whose childno falls in [lo, hi).  Used by
 * the stats reporter to compute live per-lane pool sizes so that the
 * plateau-controller's explorer/bandit ratio reflects the actual active
 * fleet rather than the startup-time partition, and by
 * reset_epoch_state() to re-derive live_child_slots.
 */
unsigned int count_quarantined_in_range(unsigned int lo, unsigned int hi)
{
	unsigned int i;
	unsigned int count = 0;

	if (zombie_quarantined == NULL)
		return 0;
	if (hi > max_children)
		hi = max_children;
	for (i = lo; i < hi; i++) {
		if (zombie_quarantined[i])
			count++;
	}
	return count;
}

unsigned int live_dedicated_altop_slots(void)
{
	if (dry_run || do_specific_syscall || random_selection ||
	    desired_group != GROUP_NONE)
		return 0;
	return alt_op_children - count_quarantined_in_range(0, alt_op_children);
}
