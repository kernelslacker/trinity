/*
 * The lock_t primitive (utils/locks.c).  trylock() stamps the winner's pid
 * and start time into the lock, and a lock whose holder is gone -- reaped,
 * a zombie, or its pid reissued to a task with another start time -- is
 * released by each recovery path: check_all_locks()'s sweep, the spin in
 * lock() in the parent and in a child, and force_bust_lock().  None of them
 * releases a live holder's lock.  The holders are real children, as the
 * recovery reads /proc for them.
 */

#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "child.h"		/* reap_child */
#include "cmp_hints.h"		/* cmp_hints_shm */
#include "debug.h"		/* BUG */
#include "exit.h"		/* EXIT_LOCKING_CATASTROPHE */
#include "fake_parent.h"	/* fake_parent_reset */
#include "locks.h"
#include "main-internal.h"	/* kill_all_kids */
#include "minicorpus.h"		/* minicorpus_shm */
#include "pidstat-probe.h"
#include "pids.h"		/* cached_pid, mainpid */
#include "sequence.h"		/* chain_corpus_shm */
#include "shm.h"
#include "stats_ring.h"		/* parent_stats */
#include "utils.h"		/* waitpid_eintr */
#include "utils-macros.h"	/* ARRAY_SIZE */

/* Owned by dispatch/pids.c in production: the start time trylock() stamps
 * into a lock it wins. */
unsigned long long cached_start_time;

/* How a lock's holder is gone, or not. */
enum holder {
	HOLDER_REAPED,		/* exited and reaped: its pid names no task */
	HOLDER_ZOMBIE,		/* exited, not reaped yet */
	HOLDER_RECYCLED,	/* its pid names a task with another start time */
	HOLDER_LIVE,
	NR_HOLDERS,
};

static const char *const holder_names[NR_HOLDERS] = {
	[HOLDER_REAPED] = "a reaped holder",
	[HOLDER_ZOMBIE] = "a zombie holder",
	[HOLDER_RECYCLED] = "a holder whose pid was reissued",
	[HOLDER_LIVE] = "a live holder",
};

/* Where a holder takes its lock, where the test can see it. */
static lock_t *scratch;

/* The slot the sweep's reap is made in. */
#define REAPED_SLOT	4

static unsigned long long start_time_of(pid_t pid)
{
	char buf[512];

	if (pidstat_read(pid, buf, sizeof(buf)) != PIDSTAT_OK)
		return PID_START_TIME_UNKNOWN;
	return pidstat_parse(buf).start_time;
}

/*
 * Fork a holder that takes a lock with trylock(), as itself, then exits or
 * stays as @how says, and copy the lock it left into *@lk.  A reissued pid
 * is a holder that stamped the start time of the task its pid named
 * before.  end_holder() ends one that stays and reaps a zombie.
 */
static pid_t hold(lock_t *lk, enum holder how)
{
	unsigned long long start;
	siginfo_t si;
	int ready[2];
	pid_t pid;
	char c;

	memset(scratch, 0, sizeof(*scratch));
	if (pipe(ready) != 0)
		BUG("lock recovery: no pipe to hear from the holder");
	pid = fork();
	if (pid < 0)
		BUG("lock recovery: fork failed");
	if (pid == 0) {
		prctl(PR_SET_PDEATHSIG, SIGKILL);
		close(ready[0]);
		cached_pid = getpid();
		cached_start_time = start_time_of(cached_pid);
		if (cached_start_time == PID_START_TIME_UNKNOWN)
			_exit(1);
		if (how == HOLDER_RECYCLED)
			cached_start_time--;
		if (!trylock(scratch) || write(ready[1], "", 1) != 1)
			_exit(1);
		if (how == HOLDER_REAPED || how == HOLDER_ZOMBIE)
			_exit(0);
		for (;;)
			pause();
	}
	close(ready[1]);
	if (read(ready[0], &c, 1) != 1)
		BUG("lock recovery: the holder did not take its lock");
	close(ready[0]);

	/* Left unreaped for now: a zombie still reads in /proc. */
	if (how == HOLDER_REAPED || how == HOLDER_ZOMBIE) {
		while (waitid(P_PID, pid, &si, WEXITED | WNOWAIT) != 0) {
			if (errno != EINTR)
				BUG("lock recovery: cannot wait for the holder to exit");
		}
	}
	start = start_time_of(pid);
	if (how == HOLDER_RECYCLED)
		start--;
	if (scratch->state != MAKE_LOCK(pid, LOCKED) ||
	    scratch->owner_start_time != start)
		BUG("lock recovery: trylock() did not stamp its winner's pid and start time");
	if (how == HOLDER_REAPED && waitpid_eintr(pid, NULL, 0) != pid)
		BUG("lock recovery: cannot reap the holder");

	lk->state = scratch->state;
	lk->owner_start_time = scratch->owner_start_time;
	lk->dirty_logged = false;
	return pid;
}

static void end_holder(pid_t pid, enum holder how)
{
	if (how == HOLDER_REAPED)
		return;
	if (how != HOLDER_ZOMBIE && kill(pid, SIGKILL) != 0)
		BUG("lock recovery: cannot kill the holder");
	if (waitpid_eintr(pid, NULL, 0) != pid)
		BUG("lock recovery: cannot reap the holder");
}

/* A gone holder's lock is free, its fingerprint gone with it; a live
 * holder's is as the holder left it. */
static void check_recovered(const lock_t *lk, const lock_t *held,
			    enum holder how, const char *path)
{
	bool released = lk->state == 0 && lk->owner_start_time == 0;
	bool kept = lk->state == held->state &&
		    lk->owner_start_time == held->owner_start_time;

	if (how == HOLDER_LIVE ? kept : released)
		return;
	fprintf(stderr, "lock recovery: %s, %s: state %#lx start %lu\n",
		path, holder_names[how], lk->state, lk->owner_start_time);
	BUG(how == HOLDER_LIVE ? "lock recovery: a live holder's lock was released" :
				 "lock recovery: a gone holder's lock was kept");
}

/* check_all_locks() releases a gone holder's lock wherever it sweeps -- the
 * syscall table and bug locks, the chain corpus ring's -- and says it
 * repaired one.  One sweep frees every such lock at once, so no caller
 * needs to repeat it. */
static void sweep_recovers(void)
{
	struct chain_corpus_ring *ring = calloc(1, sizeof(*ring));
	lock_t *locks[3];
	unsigned int how, i;

	if (ring == NULL)
		BUG("lock recovery: no chain corpus ring");
	chain_corpus_shm = ring;
	locks[0] = &shm->syscalltable_lock;
	locks[1] = &shm->buglock;
	locks[2] = &ring->lock;
	for (how = 0; how < NR_HOLDERS; how++) {
		for (i = 0; i < ARRAY_SIZE(locks); i++) {
			pid_t pid = hold(locks[i], how);
			lock_t held = *locks[i];
			bool repaired = check_all_locks();

			check_recovered(locks[i], &held, how, "check_all_locks()");
			if (repaired != (how != HOLDER_LIVE))
				BUG("lock recovery: check_all_locks() misreported whether it released a lock");
			end_holder(pid, how);
			memset(locks[i], 0, sizeof(*locks[i]));
		}
	}

	for (i = 0; i < ARRAY_SIZE(locks); i++)
		hold(locks[i], HOLDER_REAPED);
	if (!check_all_locks())
		BUG("lock recovery: check_all_locks() did not report the locks it released");
	for (i = 0; i < ARRAY_SIZE(locks); i++) {
		if (locks[i]->state != 0)
			BUG("lock recovery: one sweep left a gone holder's lock held");
	}
	if (check_all_locks())
		BUG("lock recovery: a sweep found another lock to release after a full one");

	chain_corpus_shm = NULL;
	free(ring);
}

/* The shutdown kill ends with a sweep of its own, which frees the lock a
 * child that died holding it left, though a child of the fleet is still
 * up and the pid map not empty. */
static void shutdown_kill_sweeps(void)
{
	lock_t *table = &shm->syscalltable_lock;
	pid_t task;
	lock_t held;

	fake_parent_reset();
	task = fake_hold_task(0);
	pids[REAPED_SLOT] = task;
	hold(table, HOLDER_REAPED);
	held = *table;

	kill_all_kids();

	check_recovered(table, &held, HOLDER_REAPED, "kill_all_kids()");
	if (kill(task, SIGKILL) != 0 || waitpid_eintr(task, NULL, 0) != task)
		BUG("lock recovery: cannot end the held task");
	fake_parent_reset();
}

static void force_bust_recovers(void)
{
	unsigned int how;
	lock_t lk;

	for (how = 0; how < NR_HOLDERS; how++) {
		pid_t pid = hold(&lk, how);
		lock_t held = lk;

		force_bust_lock(&lk);
		check_recovered(&lk, &held, how, "force_bust_lock()");
		end_holder(pid, how);
	}
}

/*
 * Run lock() on @lk in a child, as the parent or as a fleet child, with
 * SIGALRM due after @budget_ms: 0 once it holds the lock as itself, or the
 * status it ended with.  @took_ms gets how long it ran.
 */
static int spin(lock_t *lk, bool as_parent, unsigned int budget_ms,
		unsigned long *took_ms)
{
	struct timespec t0, t1;
	int status;
	pid_t pid;

	clock_gettime(CLOCK_MONOTONIC, &t0);
	pid = fork();
	if (pid < 0)
		BUG("lock recovery: fork failed");
	if (pid == 0) {
		struct itimerval budget = {
			.it_value = { budget_ms / 1000, (budget_ms % 1000) * 1000 },
		};
		sigset_t set;

		prctl(PR_SET_PDEATHSIG, SIGKILL);
		signal(SIGALRM, SIG_DFL);
		sigemptyset(&set);
		sigaddset(&set, SIGALRM);
		sigprocmask(SIG_UNBLOCK, &set, NULL);
		cached_pid = getpid();
		if (as_parent)
			mainpid = cached_pid;
		setitimer(ITIMER_REAL, &budget, NULL);
		lock(lk);
		_exit(lk->state == MAKE_LOCK(cached_pid, LOCKED) ? 0 : 3);
	}
	if (waitpid_eintr(pid, &status, 0) != pid)
		BUG("lock recovery: cannot reap the spinning child");
	clock_gettime(CLOCK_MONOTONIC, &t1);
	if (took_ms != NULL)
		*took_ms = (t1.tv_sec - t0.tv_sec) * 1000 +
			   (t1.tv_nsec - t0.tv_nsec) / 1000000;
	return status;
}

/* A gone holder may take this long to be found by a spin. */
#define SPIN_BUDGET_MS	20000

/*
 * A fleet child spinning in lock() looks at the holder once a million
 * spins and takes the lock from a gone one; the parent looks every spin.
 * A child spinning on a live holder is still spinning after a few of its
 * looks, for as long as the gone holders took to find, three times over.
 */
static void spins_recover(void)
{
	unsigned long took, slowest = 0;
	unsigned int how;
	int status;
	lock_t lk;
	pid_t pid;

	for (how = 0; how < HOLDER_LIVE; how++) {
		pid = hold(&lk, how);
		status = spin(&lk, false, SPIN_BUDGET_MS, &took);
		if (status != 0) {
			fprintf(stderr, "lock recovery: %s: child spin status %#x\n",
				holder_names[how], status);
			BUG("lock recovery: a child's lock() did not take a gone holder's lock");
		}
		if (took > slowest)
			slowest = took;

		status = spin(&lk, true, SPIN_BUDGET_MS, NULL);
		if (status != 0) {
			fprintf(stderr, "lock recovery: %s: parent spin status %#x\n",
				holder_names[how], status);
			BUG("lock recovery: the parent's lock() did not take a gone holder's lock");
		}
		end_holder(pid, how);
	}

	pid = hold(&lk, HOLDER_LIVE);
	status = spin(&lk, false, 3 * slowest + 200, NULL);
	end_holder(pid, HOLDER_LIVE);
	if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGALRM) {
		fprintf(stderr, "lock recovery: a live holder: child spin status %#x\n",
			status);
		BUG("lock recovery: a child's lock() took a live holder's lock");
	}
}

/*
 * A fleet child spinning in lock() leaves once the run is ending rather than
 * wait on its holder: with the syscall count reached it exits as a clean
 * finish, and with any other reason it exits with that reason.  The holder
 * is live, so nothing but leaving ends the spin before its alarm.
 */
static void child_spin_leaves_an_ending_run(void)
{
	static const enum exit_reasons reasons[] = {
		EXIT_REACHED_COUNT, EXIT_USER_REQUEST, EXIT_SHM_CORRUPTION,
	};
	unsigned int i;
	lock_t lk;
	pid_t pid;

	pid = hold(&lk, HOLDER_LIVE);
	for (i = 0; i < ARRAY_SIZE(reasons); i++) {
		int want = reasons[i] == EXIT_REACHED_COUNT ? EXIT_SUCCESS : (int) reasons[i];
		int status;

		__atomic_store_n(&shm->exit_reason, reasons[i], __ATOMIC_RELAXED);
		status = spin(&lk, false, 2000, NULL);
		__atomic_store_n(&shm->exit_reason, STILL_RUNNING, __ATOMIC_RELAXED);
		if (!WIFEXITED(status) || WEXITSTATUS(status) != want) {
			fprintf(stderr, "lock recovery: exit reason %d: child spin status %#x\n",
				reasons[i], status);
			BUG("lock recovery: a child's lock() did not leave with the run's exit reason");
		}
	}
	end_holder(pid, HOLDER_LIVE);
}

/* A holder that locks again ends with EXIT_LOCKING_CATASTROPHE rather than
 * waiting on itself. */
static void relock_is_fatal(void)
{
	int status;
	pid_t pid;

	pid = fork();
	if (pid < 0)
		BUG("lock recovery: fork failed");
	if (pid == 0) {
		sigset_t set;
		lock_t lk;

		prctl(PR_SET_PDEATHSIG, SIGKILL);
		signal(SIGALRM, SIG_DFL);
		sigemptyset(&set);
		sigaddset(&set, SIGALRM);
		sigprocmask(SIG_UNBLOCK, &set, NULL);
		alarm(SPIN_BUDGET_MS / 1000);
		memset(&lk, 0, sizeof(lk));
		cached_pid = getpid();
		if (!trylock(&lk))
			_exit(1);
		lock(&lk);
		_exit(2);
	}
	if (waitpid_eintr(pid, &status, 0) != pid)
		BUG("lock recovery: cannot reap the relocking child");
	if (!WIFEXITED(status) || WEXITSTATUS(status) != EXIT_LOCKING_CATASTROPHE)
		BUG("lock recovery: a holder locking again did not end the process");
}

/* trylock() takes a free lock as its caller, stamping the caller's start
 * time, and refuses a held one; unlock() frees it and clears the stamp, so
 * the next holder has none until it stamps its own. */
static void trylock_then_unlock(void)
{
	lock_t lk;

	memset(&lk, 0, sizeof(lk));
	cached_start_time = 4242;
	if (!trylock(&lk) || lk.state != MAKE_LOCK(cached_pid, LOCKED) ||
	    lk.owner_start_time != 4242)
		BUG("lock recovery: trylock() did not take a free lock as its caller");
	if (trylock(&lk))
		BUG("lock recovery: trylock() took a held lock");
	unlock(&lk);
	if (lk.state != 0 || lk.owner_start_time != 0)
		BUG("lock recovery: unlock() left the lock or its stamp behind");
	cached_start_time = 0;
}

/*
 * A word with a reserved bit set was scribbled.  Unlocked, trylock() takes
 * it, as nobody holds it, and latches the log; held, unlock() counts the
 * scribble as it frees it.  The sweep clears one whoever it names, a live
 * task included, counts it and re-arms the log, as it clears a held word
 * naming pid 0, which nothing can release; force_bust_lock() clears one
 * too.
 */
static void scribbled_words(void)
{
	const unsigned long dirty = 1UL << 9;
	unsigned long scribbled = parent_stats.lock_word_scribbled;
	unsigned long held_scribble = shm->stats.diag.lock_held_scribble;
	lock_t *table = &shm->syscalltable_lock;
	lock_t lk;

	memset(&lk, 0, sizeof(lk));
	lk.state = dirty;
	if (!trylock(&lk) || lk.state != MAKE_LOCK(cached_pid, LOCKED) ||
	    !lk.dirty_logged)
		BUG("lock recovery: trylock() refused a scribbled word nobody holds");
	lk.state |= dirty;
	unlock(&lk);
	if (lk.state != 0 ||
	    shm->stats.diag.lock_held_scribble != held_scribble + 1)
		BUG("lock recovery: unlock() did not count a scribble that landed while held");

	table->state = MAKE_LOCK(getpid(), LOCKED) | dirty;
	table->owner_start_time = start_time_of(getpid());
	table->dirty_logged = true;
	if (!check_all_locks() || table->state != 0 ||
	    table->owner_start_time != 0 || table->dirty_logged ||
	    parent_stats.lock_word_scribbled != scribbled + 1)
		BUG("lock recovery: the sweep did not clear a scribbled word");

	table->state = MAKE_LOCK(0, LOCKED);
	if (!check_all_locks() || table->state != 0 ||
	    parent_stats.lock_word_scribbled != scribbled + 2)
		BUG("lock recovery: the sweep did not clear a held word naming pid 0");

	lk.state = MAKE_LOCK(getpid(), LOCKED) | dirty;
	lk.owner_start_time = start_time_of(getpid());
	force_bust_lock(&lk);
	if (lk.state != 0 || lk.owner_start_time != 0)
		BUG("lock recovery: force_bust_lock() did not clear a scribbled word");
}

/*
 * The cmp-hint pools and the minicorpus rings are swept only while their
 * held_count says a lock is held, or on the first sweep after a reap: a
 * child that dies holding one leaks the count its acquire took, so that
 * sweep recounts held_count from the locks it finds still held.  A reap is
 * a slot retired by reap_child(), as a child that exited is, whether or not
 * the zombie reaper's tally in shm moves with it.
 */
static void held_count_gates_family_sweeps(void)
{
	struct cmp_hints_shared *cmp = calloc(1, sizeof(*cmp));
	struct minicorpus_shared *mc = calloc(1, sizeof(*mc));
	unsigned int f;

	if (cmp == NULL || mc == NULL)
		BUG("lock recovery: no cmp-hint pools or minicorpus rings");
	cmp_hints_shm = cmp;
	minicorpus_shm = mc;
	/* Settle the reap count the sweep last saw. */
	check_all_locks();

	for (f = 0; f < 2; f++) {
		lock_t *dead = f == 0 ? &cmp->pools[7][1].lock : &mc->rings[7].lock;
		lock_t *live = f == 0 ? &cmp->pools[9][0].lock : &mc->rings[9].lock;
		unsigned long *held_count = f == 0 ? &cmp->held_count : &mc->held_count;
		unsigned long held_state;
		pid_t pid;

		hold(dead, HOLDER_REAPED);
		held_state = dead->state;
		*held_count = 0;
		if (check_all_locks() || dead->state != held_state)
			BUG("lock recovery: the sweep walked a family whose held_count was 0");

		*held_count = 1;
		if (!check_all_locks() || dead->state != 0)
			BUG("lock recovery: the sweep skipped a family with a lock held");

		hold(dead, HOLDER_REAPED);
		pid = hold(live, HOLDER_LIVE);
		held_state = dead->state;
		*held_count = 0;

		/* The tally in shm is for display, and a child can write it. */
		__atomic_fetch_add(&shm->stats.zombie_reaper.reaped, 1, __ATOMIC_RELAXED);
		if (check_all_locks() || dead->state != held_state)
			BUG("lock recovery: the sweep walked a family for a change in the zombie reaper's shm tally");

		pids[REAPED_SLOT] = FAKE_FORK_PID(REAPED_SLOT);
		reap_child(children[REAPED_SLOT], REAPED_SLOT, true);
		if (!check_all_locks() || dead->state != 0 || live->state == 0 ||
		    *held_count != 1)
			BUG("lock recovery: the sweep after a reap did not walk the family and recount its held locks");
		end_holder(pid, HOLDER_LIVE);
		memset(live, 0, sizeof(*live));
		*held_count = 0;
	}

	cmp_hints_shm = NULL;
	minicorpus_shm = NULL;
	free(cmp);
	free(mc);
}

/*
 * The shared cmp tier's lock is taken by children through plain lock(), and
 * held_count never counts it, so the sweep has to cover it whatever
 * held_count says.  A holder that died with it leaves every child that wants
 * the tier spinning in lock(), and a word with dirty reserved bits and a
 * live owner pid is only repaired by the sweep.
 */
static void sweep_covers_the_shared_tier_lock(void)
{
	const unsigned long dirty = 1UL << 9;
	struct cmp_hints_shared *cmp = calloc(1, sizeof(*cmp));
	lock_t *tier;
	pid_t pid;

	if (cmp == NULL)
		BUG("lock recovery: no cmp-hint shared state");
	cmp_hints_shm = cmp;
	tier = &cmp->shared_tier_lock;
	/* Settle the reap count the sweep last saw. */
	check_all_locks();

	hold(tier, HOLDER_REAPED);
	if (!check_all_locks() || tier->state != 0)
		BUG("lock recovery: the sweep left the shared tier lock of a dead holder held");

	pid = hold(tier, HOLDER_LIVE);
	if (check_all_locks() || tier->state == 0)
		BUG("lock recovery: the sweep released the shared tier lock of a live holder");
	end_holder(pid, HOLDER_LIVE);
	memset(tier, 0, sizeof(*tier));

	tier->state = MAKE_LOCK(getpid(), LOCKED) | dirty;
	tier->owner_start_time = start_time_of(getpid());
	if (!check_all_locks() || tier->state != 0)
		BUG("lock recovery: the sweep did not clear a scribbled shared tier lock word");

	cmp_hints_shm = NULL;
	free(cmp);
}

void lock_recovery_self_check(void);
void lock_recovery_self_check(void)
{
	fake_parent_reset();
	scratch = mmap(NULL, sizeof(*scratch), PROT_READ | PROT_WRITE,
		       MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (scratch == MAP_FAILED)
		BUG("lock recovery: no shared page for the holders' lock");

	trylock_then_unlock();
	scribbled_words();
	sweep_recovers();
	shutdown_kill_sweeps();
	force_bust_recovers();
	spins_recover();
	child_spin_leaves_an_ending_run();
	relock_is_fatal();
	held_count_gates_family_sweeps();
	sweep_covers_the_shared_tier_lock();

	munmap(scratch, sizeof(*scratch));
	scratch = NULL;
}
