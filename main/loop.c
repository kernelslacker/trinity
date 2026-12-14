#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <poll.h>
#include <stdint.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>


#include "child-api.h"
#include "cmp_hints.h"
#include "debug.h"
#include "fd.h"
#include "fd-event.h"
#include "kcov.h"
#include "kmsg-monitor.h"
#include "minicorpus.h"
#include "objects.h"
#include "params.h"
#include "pids.h"
#include "post-mortem.h"
#include "pre_crash_ring.h"
#include "random.h"
#include "self_cgroup.h"
#include "sequence.h"
#include "shm.h"
#include "stats.h"
#include "stats_ring.h"
#include "stop-file.h"
#include "strategy.h"
#include "syscall.h"
#include "syscall_record.h"
#include "tables.h"
#include "taint.h"
#include "tmpdir.h"
#include "trinity.h"
#include "uid.h"
#include "utils.h"
#include "main-internal.h"

static bool handled_taint = false;

static void taint_check(void)
{
	if (handled_taint == true)
		return;

	if (is_tainted() == true) {
		tainted_postmortem();
		handled_taint = true;
	}
}

/* Catches ring entries published between the last in-loop drain and process exit. */
static void final_ring_drain(void)
{
	fd_event_drain_all();
	stats_ring_drain_all();
}

/* Per-tick block that pulls fresh state from every child: reap zombies,
 * drain the two observation rings (fd_event/stats) into the parent
 * aggregates, then poll the two child-side beacons (hit_bug,
 * fault_beacon) for events a BUG'd or fault-handler-bound child
 * couldn't print itself.  No reorder, no new state.  Returns the
 * waitpid drain count so main_loop can skip its idle-tick wait when
 * this pass actually reaped something. */
static unsigned int drain_child_surfaces(void)
{
	unsigned int reaped = handle_children();

	/* Drain fd events from all children's ring buffers.
	 * This applies the evictions children couldn't make directly
	 * (COW heap prevents global pool mutation); closes are counted. */
	fd_event_drain_all();

	/* Drain stats deltas from all children's rings into the
	 * parent-private aggregate.  Republishes the mirror page
	 * inside its own thaw/refreeze bracket. */
	stats_ring_drain_all();

	/* Surface any child-side __BUG() event the BUG'd child
	 * stamped into shared memory but couldn't print itself
	 * (stderr was redirected to /dev/null in init_child).  Cost
	 * is one acquire-load per child per tick; dump_child_bug is
	 * idempotent via its bug_dumped cmpxchg gate, so the
	 * zombie watchdog calling it later (or this loop firing
	 * twice between BUG and reap) doesn't double-print. */
	{
		unsigned int bi;

		for_each_child(bi) {
			struct childdata *bc =
				__atomic_load_n(&children[bi],
						__ATOMIC_ACQUIRE);

			if (bc == NULL)
				continue;
			if (!__atomic_load_n(&bc->hit_bug,
					     __ATOMIC_ACQUIRE))
				continue;
			if (__atomic_load_n(&bc->bug_dumped,
					    __ATOMIC_ACQUIRE))
				continue;
			dump_child_bug(bc, bi);
		}
	}

	/* Surface any signal-time fault beacon stamped by
	 * child_fault_handler.  Sibling poll to the hit_bug block
	 * above with identical shape; cheap acquire-load per child
	 * per tick and dump_child_fault_beacon is idempotent via
	 * its fault_beacon_dumped cmpxchg gate.  The beacon path
	 * exists because the in-handler backtrace_symbols_fd chain
	 * can re-fault on a corrupted ld.so writable segment
	 * before any forensic line lands on disk; without this
	 * poll the SIGSEGV-in-ld.so death class is silent in the
	 * bug corpus. */
	{
		unsigned int fi;

		for_each_child(fi) {
			struct childdata *fc =
				__atomic_load_n(&children[fi],
						__ATOMIC_ACQUIRE);

			if (fc == NULL)
				continue;
			if (__atomic_load_n(&fc->fault_beacon.written,
					    __ATOMIC_ACQUIRE) == 0U)
				continue;
			if (__atomic_load_n(&fc->fault_beacon_dumped,
					    __ATOMIC_ACQUIRE))
				continue;
			dump_child_fault_beacon(fc, fi);
		}
	}

	return reaped;
}

/* Idle-tick wait: block up to 25 ms for a cgroup memory.events
 * inotify notification, then return so main_loop can drain the queue
 * and continue the tick.  When the watcher armed at setup, one
 * ppoll() replaces the older usleep(25000): memory.high crossings
 * wake the parent immediately instead of waiting for the next sleep
 * to expire.
 *
 * The drain (self_cgroup_events_check) runs unconditionally from
 * main_loop after this returns, so both POLLIN and timeout paths
 * advance the state machine.  Keeping the drain in main_loop -- not
 * folded in here -- means it also fires on busy ticks that skip this
 * wait entirely; those are exactly the ticks a spawn-storm / fork-
 * churn workload generates memory pressure on, and gating the drain
 * on the idle-tick wait would freeze both fork_throttle_us and the
 * quiet-tick decay counter under the pressure they exist for.
 *
 * When the watcher never armed (no cgroup, inotify setup failed) fall
 * back to a plain usleep for the same tick timeout. */
static void wait_for_idle_tick_or_cgroup_event(void)
{
	int fd = self_cgroup_events_fd();

	if (fd < 0) {
		usleep(25000);
		return;
	}

	{
		struct pollfd pfd = { .fd = fd, .events = POLLIN };
		struct timespec ts = { .tv_sec = 0, .tv_nsec = 25 * 1000 * 1000 };

		(void) ppoll(&pfd, 1, &ts, NULL);
	}
}

/* trinity_tmpdir_abs()/STOP_FILE_NAME, built once by stop_file_init(). */
static char stop_file[PATH_MAX];

void stop_file_init(void)
{
	snprintf(stop_file, sizeof(stop_file), "%s/" STOP_FILE_NAME,
		 trinity_tmpdir_abs());

	/* A request that outlived an earlier run must not stop this one. */
	(void)unlink(stop_file);
}

/* When the first epoch's main_loop() began: --max-runtime's origin. */
static struct timespec run_began;

/* The operator's limits: -N and --max-runtime end the run,
 * --epoch-iterations and --epoch-timeout the epoch. */
void check_run_limits(const struct timespec *run_start,
		      const struct timespec *epoch_start)
{
	struct timespec now;
	long long run_ns, epoch_ns;

	/*
	 * -N budgets the whole run, so it counts total_op_count, which no
	 * epoch reset zeroes.
	 *
	 * Epoch iteration budget is measured against the monotonic
	 * total_op_count minus the snapshot taken at epoch entry, so the
	 * check remains correct even though op_count itself is zeroed by
	 * reset_epoch_state().  Prior code compared op_count directly,
	 * which underflowed no signal here (both zero) but skewed the
	 * partner rate/timeseries paths that also read op_count.
	 */
	unsigned long epoch_ops = parent_stats.total_op_count
		- parent_stats.epoch_start_op_count;

	if (syscalls_todo && (parent_stats.total_op_count >= syscalls_todo)) {
		output(0, "Reached limit %lu. Telling children to exit.\n", syscalls_todo);
		panic(EXIT_REACHED_COUNT);
	}

	clock_gettime(CLOCK_MONOTONIC, &now);

	/* From whole timestamps: the seconds fields alone would call a start
	 * at 500.9 s a second old at 501.1 s, firing a limit up to a second
	 * early. */
	run_ns = (now.tv_sec - run_start->tv_sec) * 1000000000LL +
		 (now.tv_nsec - run_start->tv_nsec);
	if (max_runtime && run_ns >= max_runtime * 1000000000LL) {
		output(0, "Max runtime %u seconds reached.\n", max_runtime);
		panic(EXIT_MAX_RUNTIME);
	}

	if (epoch_iterations && (epoch_ops >= epoch_iterations)) {
		output(0, "Epoch iteration limit %lu reached.\n", epoch_iterations);
		panic(EXIT_EPOCH_DONE);
	}

	if (epoch_timeout) {
		epoch_ns = (now.tv_sec - epoch_start->tv_sec) * 1000000000LL +
			   (now.tv_nsec - epoch_start->tv_nsec);
		if (epoch_ns >= epoch_timeout * 1000000000LL) {
			output(0, "Epoch timeout %u seconds reached.\n", epoch_timeout);
			if (panic(EXIT_EPOCH_DONE))
				final_state_save();
		}
	}
}

/* Per-tick stop-condition checks.  Runs after the child-surface
 * drain so taint and shm-integrity checks see the freshest state.
 * Returns true if main_loop should branch straight to the corrupt
 * shutdown label (shm integrity lost -- pid map can't be trusted).
 * The epoch limit / iteration limit / wall-clock timeout cases
 * trigger panic() instead, which stamps shm->exit_reason and lets
 * the while-loop condition catch the exit on its next pass. */
static bool check_main_loop_stops(const struct timespec *epoch_start)
{
	enum exit_reasons reason;
	unsigned int i;

	taint_check();

	if (shm_is_corrupt() == true)
		return true;

	/* Targeted-run depletion: in -c <syscall> / -r <num> / -g <group>
	 * mode the active set is a fixed subset of the table.  Each entry
	 * can be self-disabled by deactivate_enosys() (ENOSYS return) or
	 * note_validation_failure() (VALIDATE_FAIL_THRESHOLD validation
	 * fails).  When the set empties, the next child that runs
	 * set_syscall_nr() stamps shm->exit_reason and exits clean (0),
	 * but until that observation lands the parent keeps fork-replacing
	 * any slot that races ahead.  Under the wrong scheduling, the
	 * replacement children burn through init_child, hit
	 * no_syscalls_enabled on their first pick, exit, and a sustained
	 * stream of fast (<2s) reaps fills reap_ring[] enough that some
	 * adjacent non-clean exit (a panic-reason _exit from a sibling that
	 * tripped EXIT_REPARENT_PROBLEM / EXIT_KERNEL_TAINTED / similar)
	 * tips reap_ring_fast_die_count to FAST_DIE_RING_SIZE and panics
	 * EXIT_SHM_CORRUPTION.  That alarm is a false positive: the shm is
	 * fine, the targeted set just exhausted itself.  The parent has
	 * authoritative visibility into nr_active_syscalls before the next
	 * round-trip through a child, so detect the depletion here and
	 * stamp the genuine reason before the fast-die circuit fires.  The
	 * gate on do_specific_syscall / random_selection / desired_group is
	 * load-bearing: in default-fuzz mode an unexpected drop to zero
	 * active syscalls IS evidence of corruption and must stay on the
	 * fast-die / shm_is_corrupt path.  Only targeted mode treats
	 * empty-set as expected-and-clean. */
	if ((do_specific_syscall || random_selection ||
	     desired_group != GROUP_NONE) &&
	    no_syscalls_enabled() == true &&
	    __atomic_load_n(&shm->exit_reason, __ATOMIC_RELAXED) == STILL_RUNNING) {
		output(0, "targeted syscall set self-disabled (every selected "
			  "syscall hit ENOSYS or VALIDATE_FAIL_THRESHOLD); "
			  "nothing left to fuzz, exiting cleanly\n");
		panic(EXIT_NO_SYSCALLS_ENABLED);
	}

	/* Bound this the same way kill_all_kids() bounds its copy: a child
	 * wedged in D-state can hold a lock for as long as the kernel keeps
	 * it, and reap_dead_kids() cannot take it away.  Unbounded, the
	 * parent's whole tick disappears into this loop.  After 10 rounds,
	 * bust the table lock and carry on. */
	for (i = 0; check_all_locks() == true && i < 10; i++) {
		reap_dead_kids();
		if (__atomic_load_n(&shm->exit_reason, __ATOMIC_ACQUIRE) == EXIT_REACHED_COUNT)
			kill_all_kids();
	}
	if (check_all_locks() == true)
		force_bust_lock(&shm->syscalltable_lock);

	check_run_limits(&run_began, epoch_start);

	/* Checked last so a request still ends the run when an epoch limit
	 * fired this tick.  Like a stop signal, it never replaces a failure
	 * reason. */
	reason = __atomic_load_n(&shm->exit_reason, __ATOMIC_RELAXED);
	if ((reason == STILL_RUNNING || exit_reason_is_clean(reason)) &&
	    stop_file_requested(stop_file, orig_uid)) {
		output(0, "Found %s. Telling children to exit.\n", stop_file);
		panic(EXIT_USER_REQUEST);
	}

	return false;
}

/* Per-tick periodic-surface phase: zombie reaping, anomaly spike
 * detection, the operator-visibility dumps (defense counters, top
 * syscalls, vma count, kcov cmp stats, canary queue summary),
 * coverage-plateau / kcov-bitmap / cmp-hints snapshot triggers,
 * the stats heartbeat, and the canary-queue per-tick window work.
 * Each call is internally rate-limited / self-gated -- this helper
 * is "fire every tick, callees decide if they actually run". */
static void run_periodic_surfaces(void)
{
	check_children_progressing();

	process_zombie_pending();

	corrupt_ptr_spike_check();

	periodic_counter_rates_dump();

	childop_periodic_dump_and_advance();

	cost_pool_periodic_dump();

	top_syscalls_periodic_dump();

	vma_count_periodic_dump();

	kcov_cmp_stats_periodic_dump();

	/* Canary queue summary line (60-s cadence, self-rate-limited
	 * inside the call). */
	canary_queue_summary();

	kcov_plateau_check();

	kcov_bitmap_maybe_snapshot();

	/* Periodic popcount-vs-edges_found audit of bucket_seen[].  Self-
	 * gated on KCOV_BITMAP_CANARY_INTERVAL_SEC so the 8 MB scan only
	 * runs at the snapshot cadence.  Catches wild-writer scribbles
	 * that the guard-shared armour cannot see -- guard pages only
	 * fault on writes that miss the kcov_shm region entirely, not on
	 * writes that land inside it. */
	kcov_bitmap_canary_check();

	/* Periodic walk of the per-op mut_trials/mut_wins (and structured)
	 * pairs verifying the by-construction wins <= trials inequality.
	 * O(MUT_NUM_OPS) and self-gated on MUT_ATTRIB_CANARY_INTERVAL_SEC.
	 * Catches scribbled-counter-word inversions that would silently
	 * mislead the bandit's per-op weighting until the next stats dump
	 * notices. */
	minicorpus_mut_attrib_canary_check();

	cmp_hints_maybe_snapshot();

	/* Same crash-resilience rationale as cmp_hints_maybe_snapshot():
	 * the end-of-run save in trinity.c only fires on a clean shutdown
	 * reason, so a kill / crash mid-run would otherwise drop every
	 * chain admitted since the last successful save.  Cadence gates
	 * (CHAIN_CORPUS_SNAPSHOT_NEW admits + CHAIN_CORPUS_SNAPSHOT_INTERVAL_SEC
	 * seconds) live inside the callee. */
	chain_corpus_maybe_snapshot();

	print_stats();

	/* Canary queue per-tick work: poll the active op's window
	 * progress, fire promote/demote transitions when the window
	 * closes, drain backed-off demotes back into the picker pool.
	 * Cheap when the queue is disabled (single bool check).  The
	 * matching 60-s summary line is emitted from stats.c alongside
	 * the other periodic-surface dumps -- keeping it there means
	 * adding a new periodic visibility surface to the queue does
	 * not require a separate main_loop edit. */
	canary_queue_tick();
}

/* Final operator-visibility line at main_loop shutdown: state why
 * we're bailing.  EXIT_UID_CHANGED carries extra forensic context
 * (the uid we now hold versus the one we started with), so it gets
 * its own format; everything else routes through decode_exit. */
static void log_main_loop_exit(void)
{
	enum exit_reasons reason =
		__atomic_load_n(&shm->exit_reason, __ATOMIC_ACQUIRE);

	switch (reason) {
	case EXIT_UID_CHANGED: {
		uid_t bad = __atomic_load_n(&shm->uid_at_exit,
					    __ATOMIC_ACQUIRE);
		output(0, "Bailing main loop because UID changed (was %u, now %u).\n",
			orig_uid, bad);
		break;
	}
	default:
		output(0, "Bailing main loop because %s.\n",
			decode_exit(reason));
		break;
	}

	/* Pair the bail reason with the operator-set runtime ceiling so the
	 * "hit the limit we were asked to honour" case and an internal
	 * abort cannot be conflated.  EXIT_MAX_RUNTIME is --max-runtime
	 * firing and EXIT_EPOCH_DONE an --epoch-iterations / --epoch-timeout
	 * cap; EXIT_FORK_FAILURE is never the limit, regardless of what the
	 * operator configured.  Post-mortem grep wants both halves on a
	 * single line. */
	{
		char limit[64];

		if (max_runtime)
			snprintf(limit, sizeof(limit),
				 "max_runtime=%us", max_runtime);
		else if (epoch_timeout)
			snprintf(limit, sizeof(limit),
				 "epoch_timeout=%us", epoch_timeout);
		else if (epoch_iterations)
			snprintf(limit, sizeof(limit),
				 "epoch_iterations=%lu", epoch_iterations);
		else if (syscalls_todo)
			snprintf(limit, sizeof(limit),
				 "syscalls_todo=%lu", syscalls_todo);
		else
			snprintf(limit, sizeof(limit), "(none)");

		output(0, "main: exit summary configured_limit:%s"
			  " internal_exit_reason:%s(%d)\n",
			limit, decode_exit(reason), (int)reason);
	}

	{
		unsigned int printed, omitted, sigs;

		dstate_diag_get_counts(&printed, &omitted, &sigs);
		output(0, "D-state diag summary: verbose printed=%u"
			  " omitted=%u sigs=%u\n",
			printed, omitted, sigs);
	}
}

/* Seconds the inner kill/reap loop below may spend before it stops
 * waiting for a child to die and parks it as zombie-pending instead. */
#define SHUTDOWN_WAIT_SECS	30

/*
 * Hand every still-running slot to the zombie reaper.  Called when the
 * inner wait below has given up on them.  register_zombie_slot() copes
 * with a task the kernel will not release yet, and empties the
 * slot via reap_child(), which is what lets the caller make
 * progress.  Slots already parked are skipped: re-registering one
 * trips the BUG_ON in register_zombie_slot().
 */
static void park_surviving_children(void)
{
	unsigned int i;

	for_each_child(i) {
		pid_t pid = __atomic_load_n(&pids[i], __ATOMIC_RELAXED);

		if (pid == EMPTY_PIDSLOT)
			continue;
		if (zombie_pids[i] != EMPTY_PIDSLOT)
			continue;

		output(0, "child %u (pid %u) did not exit within %us of "
			"shutdown; parking it as zombie-pending.\n",
			i, pid, SHUTDOWN_WAIT_SECS);
		register_zombie_slot(i, pid, "unkillable (D-state)");
	}
}

/* Shutdown-tail wait: keep reaping and killing children until the
 * pid map is empty.  Per-invocation counters (last, shutdown_attempts)
 * are scoped to this call so they reset across epochs -- carrying
 * them in file scope would let a prior epoch's count trip the >10
 * cap on the first real wait of a new epoch. */
void wait_for_children_to_exit(void)
{
	unsigned int last = 0;
	unsigned int shutdown_attempts = 0;
	struct timespec deadline;

	handle_children();

	/* Are there still children running ? */
	while (pidmap_empty() == false) {
		if (++shutdown_attempts > 10) {
			output(0, "Gave up waiting for children after %u attempts.\n",
				shutdown_attempts);
			panic(EXIT_TIMED_OUT);
			break;
		}

		if (last != __atomic_load_n(&shm->running_childs, __ATOMIC_RELAXED)) {
			last = __atomic_load_n(&shm->running_childs, __ATOMIC_RELAXED);

			output(0, "exit_reason=%d, but %u children still running.\n",
				__atomic_load_n(&shm->exit_reason, __ATOMIC_RELAXED),
				__atomic_load_n(&shm->running_childs, __ATOMIC_RELAXED));
		}

		/*
		 * Wait for all the children to exit, but not forever.
		 * A slot only empties in reap_child(), which needs either a
		 * waitpid status or a pidstat task that has gone away.  A
		 * SIGKILLed task still in D-state has neither, and
		 * kill(pid, 0) keeps succeeding for it, so kill_all_kids()
		 * counts it as seen and never empties the slot either.
		 * Without a deadline this loop spins kill+sleep(1) forever,
		 * the outer attempt cap above is never re-evaluated, and the
		 * final drain, stats and exit code never run.
		 */
		clock_gettime(CLOCK_MONOTONIC, &deadline);
		deadline.tv_sec += SHUTDOWN_WAIT_SECS;

		while (pidmap_empty() == false) {
			struct timespec now;

			taint_check();

			handle_children();
			kill_all_kids();

			clock_gettime(CLOCK_MONOTONIC, &now);
			if (now.tv_sec >= deadline.tv_sec) {
				park_surviving_children();
				break;
			}

			/* Give children a chance to exit before retrying. */
			sleep(1);
		}
		reap_dead_kids();
	}
}

/*
 * Close inherited /proc/<pid>/stat fds in a freshly forked child.
 * pidstatfiles[] is parent-only (get_pid_state() and the reap, zombie,
 * spawn and epoch-reset paths open, read and close it), but the fds are
 * opened post-fork as each child is spawned, so every later child
 * inherits the earlier slots' fds.  The child never reads them; left
 * open they cost it up to max_children fd-table slots and put sibling
 * /proc entries in reach of fuzzed fd syscalls.  The parent's copies
 * are safe regardless: a child's close() or dup2() changes only its own
 * fd table.  No CLOEXEC alternative: trinity's children don't exec.
 */
void pidstatfiles_drop_in_child(void)
{
	unsigned int i;

	if (pidstatfiles == NULL)
		return;

	for_each_child(i) {
		if (pidstatfiles[i] >= 0) {
			close(pidstatfiles[i]);
			pidstatfiles[i] = -1;
		}
	}
}

void main_loop(void)
{
	struct timespec epoch_start = { 0 };
	unsigned int i;

	output(1, "phase: entering main_loop\n");

	/* Capture the run-identity baseline (edges_found / distinct_edges
	 * / corpus_entries) on the very first entry into main_loop, which
	 * is the post-warm-load point: trinity.c's warm_start_all() has
	 * already populated kcov_shm->coverage.edges_warm_loaded and the per-
	 * syscall corpus rings, so this snapshot is the "where this run
	 * picked up from" baseline that the shutdown render computes
	 * own-start deltas against.  Idempotent inside the function so
	 * epoch_loop's repeated main_loop entries leave the very-first
	 * baseline untouched. */
	stats_runid_snapshot_start();

	/* Sized by max_children, which is fixed before the epoch loop
	 * starts.  Allocate once and reuse across epochs; per-epoch
	 * contents are cleared in reset_epoch_state().  Without the guard,
	 * each epoch leaks a fresh set of arrays into the long-lived
	 * parent. */
	if (pidstatfiles == NULL) {
		pidstatfiles = zmalloc(max_children * sizeof(int));
		zombie_pids = zmalloc(max_children * sizeof(pid_t));
		zombie_since = zmalloc(max_children * sizeof(time_t));
		zombie_quarantined = zmalloc(max_children * sizeof(bool));
		spawn_times = zmalloc(max_children * sizeof(time_t));
		live_child_slots = max_children;
		for_each_child(i) {
			pidstatfiles[i] = -1;
			zombie_pids[i] = EMPTY_PIDSLOT;
		}
		/* Once per run, like the arrays: later epochs keep it. */
		clock_gettime(CLOCK_MONOTONIC, &run_began);
	}

	if (epoch_timeout)
		clock_gettime(CLOCK_MONOTONIC, &epoch_start);

	init_altop_dispatch();
	log_alt_op_config();

	/* Dormant-childop canary queue.  Brings the queue up after
	 * init_altop_dispatch() has populated the dense vector from the
	 * static gate, so the queue's startup pass over
	 * dormant_op_disabled[] sees the same state the dispatcher
	 * will.  When --no-canary-queue is in effect, canary_queue_init()
	 * still runs but stays in its disabled-no-op mode. */
	canary_queue_init();

	output(1, "phase: fork_children\n");
	fork_children();

	while (__atomic_load_n(&shm->exit_reason, __ATOMIC_ACQUIRE) == STILL_RUNNING) {
		unsigned int reaped = drain_child_surfaces();

		if (check_main_loop_stops(&epoch_start) == true)
			goto corrupt;

		run_periodic_surfaces();

		/* This should never happen, but just to catch corner cases, like if
		 * fork() failed when we tried to replace a child.
		 */
		/* Gate on live (non-quarantined) slot count: quarantined slots
		 * have no free childno so find_free_childno() can never succeed
		 * for them.  Using max_children here would trigger fork_children()
		 * on every main-loop pass once any slot is quarantined, paying a
		 * full scan that can never find a free slot. */
		if (count_running_children() < live_child_slots)
			fork_children();

		/* When the drain reaped nothing this tick, pace the loop and
		 * wait for the next memory.events notification (or the 25 ms
		 * timeout) in one ppoll.  On a busy tick we already did real
		 * work and skip the wait so a spawn-storm can catch up. */
		if (reaped == 0)
			wait_for_idle_tick_or_cgroup_event();

		/* Drain memory.events every tick regardless of whether we
		 * paced above.  The inotify queue accumulates on busy ticks
		 * that skip the ppoll, and the quiet-tick decay counter that
		 * halves fork_throttle_us back to zero advances on the empty-
		 * read branch.  A fork-storm workload -- the one that
		 * generates memory.high crossings -- runs reaped!=0 ticks
		 * back-to-back; gating this call on idle ticks would freeze
		 * both the throttle and the decay under exactly that
		 * pressure. */
		self_cgroup_events_check();
	}

	/* if the pid map is corrupt, we can't trust that we'll
	 * ever successfully finish pidmap_empty, so skip it */
	if ((__atomic_load_n(&shm->exit_reason, __ATOMIC_RELAXED) == EXIT_LOST_CHILD) ||
	    (__atomic_load_n(&shm->exit_reason, __ATOMIC_RELAXED) == EXIT_SHM_CORRUPTION))
		goto dont_wait;

	wait_for_children_to_exit();

corrupt:
	kill_all_kids();

dont_wait:
	log_main_loop_exit();

	final_ring_drain();
}


/*
 * Reset the rings of a slot that has no task, and point its childdata back
 * at them.  The ring pointers in childdata are child-writable, so the
 * parent-private canaries name the rings: the parent never writes through
 * the childdata copy, and restoring it keeps a scribble from outliving the
 * child that made it.  The slot number comes from the caller for the same
 * reason; childdata's own num is just as writable.
 */
void reset_child_rings(unsigned int childno)
{
	struct childdata *child = children[childno];

	child->fd_event_ring = expected_fd_event_rings[childno];
	child->stats_ring = expected_stats_rings[childno];
	fd_event_ring_init(expected_fd_event_rings[childno]);
	stats_ring_init(expected_stats_rings[childno]);
}

/*
 * Reset shared state between epochs.  Coverage data (kcov bitmap,
 * cmp_hints, minicorpus) is deliberately preserved so that coverage
 * accumulates across epoch boundaries.
 *
 * Returns false, with nothing touched, when exit_reason is no longer
 * EXIT_EPOCH_DONE: epoch_loop() read that reason before calling in, so a
 * stop signal has replaced it since (main_stop_handler() lets a stop
 * replace a clean reason).  Storing STILL_RUNNING over it would swallow
 * the stop and start another epoch.
 */
bool reset_epoch_state(void)
{
	enum exit_reasons ended = EXIT_EPOCH_DONE;
	unsigned long pending = 0;
	unsigned int i;

	if (!__atomic_compare_exchange_n(&shm->exit_reason, &ended, STILL_RUNNING,
					 false, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
		return false;
	__atomic_store_n(&shm->spawn_no_more, false, __ATOMIC_RELEASE);
	__atomic_store_n(&shm->ready, false, __ATOMIC_RELEASE);
	__atomic_store_n(&shm->running_childs, 0, __ATOMIC_RELAXED);
	/* A deadline the last epoch's failed spawns armed would open the
	 * barrier just closed at this epoch's first failed spawn. */
	spawn_stall_deadline = 0;

	parent_stats.op_count = 0;
	parent_stats.previous_op_count = 0;
	/*
	 * Snapshot epoch_start_op_count from parent_stats.total_op_count,
	 * which was last set by stats_ring_drain_all() summing the per-child
	 * lossless_op_count fields.  Using the already-drained aggregate
	 * avoids reading shared memory and keeps the snapshot immune to
	 * ring-slot drops (lossless_op_count is never fed via ring slots).
	 * Neither field is zeroed: they are run-monotonic and rate
	 * reporting / per-window timeseries both read total_op_count as a
	 * monotonic clock across epoch boundaries.
	 */
	parent_stats.epoch_start_op_count = parent_stats.total_op_count;

	if (shm_published != NULL)
		__atomic_store_n(&shm_published->fleet_op_count, 0UL,
				 __ATOMIC_RELAXED);

	/*
	 * Strategy-rotation window-start snapshots.  maybe_rotate_strategy()
	 * in random_syscall/strategy-rotate.c computes the window interval as
	 *   (shm_published->fleet_op_count - shm->syscalls_at_last_switch)
	 * with unsigned subtraction.  fleet_op_count is reset above; if we
	 * leave syscalls_at_last_switch holding the previous epoch's final
	 * value, the next maybe_rotate_strategy() call sees (0 - large),
	 * underflows to a huge unsigned, and trips the STRATEGY_WINDOW
	 * threshold immediately -- a bogus forced rotation on the first
	 * syscall of the new epoch.  The per-strategy delta series
	 * (pc_edge_calls/_count, bandit_cmp_new_constants) are cumulative
	 * and intentionally NOT reset.
	 *
	 * The *_at_window_start fields are reseeded from the matching
	 * *_by_strategy[current_strategy] cumulative counters, mirroring the
	 * reseed performed at the end of maybe_rotate_strategy() when an arm
	 * rotates.  Zeroing them instead would make the first window after
	 * the epoch reset compute its delta as (cumulative - 0), absorbing
	 * every reward earned in prior epochs and biasing UCB / EMA state for
	 * the first arm to close a window in the new epoch.
	 *
	 * Bandit arm state (bandit_pulls, bandit_reward_calls, ...) is
	 * intentionally NOT reset -- warm-start across epochs is the desired
	 * UCB1 semantics.  cmp_hints pool, the kcov bitmap, and the
	 * alloc_track ring are also intentionally preserved across epochs
	 * for the same reason.
	 */
	/* fleet_op_count anchor for the next STRATEGY_WINDOW interval */
	__atomic_store_n(&shm->syscalls_at_last_switch, 0UL,
			 __ATOMIC_RELEASE);
	{
		int cur = __atomic_load_n(&shm->current_strategy,
					  __ATOMIC_RELAXED);
		if (cur < 0 || cur >= NR_STRATEGIES)
			cur = STRATEGY_HEURISTIC;

		/* pc_edge_calls_by_strategy[cur] snapshot for next
		 * call-count delta */
		__atomic_store_n(&shm->pc_edge_calls_at_window_start,
				 __atomic_load_n(
					 &shm->pc_edge_calls_by_strategy[cur],
					 __ATOMIC_RELAXED),
				 __ATOMIC_RELAXED);
		/* pc_edge_count_by_strategy[cur] snapshot for next
		 * bucket-count delta */
		__atomic_store_n(&shm->pc_edge_count_at_window_start,
				 __atomic_load_n(
					 &shm->pc_edge_count_by_strategy[cur],
					 __ATOMIC_RELAXED),
				 __ATOMIC_RELAXED);
		/* bandit_cmp_new_constants[cur] snapshot for next
		 * cmp-novelty delta */
		__atomic_store_n(&shm->bandit_cmp_at_window_start,
				 __atomic_load_n(
					 &shm->bandit_cmp_new_constants[cur],
					 __ATOMIC_RELAXED),
				 __ATOMIC_RELAXED);
	}
	for_each_child(i) {
		__atomic_store_n(&pids[i], EMPTY_PIDSLOT, __ATOMIC_RELAXED);

		/* A parked slot stays parked: nothing at the epoch boundary
		 * proves its task is gone, so the task may still write the
		 * childdata.  A zombie-pending slot keeps its zombie_pids[]
		 * entry for process_zombie_pending() to retire next epoch, and
		 * the deferred bug-log classification and SysV drains read the
		 * childdata once the task is reaped.  A quarantined slot stays
		 * out of service for the run. */
		if (zombie_pids[i] != EMPTY_PIDSLOT) {
			pending++;
		} else if (!zombie_quarantined[i]) {
			clean_childdata(children[i]);
			reset_child_rings(i);
		}

		/* Parent-local per-slot arrays are persistent across epochs
		 * (allocated once in main_loop) -- clear the stale entries
		 * the previous epoch left behind. */
		if (pidstatfiles[i] >= 0) {
			close(pidstatfiles[i]);
			pidstatfiles[i] = -1;
		}
		spawn_times[i] = 0;
	}

	/* Race leases do not outlive the epoch that claimed them: a slot
	 * child killed mid-run would otherwise deny the next epoch's
	 * first window until the lease expired, and a lease is only
	 * concurrency, expiring in seconds anyway.  The unreapable
	 * debit stays -- nothing at a boundary proves a D-state task
	 * was reaped, and clearing it would re-admit the accumulation
	 * it bounds. */
	for (i = 0; i < RACE_INFLIGHT_MAX; i++)
		__atomic_store_n(&shm->race_inflight[i], 0, __ATOMIC_RELEASE);

	/* Recount the gauge from zombie_pids[], the state it summarises,
	 * rather than trust its shm copy, which a stray child write can
	 * move and the stats report. */
	__atomic_store_n(&shm->stats.zombie_reaper.slots_pending, pending,
			 __ATOMIC_RELAXED);

	/* Quarantined slots stay out of service for the rest of the run. */
	live_child_slots = max_children -
		count_quarantined_in_range(0, max_children);

	reseed();
	return true;
}

/*
 * Something potentially bad happened. Alert all processes by setting appropriate shm vars.
 * (not always 'bad', reaching max count for eg is one example).
 *
 * A failure reason always lands.  A clean one never replaces a failure,
 * and EXIT_EPOCH_DONE, which restarts the fleet, claims only a running
 * run, so a stop or run limit that landed first, on the same tick or by
 * a child's hand, still ends the run.  Returns whether @reason is the
 * published reason now.
 */
bool panic(int reason)
{
	enum exit_reasons cur = __atomic_load_n(&shm->exit_reason,
						__ATOMIC_ACQUIRE);

	__atomic_store_n(&shm->spawn_no_more, true, __ATOMIC_RELEASE);
	do {
		if (exit_reason_is_clean(reason) && cur != STILL_RUNNING &&
		    (reason == EXIT_EPOCH_DONE || !exit_reason_is_clean(cur)))
			return false;
	} while (!__atomic_compare_exchange_n(&shm->exit_reason, &cur, reason,
					      false, __ATOMIC_RELEASE,
					      __ATOMIC_ACQUIRE));
	return true;
}
