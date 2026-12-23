/*
 * Self-check for reset_epoch_state() (main/loop.c) against the parked
 * slot lifecycle in main/reap-zombie.c.  A zombie-pending or quarantined
 * slot must come out of an epoch reset still parked: nothing at the
 * boundary proves its task is gone.  Forked children held in pause()
 * stand in for tasks the kernel has not released.  The reset must also
 * disarm fork_children()'s spawn-stall deadline and zero the running
 * count, and reseed every window-start snapshot a strategy rotation
 * reseeds, so the first window of the epoch is credited only what its arm
 * earns after the reset.
 */

#include <signal.h>
#include <stdint.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "child.h"		/* struct childdata */
#include "debug.h"		/* BUG */
#include "kcov.h"		/* kcov_shm */
#include "main-internal.h"
#include "pids.h"
#include "shm.h"
#include "stats.h"
#include "strategy.h"		/* STRATEGY_RANDOM */
#include "trinity.h"		/* reset_epoch_state */
#include "utils.h"		/* waitpid_eintr */

#include "fake_parent.h"

/* The bound the zombie reaper documents, ZOMBIE_REAP_TIMEOUT_SEC in
 * main/reap-zombie.c. */
#define ZOMBIE_REAP_TIMEOUT_SEC	300

/*
 * End the epoch the way main_loop() does and reset at the boundary the
 * way epoch_loop() does.  A reset only follows an epoch that ended on its
 * own, so the suites below that look at what the reset leaves behind start
 * from here.
 */
static void reset_at_boundary(void)
{
	panic(EXIT_EPOCH_DONE);
	if (!reset_epoch_state())
		BUG("epoch reset: refused to reset after an epoch that ended on its own");
	if (__atomic_load_n(&shm->exit_reason, __ATOMIC_RELAXED) != STILL_RUNNING)
		BUG("epoch reset: left the run stopping after a finished epoch");
}

/* Park @slot the way park_surviving_children() does at shutdown. */
static pid_t park_slot(unsigned int slot)
{
	pid_t pid = fake_hold_task(0);

	register_zombie_slot(slot, pid, "unkillable (D-state)");
	if (zombie_pids[slot] != pid)
		BUG("epoch reset: register_zombie_slot did not park the slot");
	return pid;
}

/* A parked task that outlives the zombie reap timeout. */
static pid_t quarantine_slot(unsigned int slot)
{
	pid_t pid = park_slot(slot);

	zombie_since[slot] -= 86400;
	process_zombie_pending();
	if (!zombie_quarantined[slot])
		BUG("epoch reset: an expired zombie was not quarantined");
	return pid;
}

/* The reset reinitialised every slot but @parked, and a fresh child
 * cannot be given @parked. */
static void check_parked_through_reset(unsigned int parked)
{
	unsigned int i;

	for_each_child(i) {
		unsigned int want = (i == parked) ? 0 : 1;

		if (fake_slot_log[i].cleaned != want ||
		    fake_slot_log[i].ring_reset != want ||
		    fake_slot_log[i].stats_ring_reset != want)
			BUG("epoch reset: reinitialised the wrong slots");
		if (i != parked)
			pids[i] = getpid();
	}
	if (find_free_childno(NULL) != CHILD_NOT_FOUND)
		BUG("epoch reset: a parked slot is free for a fresh child");
	for_each_child(i)
		pids[i] = EMPTY_PIDSLOT;
}

/* process_zombie_pending() finished @slot's deferred reap: bug-log
 * classification with the parked pid, the SysV drains, the refill,
 * and release of the slot. */
static void check_deferred_reap(unsigned int slot, pid_t pid)
{
	if (fake_slot_log[slot].classified_pid != pid ||
	    fake_slot_log[slot].sysv_drained != 3 ||
	    fake_slot_log[slot].replaced != 1)
		BUG("epoch reset: a carried-over slot skipped its deferred reap");
	if (zombie_pids[slot] != EMPTY_PIDSLOT ||
	    shm->stats.zombie_reaper.slots_pending != 0)
		BUG("epoch reset: a reaped slot was not released");
}

/* A slot parked at shutdown keeps its deferred reap into the next
 * epoch, here through the waitpid(pid) that process_zombie_pending()
 * issues itself. */
static void zombie_pending_survives_reset(void)
{
	siginfo_t si;
	time_t since;
	pid_t pid;

	fake_parent_reset();
	pid = park_slot(3);
	since = zombie_since[3];

	/* A stray child write to the gauge; left at 0 it would stop
	 * process_zombie_pending() from ever walking the slots. */
	shm->stats.zombie_reaper.slots_pending = 0;

	reset_at_boundary();

	if (zombie_pids[3] != pid || zombie_since[3] != since)
		BUG("epoch reset: a zombie-pending slot was recycled");
	if (shm->stats.zombie_reaper.slots_pending != 1)
		BUG("epoch reset: slots_pending disagrees with zombie_pids[]");
	if (live_child_slots != FAKE_NR_CHILDREN)
		BUG("epoch reset: live_child_slots left out a zombie-pending slot");
	check_parked_through_reset(3);

	/* Exit without being reaped: process_zombie_pending() reaps it. */
	if (kill(pid, SIGKILL) != 0 ||
	    waitid(P_PID, pid, &si, WEXITED | WNOWAIT) != 0)
		BUG("epoch reset: cannot release the held task");
	process_zombie_pending();

	check_deferred_reap(3, pid);
}

/* process_zombie_pending() walks zombie_pids[] on every call.  The
 * slots_pending gauge in shm is for display, and a stray child write that
 * zeroes it must not hide a parked slot from the walk, which recounts
 * the gauge. */
static void zeroed_gauge_does_not_hide_a_parked_slot(void)
{
	siginfo_t si;
	pid_t pid;

	fake_parent_reset();
	pid = park_slot(3);

	shm->stats.zombie_reaper.slots_pending = 0;
	process_zombie_pending();

	if (zombie_pids[3] != pid)
		BUG("zombie reaper: retired a slot whose task is still held");
	if (shm->stats.zombie_reaper.slots_pending != 1)
		BUG("zombie reaper: the walk left the gauge off the parked slots");

	/* Exit without being reaped: process_zombie_pending() reaps it. */
	shm->stats.zombie_reaper.slots_pending = 0;
	if (kill(pid, SIGKILL) != 0 ||
	    waitid(P_PID, pid, &si, WEXITED | WNOWAIT) != 0)
		BUG("zombie reaper: cannot release the held task");
	process_zombie_pending();

	check_deferred_reap(3, pid);
}

/* The timeout is checked in the same walk, so a zeroed gauge must not
 * keep a task the kernel never releases from being quarantined. */
static void zeroed_gauge_does_not_hide_an_expired_slot(void)
{
	pid_t pid;

	fake_parent_reset();
	pid = park_slot(5);

	shm->stats.zombie_reaper.slots_pending = 0;
	zombie_since[5] -= 86400;
	process_zombie_pending();

	if (!zombie_quarantined[5])
		BUG("zombie reaper: a zeroed gauge kept an expired slot from quarantine");
	if (shm->stats.zombie_reaper.slots_pending != 0)
		BUG("zombie reaper: the gauge counts a quarantined slot");

	kill(pid, SIGKILL);
	(void)waitpid_eintr(pid, NULL, 0);
}

/*
 * A parked task that outlives the zombie reap timeout is quarantined, not
 * recycled: its slot gets no replacement child, and none of the cleanup a
 * confirmed death runs, since the task may still be running in the
 * kernel.  The reaper counts it as timed out and quarantined, not as
 * reaped.
 */
static void expired_slot_is_quarantined_not_recycled(void)
{
	const struct fake_slot_log *log = &fake_slot_log[5];
	pid_t pid;

	fake_parent_reset();
	pid = quarantine_slot(5);

	if (log->replaced != 0)
		BUG("zombie reaper: refilled the slot of a task the kernel never released");
	if (log->classified_pid != 0 || log->sysv_drained != 0)
		BUG("zombie reaper: cleaned up after a task the kernel never released");
	if (shm->stats.zombie_reaper.timed_out != 1 ||
	    shm->stats.zombie_reaper.quarantined != 1 ||
	    shm->stats.zombie_reaper.reaped != 0)
		BUG("zombie reaper: a quarantine was not counted as one");

	kill(pid, SIGKILL);
	(void)waitpid_eintr(pid, NULL, 0);
}

/*
 * A task that has been parked one second short of the bound is still
 * pending, and one that has waited it out is quarantined.  The fake clock
 * keeps the seconds from moving under the test.
 */
static void parked_slot_waits_out_the_timeout(void)
{
	pid_t pid;

	fake_parent_reset();
	fake_clock_start();
	pid = park_slot(5);

	zombie_since[5] -= ZOMBIE_REAP_TIMEOUT_SEC - 1;
	process_zombie_pending();
	if (zombie_quarantined[5] || zombie_pids[5] != pid)
		BUG("zombie reaper: quarantined a task before the timeout");

	zombie_since[5] -= 1;
	process_zombie_pending();
	if (!zombie_quarantined[5])
		BUG("zombie reaper: did not quarantine a task at the timeout");

	kill(pid, SIGKILL);
	(void)waitpid_eintr(pid, NULL, 0);
}

/* The usual case next epoch: the waitpid(-1) drain in handle_children()
 * reaps the exited task as an untracked pid first, and
 * process_zombie_pending() must still retire the slot on ECHILD. */
static void carried_slot_reaped_by_drain(void)
{
	pid_t pid;

	fake_parent_reset();
	pid = park_slot(3);

	reset_at_boundary();

	kill(pid, SIGKILL);
	(void)waitpid_eintr(pid, NULL, 0);
	process_zombie_pending();

	check_deferred_reap(3, pid);
}

static void quarantined_slot_survives_reset(void)
{
	pid_t pid;

	fake_parent_reset();
	pid = quarantine_slot(5);

	reset_at_boundary();

	if (!zombie_quarantined[5])
		BUG("epoch reset: a quarantined slot went back into service");
	if (live_child_slots != FAKE_NR_CHILDREN - 1)
		BUG("epoch reset: live_child_slots counts a quarantined slot");
	if (shm->stats.zombie_reaper.slots_pending != 0)
		BUG("epoch reset: slots_pending counts a quarantined slot");
	check_parked_through_reset(5);

	kill(pid, SIGKILL);
	(void)waitpid_eintr(pid, NULL, 0);
}

/* zombie_quarantine_threshold() is max(16 / 8, 2) = 2 for this fleet:
 * one quarantine in each of two epochs reaches it. */
static void quarantine_threshold_spans_epochs(void)
{
	pid_t first, second;

	fake_parent_reset();
	first = quarantine_slot(5);
	if (__atomic_load_n(&shm->exit_reason, __ATOMIC_RELAXED) != STILL_RUNNING)
		BUG("epoch reset: one quarantine tripped a threshold of two");

	reset_at_boundary();

	second = quarantine_slot(7);
	if (__atomic_load_n(&shm->exit_reason, __ATOMIC_RELAXED) !=
	    EXIT_KERNEL_STUCK)
		BUG("epoch reset: the quarantine threshold restarted at the boundary");

	kill(first, SIGKILL);
	(void)waitpid_eintr(first, NULL, 0);
	kill(second, SIGKILL);
	(void)waitpid_eintr(second, NULL, 0);

	/* Undo the panic so later suites do not inherit a stopping run. */
	fake_parent_reset();
}

/* A one-child fleet never reaches the threshold of two, so the run
 * must stop once its only slot is quarantined. */
static void last_slot_quarantined_stops(void)
{
	pid_t pid;

	fake_parent_reset();
	max_children = 1;
	live_child_slots = 1;

	pid = quarantine_slot(0);
	if (live_child_slots != 0)
		BUG("epoch reset: quarantining the only slot left a live slot");
	if (__atomic_load_n(&shm->exit_reason, __ATOMIC_RELAXED) !=
	    EXIT_KERNEL_STUCK)
		BUG("epoch reset: a fleet with no live slot kept running");

	kill(pid, SIGKILL);
	(void)waitpid_eintr(pid, NULL, 0);

	fake_parent_reset();
}

/* Spawns that kept failing to the end of an epoch leave a stall
 * deadline armed and long past.  Kept, it would open the next epoch's
 * barrier at that epoch's first failed spawn. */
static void stall_deadline_cleared(void)
{
	fake_parent_reset();
	spawn_stall_deadline = 1;

	reset_at_boundary();

	if (spawn_stall_deadline != 0)
		BUG("epoch reset: kept the last epoch's spawn-stall deadline");
}

/* No child is running at the boundary, so a mirror a stray write moved
 * over the epoch is brought back to zero, not carried into the next. */
static void running_mirror_zeroed(void)
{
	fake_parent_reset();
	shm->running_childs = 7;

	reset_at_boundary();

	if (shm->running_childs != 0)
		BUG("epoch reset: kept the last epoch's running count");
}

/* A child can overwrite the ring pointers in its childdata.  The reset
 * must not write through them, must leave the next occupant pointing at
 * the rings the parent allocated, and must keep out of a parked slot,
 * whose task may still be writing. */
static void scribbled_ring_pointers_healed(void)
{
	struct fd_event_ring *wild_fd = (struct fd_event_ring *)(uintptr_t)0x41414141;
	struct stats_ring *wild_stats = (struct stats_ring *)(uintptr_t)0x41414141;
	pid_t pid;

	fake_parent_reset();
	pid = park_slot(3);
	children[3]->fd_event_ring = wild_fd;
	children[3]->stats_ring = wild_stats;
	children[4]->fd_event_ring = wild_fd;
	children[4]->stats_ring = wild_stats;

	reset_at_boundary();

	if (fake_stray_ring_init != 0)
		BUG("epoch reset: wrote through a scribbled ring pointer");
	if (children[4]->fd_event_ring != expected_fd_event_rings[4] ||
	    children[4]->stats_ring != expected_stats_rings[4])
		BUG("epoch reset: left a scribbled ring pointer in a reset slot");
	if (children[3]->fd_event_ring != wild_fd ||
	    children[3]->stats_ring != wild_stats)
		BUG("epoch reset: touched the ring pointers of a parked slot");
	check_parked_through_reset(3);

	kill(pid, SIGKILL);
	(void)waitpid_eintr(pid, NULL, 0);
}

/*
 * main_stop_handler() ends in panic(), and it lets a stop replace a clean
 * reason like EXIT_EPOCH_DONE.  One that lands after epoch_loop() read
 * EXIT_EPOCH_DONE and before the reset must still end the run, and the
 * reset it was about to make must leave the run as the stop found it.
 */
static void stop_at_boundary_survives(void)
{
	unsigned int i;

	fake_parent_reset();
	panic(EXIT_EPOCH_DONE);
	panic(EXIT_USER_REQUEST);

	if (reset_epoch_state())
		BUG("epoch reset: started a new epoch over a stop that landed at the boundary");

	if (__atomic_load_n(&shm->exit_reason, __ATOMIC_RELAXED) !=
	    EXIT_USER_REQUEST)
		BUG("epoch reset: overwrote a stop that landed at the boundary");
	if (!__atomic_load_n(&shm->spawn_no_more, __ATOMIC_RELAXED))
		BUG("epoch reset: reopened spawning for a run that is stopping");
	for_each_child(i) {
		if (fake_slot_log[i].cleaned != 0)
			BUG("epoch reset: reinitialised a slot of a run that is stopping");
	}

	/* Undo the panic so later suites do not inherit a stopping run. */
	fake_parent_reset();
}

/*
 * A strategy rotation reseeds every window-start snapshot from the counters
 * of the arm it switches to.  The reset starts the epoch's first window for
 * the arm that is current across the boundary, so it reseeds them all as
 * well: each snapshot starts stale, as the unclosed tail of the epoch that
 * ended leaves it, and must come out at its arm's counter.  Left behind, a
 * snapshot credits the new epoch's first window with that tail.
 */
static void reset_reseeds_every_window_start(void)
{
	const int arm = STRATEGY_RANDOM;
	struct transition_edge_stats *te = &shm->stats.transition_edge;
	struct kcov_shared *kcov = calloc(1, sizeof(*kcov));
	const int saved_arm = __atomic_load_n(&shm->current_strategy,
					      __ATOMIC_RELAXED);
	const struct transition_edge_stats saved_te = *te;

	if (kcov == NULL)
		BUG("epoch reset: no kcov shared state");
	fake_parent_reset();
	kcov_shm = kcov;
	__atomic_store_n(&shm->current_strategy, arm, __ATOMIC_RELAXED);
	shm->pc_edge_calls_by_strategy[arm] = 101;
	shm->pc_edge_count_by_strategy[arm] = 102;
	shm->bandit_cmp_new_constants[arm] = 103;
	te->calls_by_strategy[arm] = 104;
	te->count_by_strategy[arm] = 105;
	kcov->kmsg.kmsg_warn_fires = 106;

	shm->pc_edge_calls_at_window_start = 1;
	shm->pc_edge_count_at_window_start = 1;
	shm->bandit_cmp_at_window_start = 1;
	te->calls_at_window_start = 1;
	te->count_at_window_start = 1;
	shm->kmsg_warn_fires_at_window_start = 1;

	reset_at_boundary();

	if (shm->pc_edge_calls_at_window_start != 101 ||
	    shm->pc_edge_count_at_window_start != 102 ||
	    shm->bandit_cmp_at_window_start != 103)
		BUG("epoch reset: the edge and CMP window starts were not reseeded");
	if (te->calls_at_window_start != 104 ||
	    te->count_at_window_start != 105)
		BUG("epoch reset: the transition window starts were not reseeded");
	if (shm->kmsg_warn_fires_at_window_start != 106)
		BUG("epoch reset: the WARN window start was not reseeded");

	/* A current_strategy no arm has is a wild write: the reseed takes
	 * the default arm's counters, and reads none past the arrays. */
	__atomic_store_n(&shm->current_strategy, NR_STRATEGIES + 3,
			 __ATOMIC_RELAXED);
	shm->pc_edge_calls_by_strategy[STRATEGY_HEURISTIC] = 201;
	shm->pc_edge_calls_at_window_start = 1;
	reset_at_boundary();
	if (shm->pc_edge_calls_at_window_start != 201)
		BUG("epoch reset: a wild current_strategy was not read as the default arm");

	__atomic_store_n(&shm->current_strategy, saved_arm, __ATOMIC_RELAXED);
	shm->pc_edge_calls_by_strategy[STRATEGY_HEURISTIC] = 0;
	shm->pc_edge_calls_by_strategy[arm] = 0;
	shm->pc_edge_count_by_strategy[arm] = 0;
	shm->bandit_cmp_new_constants[arm] = 0;
	*te = saved_te;
	shm->pc_edge_calls_at_window_start = 0;
	shm->pc_edge_count_at_window_start = 0;
	shm->bandit_cmp_at_window_start = 0;
	shm->kmsg_warn_fires_at_window_start = 0;
	kcov_shm = NULL;
	free(kcov);
}

void epoch_reset_self_check(void);
void epoch_reset_self_check(void)
{
	stop_at_boundary_survives();
	zombie_pending_survives_reset();
	zeroed_gauge_does_not_hide_a_parked_slot();
	zeroed_gauge_does_not_hide_an_expired_slot();
	parked_slot_waits_out_the_timeout();
	expired_slot_is_quarantined_not_recycled();
	carried_slot_reaped_by_drain();
	quarantined_slot_survives_reset();
	quarantine_threshold_spans_epochs();
	last_slot_quarantined_stops();
	stall_deadline_cleared();
	running_mirror_zeroed();
	scribbled_ring_pointers_healed();
	reset_reseeds_every_window_start();
}
