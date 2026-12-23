#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>


#include "child.h"
#include "debug.h"
#include "fd.h"
#include "grandchild.h"
#include "kcov.h"
#include "kmsg-monitor.h"
#include "locks.h"
#include "objects.h"
#include "pids.h"
#include "pidstat-probe.h"
#include "pre_crash_ring.h"
#include "random.h"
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

#include "kernel/fcntl.h"
static void handle_child(int childno, pid_t childpid, int childstatus);

/* Parent-local array of /proc/<pid>/stat file descriptors, indexed by
 * childno.  Kept out of shared memory so children's stray writes can't
 * corrupt them.  -1 means no open fd for that slot. */
int *pidstatfiles;

time_t *spawn_times;

/*
 * reap_child: Remove all references to a running child.
 *
 * Called from:
 * 1. reap_dead_kids() and kill_all_kids(), for a pid that no longer exists.
 * 2. handle_child(), when the child exits.
 * 3. register_zombie_slot(), which the reaper's signal and stop paths,
 *    the watchdog and the shutdown wait use to retire a slot or park it.
 */
void reap_child(struct childdata *child, int childno, bool child_dead)
{
	unsigned int wedge_nr;
	pid_t pid;

	if (child == NULL)
		return;
	/* Don't reap a child again */
	pid = __atomic_load_n(&pids[childno], __ATOMIC_ACQUIRE);
	if (pid == EMPTY_PIDSLOT)
		return;
	/* SHADOW-ONLY wedge accounting close-out.  If
	 * latch_wedge_accounting() latched this child as wedged, add the
	 * time since wedge_start_tp (the child's last progress, so the
	 * whole window the slot was unreusable) to both
	 * syscall_wedge.total_us[wedge_nr][wedge_do32] and
	 * childop.wedge_total_us[wedge_op_type] before the slot is
	 * recycled.  Both ends are CLOCK_MONOTONIC so an NTP step cannot
	 * make the elapsed time negative, and elapsed_us stays 0 when a
	 * torn read of the start timestamp looks like it is in the future,
	 * so the unsigned subtraction cannot wrap.  The latch already
	 * clamps the childop index on capture; the range check below is
	 * belt-and-braces.  Clear the latch so no later path accounts the
	 * same wedge twice (clean_childdata() clears it again for the next
	 * occupant).  childdata is shared memory: the wedge_nr that passed
	 * the bound check is the one that indexes. */
	wedge_nr = child->wedge_nr;
	if (child->wedge_accounted && wedge_nr < MAX_NR_SYSCALL) {
		struct timespec now;
		unsigned long long elapsed_us = 0;
		unsigned int wop;

		clock_gettime(CLOCK_MONOTONIC, &now);
		if (now.tv_sec > child->wedge_start_tp.tv_sec ||
		    (now.tv_sec == child->wedge_start_tp.tv_sec &&
		     now.tv_nsec >= child->wedge_start_tp.tv_nsec)) {
			long long sec = (long long)now.tv_sec -
					(long long)child->wedge_start_tp.tv_sec;
			long long nsec = (long long)now.tv_nsec -
					 (long long)child->wedge_start_tp.tv_nsec;
			elapsed_us = (unsigned long long)(sec * 1000000LL +
							  nsec / 1000LL);
		}
		/* Gate the per-syscall total_us close-out on
		 * CHILD_OP_SYSCALL for the same reason as the count bump
		 * above: wedge_nr is only meaningful for syscall childops.
		 * The per-childop total_us close-out stays unconditional
		 * (range-checked wop is the authoritative axis). */
		if (child->wedge_op_type == CHILD_OP_SYSCALL) {
			__atomic_add_fetch(&shm->stats.syscall_wedge.total_us[wedge_nr][child->wedge_do32 != 0],
					   elapsed_us, __ATOMIC_RELAXED);
		}

		wop = (unsigned int)child->wedge_op_type;
		if (wop < NR_CHILD_OP_TYPES) {
			__atomic_add_fetch(&shm->stats.childop.wedge_total_us[wop],
					   elapsed_us, __ATOMIC_RELAXED);
		}
		child->wedge_accounted = false;
	}

	child->tp = (struct timespec){ .tv_sec = 0, .tv_nsec = 0 };
	child->kill_in_flight = false;

	unsigned int cur;
	do {
		cur = __atomic_load_n(&shm->running_childs, __ATOMIC_RELAXED);
		if (cur == 0)
			break;
	} while (!__atomic_compare_exchange_n(&shm->running_childs, &cur, cur - 1,
					       0, __ATOMIC_RELAXED, __ATOMIC_RELAXED));

	/* Surface any stamped beacon while pids[childno] still holds the
	 * real pid and the pre-crash ring is still intact.  dump_child_fault_beacon
	 * reads pids[childno] for the FAULT!/BUG! output lines and reads
	 * the pre-crash ring for the breadcrumb hash in the FAULT! aggregation
	 * key.  Clearing pids[] first produces a stale pid in the FAULT! line;
	 * resetting the ring first zeros head so the breadcrumb loop runs 0
	 * iterations regardless of what the child actually executed.  Both bugs
	 * affect the exact fast-dying class the beacon was added to catch.
	 * Dump here, before either destructive store, and before the .written
	 * edge-trigger is zeroed below.  The bottom-of-main-loop poll also
	 * calls dump_child_fault_beacon; the fault_beacon_dumped cmpxchg gate
	 * makes this call idempotent against that path so it is safe even if
	 * both paths see the beacon. */
	dump_child_fault_beacon(child, childno);
	/* A child that faulted in the race op leaves the grandchild
	 * unnamed by the beacon, whose syscall record is stale.  Crash
	 * only, and only while the op is race: routine deaths and a
	 * later syscall's fault get no stale stamp.  The poll may have
	 * dumped the beacon on an earlier tick; this line names the
	 * child and pid itself either way. */
	if (child->op_type == CHILD_OP_RACE_GRANDCHILD &&
	    __atomic_load_n(&child->fault_beacon.written,
			    __ATOMIC_ACQUIRE) != 0) {
		char stamp[192];

		if (race_stamp_snprintf(stamp, sizeof(stamp), child) > 0)
			outputerr("FAULT!: child %d pid %d last race stamp:%s\n",
				  childno, pid, stamp);
	}
	/*
	 * Classify the on-disk bug log once the child has exited.  Pass pid
	 * explicitly -- captured from pids[childno] above -- so the zombie-
	 * deferred path in process_zombie_pending() can also call with the
	 * original pid after pids[childno] is already EMPTY_PIDSLOT.
	 * Skip when child_dead is false: the child may still be writing its
	 * log; process_zombie_pending() calls classify_child_buglog() once
	 * waitpid confirms the task is gone (the authoritative deferred site).
	 */
	if (child_dead)
		classify_child_buglog(child, pid);

	__atomic_store_n(&pids[childno], EMPTY_PIDSLOT, __ATOMIC_RELEASE);

	/* A child that died holding a pool lock leaked the held_count its
	 * acquire took: have the next check_all_locks() sweep recount it. */
	slots_reaped++;

	/* Empty the per-child pre-crash ring.  The forensic dump above has
	 * already consumed the ring contents; reset head to 0 so the slot's
	 * next occupant publishes its first entry into a clean ring.  A
	 * deferred reap's child may still write one more entry: see
	 * pre_crash_ring_reset(). */
	pre_crash_ring_reset(&child->pre_crash);

	/* Drop the slot's bug-backtrace snapshot too.  The ~520 B struct
	 * fits inside one page, so no MADV_DONTNEED is needed; zeroing
	 * .count is sufficient -- any frame addresses left in frames[]
	 * are unreachable once count=0.  bug_dumped is cleared in
	 * clean_childdata alongside hit_bug for the fresh occupant. */
	__atomic_store_n(&child->bug_backtrace.count, 0, __ATOMIC_RELAXED);

	/* Same treatment for the signal-time fault beacon: zero the
	 * .written edge-trigger so a fresh occupant of this slot doesn't
	 * inherit the previous occupant's signal-death context and
	 * fault_beacon_dumped is cleared in clean_childdata for the new
	 * child.  Any si_addr / fault_ip / fault_sp left in the beacon
	 * are unreachable once .written=0.
	 *
	 * Gated on child_dead for the same reason as shm/msg/sem below:
	 * when child_dead=false the deferred path (process_zombie_pending)
	 * needs .written to remain set so classify_child_buglog can see the
	 * beacon and act on it.  clean_childdata() already zeroes .written
	 * for the next occupant, so the store is redundant on the recycle
	 * path regardless. */
	if (child_dead)
		__atomic_store_n(&child->fault_beacon.written, 0U,
				 __ATOMIC_RELAXED);

	/* Catch the SIGKILL'd-child case where inode_spewer_cleanup()
	 * never ran in the child.  No-op when the dir doesn't exist.  A
	 * deferred reap's task can still make files, so
	 * process_zombie_pending() sweeps again once it is confirmed gone. */
	inode_spewer_reap(pid);
	io_uring_churn_reap(pid);

	/* Same for fuzzed SysV shm segments: a SIGKILL'd/OOM'd child never ran
	 * its OBJ_LOCAL RMID destructor, so RMID them here from the id ring
	 * mirrored into childdata.  Bounds the ~10GB orphaned-shmem OOM.  Gated
	 * on child_dead: the deferred-D-state reap (register_zombie_slot) calls
	 * us on a child that is still alive and could resume and register more
	 * ids, which would race this drain -- that caller passes false and
	 * process_zombie_pending() drains the ring once waitpid confirms death. */
	if (child_dead)
		reap_child_sysv_shm(child);

	/* Same shape for fuzzed SysV message queues: a SIGKILL'd/OOM'd child
	 * skips its OBJ_LOCAL RMID destructor and every queue it created
	 * orphans.  Left unbounded these fill the MSGMNI slot table (~32000)
	 * and all subsequent msgget calls return ENOSPC -- coverage dies.
	 * Same child_dead gating as the shm ring above: the deferred D-state
	 * path passes false and process_zombie_pending() drains after waitpid. */
	if (child_dead)
		reap_child_sysv_msg(child);

	/* Same shape for fuzzed SysV semaphore sets: a SIGKILL'd/OOM'd child
	 * skips its OBJ_LOCAL RMID destructor and every set it created
	 * orphans.  Left unbounded these fill the SEMMNI slot table (~32000)
	 * and all subsequent semget calls return ENOSPC -- coverage dies.
	 * Same child_dead gating as the shm/msg rings above: the deferred
	 * D-state path passes false and process_zombie_pending() drains
	 * after waitpid. */
	if (child_dead)
		reap_child_sysv_sem(child);
}

/* Drain every reapable child via a single bounded waitpid(-1) loop.
 *
 * SIGCHLD is edge-triggered: when N children die between handler
 * invocations the kernel still queues only one signal, so a reap
 * path that reaps one zombie at a time falls behind any time more
 * than one child dies in the same tick.  A per-slot waitpid() walk
 * also depends on pids[] agreeing with kernel reality (stale slot,
 * racy spawn): a zombie whose slot was already cleared by some other
 * path stays unreaped indefinitely because no slot points at it.
 *
 * waitpid(-1) reaps whatever the kernel has, regardless of our
 * bookkeeping.  Loop with WNOHANG until it returns 0 (nothing more
 * pending) or -1 (ECHILD, no children at all — defensive; should
 * not happen while main is fuzzing).  Bound to a sanity cap so a
 * pathological case can't spin here forever.
 *
 * Shared by handle_children() (normal main-loop tick) and
 * reap_dead_kids() (housekeeping/exit path).  Consolidating the
 * drain means a no-exit tick issues one waitpid(-1) syscall
 * instead of one waitpid(pid) probe per occupied slot — at 40Hz
 * with 16 slots that is ~600 syscalls/s reclaimed. */
static unsigned int drain_reapable_children(void)
{
	unsigned int drained;

	for (drained = 0; drained < 64; drained++) {
		pid_t wpid;
		int childstatus;
		int childno;

		wpid = waitpid_eintr(-1, &childstatus, WNOHANG | WUNTRACED | WCONTINUED);
		if (wpid <= 0)
			break;

		childno = find_childno(wpid);
		if (childno != CHILD_NOT_FOUND) {
			handle_child(childno, wpid, childstatus);
		} else {
			/* Reaped a pid we no longer track — its slot was
			 * already cleared by some earlier path but the
			 * kernel hadn't released the task struct yet, OR
			 * the pid belongs to the kmsg-monitor helper which
			 * lives outside the fuzz-child pids[] machinery.
			 * Nothing more to do for the fuzz side; kernel side
			 * is now clean.  Notify the kmsg monitor so it can
			 * clear its cached pid if this was the helper —
			 * otherwise a later stop() would signal a recycled
			 * pid. */
			output(1, "drain_reapable_children: reaped untracked pid %d (status 0x%x)\n",
				wpid, childstatus);
			kmsg_monitor_note_reaped(wpid, childstatus);
		}
	}
	return drained;
}

/* Make sure there's no dead kids lying around.
 * We need to do this in case the oom killer has been killing them,
 * otherwise we end up stuck with no child processes.
 */
void reap_dead_kids(void)
{
	unsigned int i;
	unsigned int reaped = 0;

	if (children == NULL)
		return;

	/* First pass: drain every reapable child via waitpid(-1). */
	reaped += drain_reapable_children();

	/* Second pass: catch slots whose pid is gone but our bookkeeping
	 * never noticed — e.g. the waitpid drain above reaped a slotted pid
	 * via the untracked path, or the child died without routing
	 * through our normal exit accounting.  Without this the slot
	 * stays occupied forever and the spawn path can't refill it. */
	for_each_child(i) {
		pid_t pid;

		pid = __atomic_load_n(&pids[i], __ATOMIC_ACQUIRE);
		if (pid == EMPTY_PIDSLOT)
			continue;
		if (pid_is_valid(pid) == false)
			continue;

		/* pidstatfiles[] is allocated lazily on first entry to
		 * main_loop(), i.e. before anything can occupy a slot, but
		 * the teardown paths can reach here earlier than that. */
		if (pidstatfiles != NULL && pidstatfiles[i] >= 0) {
			if (pidstat_task_gone(pidstatfiles[i]) == true) {
				output(0, "pid %u has disappeared. Reaping.\n", pid);
				close(pidstatfiles[i]);
				pidstatfiles[i] = -1;
				reap_child(children[i], i, true);
				reaped++;
			}
			continue;
		}

		/* No pidstat fd for this slot (open_child_pidstat() fails
		 * soft), so fall back to the pid-number probe.  Only ESRCH
		 * means the pid is gone.  Any other errno is a refusal of a
		 * task that exists, and should not happen to our own child:
		 * a root parent holds CAP_KILL over its children's user
		 * namespaces, and a child cannot change its real or saved uid
		 * away from a same-uid parent's.  What can still refuse is a
		 * root parent that lost CAP_KILL (a capability drop, or a
		 * security module's capable hook) or a security_task_kill()
		 * hook.  Log it and leave the slot to the waitpid drain. */
		if (kill(pid, 0) != 0) {
			if (errno == ESRCH) {
				output(0, "pid %u has disappeared. Reaping.\n", pid);
				reap_child(children[i], i, true);
				reaped++;
			} else {
				output(1, "pid %u: kill probe failed: %s\n", pid,
					strerror(errno));
			}
		}
	}

	if (reaped != 0)
		output(1, "Reaped %d dead children\n", reaped);
}

/*
 * Slots that hold a pid, counted from pids[], which the children cannot
 * write.  The parent decides from this and not from shm->running_childs,
 * which they can: a stray write that lowers it hides live children from
 * the reaper and sends the refill looking for a slot that is not there,
 * and one that raises it stops the refill.  That field stays as the
 * mirror syscalls/process/fork.c reads.
 */
unsigned int count_running_children(void)
{
	unsigned int i;
	unsigned int running = 0;

	for_each_child(i) {
		if (__atomic_load_n(&pids[i], __ATOMIC_RELAXED) != EMPTY_PIDSLOT)
			running++;
	}
	return running;
}

void kill_all_kids(void)
{
	unsigned int i;
	int children_seen = 0;

	__atomic_store_n(&shm->spawn_no_more, true, __ATOMIC_RELEASE);

	reap_dead_kids();

	if (pidmap_empty())
		return;

	/* Ok, some kids are still alive. 'help' them along with a SIGKILL */
	for_each_child(i) {
		pid_t pid;

		pid = __atomic_load_n(&pids[i], __ATOMIC_RELAXED);
		if (pid == EMPTY_PIDSLOT)
			continue;

		/* if we find corruption, just skip over it. */
		if (pid_is_valid(pid) == false)
			continue;

		/* Disqualify a recycled pid before anything signals it:
		 * pid_alive() below can only vouch for the pid *number*, so
		 * once the kernel has handed that number to an unrelated
		 * process it reports our dead child as alive and the SIGKILL
		 * goes to a stranger.  The slot's pidstat fd is pinned to the
		 * task we spawned, so it cannot be fooled that way. */
		if (pidstatfiles != NULL && pidstat_task_gone(pidstatfiles[i]) == true) {
			close(pidstatfiles[i]);
			pidstatfiles[i] = -1;
			reap_child(children[i], i, true);
			continue;
		}

		/* A slot without a pidstat fd is judged and signalled by
		 * number.  The number cannot have been reused: a child we
		 * have not reaped keeps its pid even as a zombie, and every
		 * reap clears the slot in reap_child() in the same step, so
		 * an occupied slot names a child of ours not yet reaped. */
		if (pid_alive(pid) == true) {
			kill_pid(pid);
			children_seen++;
		} else {
			/* check we don't have anything stale in the pidlist */
			if (pidstatfiles != NULL && pidstatfiles[i] >= 0) {
				close(pidstatfiles[i]);
				pidstatfiles[i] = -1;
			}
			reap_child(children[i], i, true);
		}
	}

	if (children_seen == 0)
		__atomic_store_n(&shm->running_childs, 0, __ATOMIC_RELAXED);

	/* Check that no dead children hold locks.  Bound the loop: a child
	 * stuck in D-state can hold a lock indefinitely; after 10 iterations
	 * force-bust any remaining locks so we don't spin forever. */
	for (i = 0; check_all_locks() == true && i < 10; i++)
		reap_dead_kids();
	if (check_all_locks() == true) {
		force_bust_lock(&shm->syscalltable_lock);
	}
}

/*
 * This is only ever used by the main process, so we cache the fd for
 * each child there, to save having to constantly reopen it.
 */
int open_child_pidstat(pid_t target)
{
	char filename[80];

	snprintf(filename, sizeof(filename), "/proc/%d/stat", target);

	return TEMP_FAILURE_RETRY(open(filename, O_RDONLY | O_CLOEXEC));
}

char get_pid_state(int childno)
{
	char buf[256];
	char state = '?';
	char *p;
	int fd;
	ssize_t n;

	if (mypid() != mainpid)
		BUG("get_pid_state can only be called from main!\n");

	fd = pidstatfiles[childno];
	if (fd < 0)
		return '?';

	/* The /proc/<pid>/stat line is "pid (comm) state ...".  comm may
	 * itself contain spaces or ')' (a task can rename itself via
	 * prctl(PR_SET_NAME)), so a field-based parse on whitespace will
	 * read the wrong byte.  comm is the only field wrapped in parens,
	 * so the LAST ')' in the line reliably terminates it and the
	 * state char sits two bytes after it.  pread keeps this poll
	 * allocation-free; the parent reap loop hits it once per child
	 * per cycle. */
	n = TEMP_FAILURE_RETRY(pread(fd, buf, sizeof(buf) - 1, 0));
	if (n <= 0)
		return '?';
	buf[n] = '\0';

	p = strrchr(buf, ')');
	if (p != NULL && (p - buf) + 2 < n)
		state = p[2];
	return state;
}

static void handle_childsig(int childno, int childstatus)
{
	int __sig;
	pid_t pid = __atomic_load_n(&pids[childno], __ATOMIC_ACQUIRE);

	if (children == NULL)
		return;

	__sig = WTERMSIG(childstatus);

	switch (__sig) {
	case SIGALRM:
		debugf("got a alarm signal from child %d (pid %d)\n", childno, pid);
		register_zombie_slot(childno, pid, "killed by a signal");
		return;
	case SIGFPE:
	case SIGSEGV:
	case SIGKILL:
	case SIGPIPE:
	case SIGABRT:
	case SIGBUS:
	case SIGILL:
		debugf("got a signal from child %d (pid %d) (%s)\n",
				childno, pid, strsignal(WTERMSIG(childstatus)));
		register_zombie_slot(childno, pid, "killed by a signal");
		return;

	default:
		if (__sig >= SIGRTMIN) {
			debugf("Child %d got RT signal (%d).\n", pid, __sig);
		} else {
			debugf("** Child got an unhandled signal (%d)\n", WTERMSIG(childstatus));
		}
		register_zombie_slot(childno, pid, "killed by a signal");
		return;
	}
}

static void handle_child(int childno, pid_t childpid, int childstatus)
{
	switch (childpid) {
	case 0:
		break;

	case -1:
		break;

	default:
		if (children == NULL)
			break;

		if (WIFEXITED(childstatus)) {
			struct childdata *child = children[childno];

			debugf("Child %d (pid:%u) exited after %ld operations.\n",
				childno, childpid, child->op_nr);

			/*
			 * A real fault arrives here, not in the WIFSIGNALED
			 * arm below.  escalate_fault() ends a non-debug child
			 * with _exit(EXIT_SUCCESS) so the reaper sees a clean
			 * exit, which means the only crashes the canary queue
			 * ever saw were the ones whose fault handler a fuzzed
			 * rt_sigaction had already replaced.  Outside -D a
			 * crash-looping childop was therefore never demoted.
			 *
			 * The fault beacon is what distinguishes the two: the
			 * child stamps it from child_fault_handler before it
			 * exits.  Read it before reap_child(), which clears
			 * written.  The exit code deliberately stays
			 * EXIT_SUCCESS -- reap-fastdie.c keeps that value out
			 * of the fast-die ring on purpose.
			 */
			if (__atomic_load_n(&child->fault_beacon.written,
					    __ATOMIC_ACQUIRE) != 0)
				canary_queue_on_crash(childno,
						      child->fault_beacon.signo);

			record_reap(childno, childstatus);
			reap_child(children[childno], childno, true);
			if (pidstatfiles[childno] >= 0)
				close(pidstatfiles[childno]);
			pidstatfiles[childno] = -1;

			replace_child(childno);
			break;

		} else if (WIFSIGNALED(childstatus)) {
			int sig = WTERMSIG(childstatus);

			/* Feed canary attribution.  Only SIGSEGV/SIGBUS/SIGILL/
			 * SIGABRT count as canary-relevant crashes; the queue
			 * filters them internally.  Reads child->op_type out of
			 * the shared childdata slot, which the child stamped on
			 * its last iteration via the dedicated-alt-op stamp path
			 * (assign_dedicated_alt_op) -- the parent is the sole
			 * reader and is consulting it post-mortem, so no
			 * coherence work is needed. */
			canary_queue_on_crash(childno, sig);
			record_reap(childno, childstatus);
			handle_childsig(childno, childstatus);
		} else if (WIFSTOPPED(childstatus)) {
			/*
			 * A group stop: the parent never ptraces its children,
			 * so waitpid() reports no other kind.  Once a child has
			 * run setsid() its process group is orphaned, and the
			 * kernel's get_signal() discards SIGTSTP, SIGTTIN and
			 * SIGTTOU there, so only SIGSTOP stops it.  The
			 * job-control signals can only catch a child that has
			 * not got that far, which the watchdog would never
			 * kill: it skips a child that has not reached its first
			 * syscall.  Either way the child holds its slot and
			 * fuzzes nothing, so kill it.
			 */
			debugf("Child %d (pid %d) stopped by %s.\n",
				childno, childpid, strsignal(WSTOPSIG(childstatus)));
			kill_pid(childpid);
			/* Route through register_zombie_slot rather than
			 * reaping the slot unconditionally.  A bare
			 * waitpid(WNOHANG) here often returns 0 because the
			 * kernel hasn't finished tearing down the SIGKILL'd
			 * task; clearing pids[childno] in that window lets the
			 * next slot occupant inherit the dying task's late
			 * writes into childdata (same race shape documented at
			 * the top of main/reap-zombie.c).  register_zombie_slot's
			 * fast path reaps + replaces immediately when the kernel
			 * has already released the task, and its slow path
			 * defers replacement until process_zombie_pending()
			 * observes the zombie gone.  The reason claims only
			 * the stop: kill_pid() spares a dontkillme child. */
			register_zombie_slot(childno, childpid, "stopped");
		} else if (WIFCONTINUED(childstatus)) {
			break;
		}
	}
}

unsigned int handle_children(void)
{
	if (pidmap_empty())
		return 0;

	if (children == NULL)
		return 0;

	/* One waitpid(-1) drain instead of a per-slot waitpid(pid) scan.
	 * The kernel already knows which of our children (if any) have a
	 * pending state change; asking it once beats probing every slot
	 * on every tick.  Return the drained count so main_loop's tick
	 * timer can skip the idle-wait when we just did real work. */
	return drain_reapable_children();
}
