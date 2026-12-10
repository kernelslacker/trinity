/*
 * Self-check for what the parent decides from when it counts its
 * children: pids[], which they cannot write, and not shm->running_childs,
 * which they can.  Each case scribbles the mirror as a stray write from
 * a child would, with a real task standing in for a child where the
 * parent must find it.
 */

#include <signal.h>
#include <stdio.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "debug.h"		/* BUG */
#include "exit.h"
#include "main-internal.h"
#include "pids.h"
#include "shm.h"
#include "utils.h"		/* waitpid_eintr */

#include "fake_parent.h"

/* A task that stays up, in @slot, as a running child. */
static pid_t occupy_slot(unsigned int slot)
{
	pid_t pid = fake_hold_task(0);

	pids[slot] = pid;
	return pid;
}

static void end_task(pid_t pid)
{
	if (kill(pid, SIGKILL) != 0 || waitpid_eintr(pid, NULL, 0) != pid)
		BUG("running count: cannot end the held task");
}

/* A mirror that says the fleet is full must not keep an empty slot from
 * being refilled. */
static void raised_mirror_does_not_stop_a_refill(void)
{
	unsigned int i;

	fake_parent_reset();
	for_each_child(i) {
		if (i != 3)
			pids[i] = FAKE_FORK_PID(i);
	}
	shm->running_childs = FAKE_NR_CHILDREN;

	fork_children();

	if (pids[3] != FAKE_FORK_PID(3))
		BUG("running count: a raised mirror kept an empty slot from refilling");
}

/* A mirror below the number of children has fork_children() look for a
 * free slot in a pid map that is full of live tasks.  It must leave the
 * map alone and return; the fault it avoids is an exit of the whole
 * parent, so the call runs in a child of its own. */
static void lowered_mirror_does_not_empty_the_pid_map(void)
{
	pid_t task[2], pid;
	int status;

	fake_parent_reset();
	max_children = 2;
	live_child_slots = 2;
	task[0] = occupy_slot(0);
	task[1] = occupy_slot(1);
	shm->running_childs = 0;

	fflush(stdout);
	pid = fork();
	if (pid < 0)
		BUG("running count: fork failed");
	if (pid == 0) {
		fork_children();
		_exit(0);
	}
	if (waitpid_eintr(pid, &status, 0) != pid)
		BUG("running count: cannot wait for fork_children()");
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
		BUG("running count: a lowered mirror made fork_children() give up on a full pid map");

	end_task(task[0]);
	end_task(task[1]);
	fake_parent_reset();
}

/* A mirror at zero must not stop the per-tick reap of an exited child, and
 * the reap must leave it at zero: it counts down unsigned, and a wrapped
 * count reads as a full fleet to fork()'s capacity check. */
static void zeroed_mirror_does_not_stop_the_reap(void)
{
	siginfo_t si;
	pid_t pid;

	fake_parent_reset();
	pid = fork();
	if (pid < 0)
		BUG("running count: fork failed");
	if (pid == 0)
		_exit(0);
	/* WNOWAIT leaves the exit for handle_children() to collect. */
	if (waitid(P_PID, pid, &si, WEXITED | WNOWAIT) != 0)
		BUG("running count: the task did not exit");
	pids[2] = pid;
	shm->running_childs = 0;

	handle_children();

	if (pids[2] != EMPTY_PIDSLOT || fake_slot_log[2].reaps != 1)
		BUG("running count: a zero mirror kept the reaper from collecting an exited child");
	if (shm->running_childs != 0)
		BUG("running count: reaping a child under a zero mirror wrapped the count");
}

/* A mirror at zero must not leave a live child out of the kill. */
static void zeroed_mirror_does_not_spare_a_child(void)
{
	pid_t pid;

	fake_parent_reset();
	pid = occupy_slot(4);
	shm->running_childs = 0;

	kill_all_kids();

	if (fake_killed_pid != pid)
		BUG("running count: a zero mirror kept kill_all_kids() from signalling a live child");

	end_task(pid);
	/* kill_all_kids() stopped the spawning; start the next run clear. */
	fake_parent_reset();
}

/* A mirror at zero must not end the shutdown wait with a child still in
 * the pid map: the wait runs out its bound and parks the slot, as it
 * does for an honest count, and does not give up with a timeout. */
static void zeroed_mirror_does_not_end_the_shutdown_wait(void)
{
	pid_t pid;

	fake_parent_reset();
	fake_clock_start();
	pid = occupy_slot(3);
	shm->running_childs = 0;

	wait_for_children_to_exit();

	if (zombie_pids[3] != pid || pids[3] != EMPTY_PIDSLOT)
		BUG("running count: a zero mirror ended the shutdown wait with a child still up");
	if (__atomic_load_n(&shm->exit_reason, __ATOMIC_RELAXED) != STILL_RUNNING)
		BUG("running count: a zero mirror made the shutdown wait give up with a timeout");

	end_task(pid);
	fake_parent_reset();
}

void running_count_self_check(void);
void running_count_self_check(void)
{
	raised_mirror_does_not_stop_a_refill();
	lowered_mirror_does_not_empty_the_pid_map();
	zeroed_mirror_does_not_stop_the_reap();
	zeroed_mirror_does_not_spare_a_child();
	zeroed_mirror_does_not_end_the_shutdown_wait();
}
