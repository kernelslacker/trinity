/*
 * Self-check for the parent watchdog's eviction of a stuck call's fds
 * (main/reap-watchdog.c): __do_syscall() stamps which fd arguments hold an
 * fd the child inherited from the pool, with no stale stamp while a call is
 * vetted, and the watchdog retires the parent's object for those alone, as
 * any other number is the child's own.  It does so only for a task whose
 * /proc state it read and found not in D, whose fds a close() could hang
 * the parent on; the kill goes out whatever the state says.  The walk over
 * a call's fd arguments those paths share keeps to the six argument slots,
 * whatever bits an entry's mask carries.
 */

#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "child.h"
#include "debug.h"		/* BUG */
#include "fd.h"			/* for_each_fd_arg */
#include "main-internal.h"	/* check_children_progressing */
#include "objects.h"		/* struct fd_hash_entry */
#include "pids.h"
#include "reap-thresholds.h"	/* REAP_STALL_THRESHOLD_S */
#include "shm.h"
#include "syscall.h"
#include "sysrq-lockup.h"
#include "tables.h"		/* syscalls_64bit */
#include "utils-macros.h"	/* ARRAY_SIZE */

#include "fake_parent.h"

extern struct fd_hash_entry *(*fake_fd_hash_lookup)(int fd);	/* dup_pool_test.c */
extern void (*fake_remove_object_by_fd)(int fd);		/* dup_pool_test.c */

#define INHERITED	90011	/* in the child's snapshot of the pool */
#define OWN		90012	/* a number the child reused for its own fd */

/* What the watchdog reaches that the test binary does not link. */
bool canary_op_is_promoted(enum child_op_type op)
{
	(void)op;
	return false;
}

void sysrq_lockup_check_and_fire(unsigned int stalled, unsigned int running)
{
	(void)stalled;
	(void)running;
}

static struct fd_hash_entry *lookup_inherited(int fd)
{
	static struct fd_hash_entry e;

	if (fd != INHERITED)
		return NULL;
	e.fd = fd;
	return &e;
}

/* The stamp a parent snapshot would read while a call is vetted. */
static const struct syscallrecord *watched;
static uint8_t stamp_while_vetting;

static int note_stamp(struct syscallrecord *rec,
		      const struct syscallentry *entry)
{
	(void)rec;
	(void)entry;
	stamp_while_vetting = watched->inherited_fd_args;
	return 0;
}

static int evicted[4];
static unsigned int nr_evicted;

static void record_eviction(int fd)
{
	if (nr_evicted < ARRAY_SIZE(evicted))
		evicted[nr_evicted] = fd;
	nr_evicted++;
}

/* The stat file get_pid_state() reads for a task in @state. */
static int fake_pidstat_fd(unsigned int slot, char state)
{
	char line[64];
	int fd = memfd_create("fake-pidstat", MFD_CLOEXEC);
	int len = snprintf(line, sizeof(line), "%d (probe) %c 1 1 1 0 -1\n",
			   (int) FAKE_FORK_PID(slot), state);

	if (fd < 0 || write(fd, line, len) != len)
		BUG("watchdog evict: cannot make a stat file to read");
	return fd;
}

/*
 * One watchdog pass over @slot's child, past the stall threshold in a call
 * whose first fd argument is the inherited one, with /proc saying its task
 * is in @state.  '?' is a slot with no stat fd, as spawn_child() leaves one
 * whose open failed.  Returns how many objects it evicted.
 */
static unsigned int stalled_pass(unsigned int slot, char state)
{
	struct childdata *child = children[slot];
	struct timespec now;
	unsigned int evictions;

	if (state != '?')
		pidstatfiles[slot] = fake_pidstat_fd(slot, state);

	/* As if the child were still in the call past the stall threshold.
	 * The /proc narrative is latched off: the pid is not a real task. */
	__atomic_store_n(&child->syscall.state, BEFORE, __ATOMIC_RELAXED);
	clock_gettime(CLOCK_MONOTONIC, &now);
	child->tp.tv_sec = now.tv_sec - (REAP_STALL_THRESHOLD_S + 1);
	child->op_type = CHILD_OP_SYSCALL;
	child->dstate_diag_dumped = true;
	child->kill_in_flight = false;
	child->kill_count = 0;
	pids[slot] = FAKE_FORK_PID(slot);
	fake_killed_pid = 0;
	nr_evicted = 0;
	fake_remove_object_by_fd = record_eviction;

	check_children_progressing();

	fake_remove_object_by_fd = NULL;
	evictions = nr_evicted;
	if (pidstatfiles[slot] >= 0) {
		close(pidstatfiles[slot]);
		pidstatfiles[slot] = -1;
	}
	if (fake_killed_pid != FAKE_FORK_PID(slot) || child->kill_count != 1)
		BUG("watchdog evict: a stalled child was not killed once");
	return evictions;
}

/* getppid() ignores its arguments: the two fd slots are only stamped. */
static void watchdog_evicts_inherited_fds_only(void)
{
	static struct syscallentry entry = {
		.name = "probe", .num_args = 2,
		.argtype = { [0] = ARG_FD, [1] = ARG_FD }, .fd_arg_mask = 0x03,
		.vet_final = note_stamp,
	};
	static struct syscalltable table[__NR_getppid + 1];
	static struct childdata saved_child;
	const unsigned int slot = 3;
	struct fd_stats saved_fd = shm->stats.fd;
	unsigned long saved_wedges = shm->stats.childop.wedge_count[CHILD_OP_SYSCALL];
	unsigned long saved_nr_wedges = shm->stats.syscall_wedge.count[__NR_getppid][0];
	struct childdata *child;
	struct syscallrecord *rec;

	fake_parent_reset();
	child = children[slot];
	saved_child = *child;
	memset(&child->syscall, 0, sizeof(child->syscall));
	child->fail_nth_fd = -1;
	table[__NR_getppid].entry = &entry;
	syscalls_64bit = table;
	max_nr_64bit_syscalls = ARRAY_SIZE(table);

	rec = &child->syscall;
	rec->nr = __NR_getppid;
	rec->a1 = INHERITED;
	rec->a2 = OWN;
	watched = rec;
	fake_fd_hash_lookup = lookup_inherited;
	do_syscall(rec, &entry, &child->kcov, child);
	stamp_while_vetting = 0xff;
	do_syscall(rec, &entry, &child->kcov, child);
	fake_fd_hash_lookup = NULL;
	if (stamp_while_vetting != 0)
		BUG("watchdog evict: a call being vetted carried the previous call's stamp");
	if (rec->inherited_fd_args != 0x01)
		BUG("watchdog evict: the dispatcher did not stamp the inherited fd argument alone");

	if (stalled_pass(slot, 'S') != 1 || evicted[0] != INHERITED)
		BUG("watchdog evict: the parent's object under a stuck call's own fd number was evicted");

	/* A task in D state keeps its fds in the pool: close() on one
	 * calls ->flush, which a wedged server holds the parent in. */
	if (stalled_pass(slot, 'D') != 0)
		BUG("watchdog evict: evicted the fds of a task in D state");

	/* No state read says nothing about D: the stat fd was never opened
	 * or its read failed, and the task may sleep in D all the same. */
	if (stalled_pass(slot, '?') != 0)
		BUG("watchdog evict: evicted the fds of a task whose state was not read");

	syscalls_64bit = NULL;
	max_nr_64bit_syscalls = 0;
	shm->stats.syscall_wedge.count[__NR_getppid][0] = saved_nr_wedges;
	shm->stats.childop.wedge_count[CHILD_OP_SYSCALL] = saved_wedges;
	shm->stats.fd = saved_fd;
	*child = saved_child;
	fake_parent_reset();
}

static unsigned int walked_slots;

static void note_walked_slot(int fd, unsigned int slot, void *ctx)
{
	(void)fd;
	(void)ctx;
	walked_slots |= 1U << slot;
}

/* A mask bit past the six argument slots names no slot.  The words after
 * the six hold fds a walk of those bits would take. */
static void fd_arg_walk_keeps_to_six_slots(void)
{
	static const struct syscallentry entry = {
		.name = "probe", .num_args = 1,
		.argtype = { [0] = ARG_FD }, .fd_arg_mask = 0xc1,
	};
	unsigned long args[8] = { 3, 3, 3, 3, 3, 3, 3, 3 };

	fake_parent_reset();
	walked_slots = 0;
	for_each_fd_arg(&entry, args, note_walked_slot, NULL);
	if (walked_slots != 0x01)
		BUG("watchdog evict: the fd argument walk went past the six slots");
}

void watchdog_evict_self_check(void);
void watchdog_evict_self_check(void)
{
	watchdog_evicts_inherited_fds_only();
	fd_arg_walk_keeps_to_six_slots();
}
