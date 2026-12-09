/*
 * Self-check that a do32bit byte a scribble left past 1 in shared memory
 * picks the compat row of its own syscall in the [nr][2] tables, not the
 * next syscall's: reap_child()'s wedge close-out (main/reap.c) and the
 * per-syscall edge accounting (random_syscall/per-syscall-edges.c).
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "child.h"		/* reap_child */
#include "debug.h"		/* BUG */
#include "kcov.h"		/* KCOV_MODE_PC */
#include "pids.h"
#include "random_syscall/strategy-accounting-internal.h"	/* account_per_syscall_new_edges */
#include "shm.h"
#include "strategy.h"		/* FRONTIER_LIVE_MISS_COOLDOWN */
#include "syscall.h"

#include "fake_parent.h"

#define NR		7
#define STRAY_ABI	3	/* read raw, [NR][3] is [NR + 1][1] */

/* The compat row of NR took @want, and NR + 1's compat row nothing. */
static void check_row(unsigned long (*table)[2], unsigned long want,
		      const char *what)
{
	if (table[NR][1] == want && table[NR + 1][1] == 0)
		return;
	fprintf(stderr, "abi byte: %s: [NR][1]=%lu (want %lu) [NR+1][1]=%lu\n",
		what, table[NR][1], want, table[NR + 1][1]);
	BUG("abi byte: a stray ABI byte reached the next syscall's row");
}

static void clear_rows(unsigned long (*table)[2])
{
	memset(table[NR], 0, 2 * sizeof(table[NR]));
}

/* A child latched as wedged in a compat call is reaped: its time is
 * added to the compat row of the syscall it was wedged in. */
static void wedge_close_out_takes_compat_row(void)
{
	unsigned long long (*total_us)[2] = shm->stats.syscall_wedge.total_us;
	unsigned long long op_us =
		shm->stats.childop.wedge_total_us[CHILD_OP_SYSCALL];
	const unsigned int slot = 5;
	struct childdata *child;
	struct timespec now;

	fake_parent_reset();
	child = children[slot];
	memset(total_us[NR], 0, 2 * sizeof(total_us[NR]));
	clock_gettime(CLOCK_MONOTONIC, &now);
	child->wedge_accounted = true;
	child->wedge_nr = NR;
	memset(&child->wedge_do32, STRAY_ABI, sizeof(child->wedge_do32));
	child->wedge_op_type = CHILD_OP_SYSCALL;
	child->wedge_start_tp.tv_sec = now.tv_sec - 2;
	child->wedge_start_tp.tv_nsec = now.tv_nsec;
	pids[slot] = FAKE_FORK_PID(slot);
	shm->running_childs = 1;

	reap_child(child, slot, false);

	if (total_us[NR][1] < 2000000 || total_us[NR + 1][1] != 0)
		BUG("abi byte: a stray wedge ABI byte charged the wedge to the next syscall");
	memset(total_us[NR], 0, 2 * sizeof(total_us[NR]));
	shm->stats.childop.wedge_total_us[CHILD_OP_SYSCALL] = op_us;
	fake_parent_reset();
}

/* A live frontier pick of a compat call earns edges, then misses into
 * the cooldown: every per-syscall row it moves is the compat row. */
static void edge_accounting_takes_compat_row(void)
{
	struct picker_bandit_stats *pb = &shm->stats.picker_bandit;
	struct frontier_per_syscall_stats *ps = &shm->stats.frontier.per_syscall;
	struct frontier_cooldown_stats *cool = &shm->stats.frontier.cooldown;
	struct frontier_cooldown_stats cool_saved = *cool;
	unsigned long window = shm->bandit_window_count;
	static unsigned long trace[1];
	struct childdata *child = calloc(1, sizeof(*child));
	struct syscallrecord *rec;

	if (child == NULL)
		BUG("abi byte: calloc failed");
	clear_rows(pb->edges_per_syscall_bandit);
	clear_rows(ps->productive_wins_per_syscall);
	clear_rows(ps->last_productive_window_per_syscall);
	clear_rows(ps->live_misses_per_syscall);
	clear_rows(ps->live_miss_streak_per_syscall);
	clear_rows(cool->live_would_skip_per_syscall);
	ps->live_miss_streak_per_syscall[NR][1] = FRONTIER_LIVE_MISS_COOLDOWN - 1;
	shm->bandit_window_count = 9;

	child->frontier_pick_regime = FRONTIER_PICK_LIVE;
	child->kcov.mode = KCOV_MODE_PC;
	child->kcov.trace_buf = trace;
	rec = &child->syscall;
	rec->nr = NR;
	memset(&rec->do32bit, STRAY_ABI, sizeof(rec->do32bit));
	rec->kernel_entered = true;

	account_per_syscall_new_edges(child, rec, 5);
	account_per_syscall_new_edges(child, rec, 0);

	check_row(pb->edges_per_syscall_bandit, 5, "edges");
	check_row(ps->productive_wins_per_syscall, 1, "productive wins");
	check_row(ps->last_productive_window_per_syscall, 9, "last productive window");
	check_row(ps->live_misses_per_syscall, 1, "live misses");
	check_row(ps->live_miss_streak_per_syscall, FRONTIER_LIVE_MISS_COOLDOWN,
		  "live miss streak");
	check_row(cool->live_would_skip_per_syscall, 1, "live would-skip");

	clear_rows(pb->edges_per_syscall_bandit);
	clear_rows(ps->productive_wins_per_syscall);
	clear_rows(ps->last_productive_window_per_syscall);
	clear_rows(ps->live_misses_per_syscall);
	clear_rows(ps->live_miss_streak_per_syscall);
	*cool = cool_saved;
	shm->bandit_window_count = window;
	free(child);
}

void abi_byte_self_check(void);
void abi_byte_self_check(void)
{
	wedge_close_out_takes_compat_row();
	edge_accounting_takes_compat_row();
}
