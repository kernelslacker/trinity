/*
 * Self-check for the per-syscall rows of the end-of-run strategy summary
 * (stats/dump/strategy.c).  A biarch build's two tables give one number
 * to different syscalls, so each row names one table's syscall with its
 * own ABI's count, and a compat syscall past the native table's end is
 * listed too.
 */

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "arch.h"		/* biarch, ARCH_IS_BIARCH */
#include "debug.h"		/* BUG */
#include "shm.h"
#include "stats.h"
#include "stats-internal.h"	/* dump_stats_strategy_summary */
#include "strategy.h"
#include "syscall.h"
#include "tables.h"

#include "fake_parent.h"	/* fake_output_log */

#define NR	3

/* strategy/strategy-stats-dump.c, which the test binary does not link,
 * prints the bandit's own block at the summary's end. */
void dump_strategy_stats(void)
{
}

static struct syscallentry native_entry = { .name = "native" };
static struct syscallentry compat_entry = { .name = "compat" };
static struct syscallentry compat_only_entry = { .name = "compat_only" };
static const struct syscalltable native_table[NR + 1] = {
	[NR] = { .entry = &native_entry },
};
static const struct syscalltable compat_table[NR + 2] = {
	[NR] = { .entry = &compat_entry },
	[NR + 1] = { .entry = &compat_only_entry },
};

static const char want_wall_lever[] =
	"Top wall-lever would-suppress syscalls (running, shadow-only):\n"
	"  compat                   [arch=32] 7\n"
	"  native                   [arch=64] 5\n"
	"  compat_only              [arch=32] 3\n";

void strategy_dump_self_check(void);
void strategy_dump_self_check(void)
{
	unsigned long (*would_suppress)[2] =
		shm->stats.picker_bandit.wall_lever_would_suppress;

#ifndef ARCH_IS_BIARCH
	/* A uniarch build has the one table. */
	return;
#endif
	biarch = true;
	syscalls_64bit = native_table;
	syscalls_32bit = compat_table;
	max_nr_64bit_syscalls = NR + 1;
	max_nr_32bit_syscalls = NR + 2;

	/* The wall lever would have turned the native syscall away five
	 * times, its twin in the compat table seven, and the compat
	 * syscall past the native table's end three. */
	would_suppress[NR][0] = 5;
	would_suppress[NR][1] = 7;
	would_suppress[NR + 1][1] = 3;
	fake_output_log[0] = '\0';
	dump_stats_strategy_summary();
	if (strstr(fake_output_log, want_wall_lever) == NULL) {
		fprintf(stderr, "\n    strategy summary printed:\n%s", fake_output_log);
		BUG("strategy dump: a wall-lever row took its twin's count");
	}

	memset(shm->stats.picker_bandit.wall_lever_would_suppress, 0,
	       sizeof(shm->stats.picker_bandit.wall_lever_would_suppress));
	biarch = false;
	syscalls_64bit = NULL;
	syscalls_32bit = NULL;
	max_nr_64bit_syscalls = 0;
	max_nr_32bit_syscalls = 0;
	fake_output_log[0] = '\0';
}
