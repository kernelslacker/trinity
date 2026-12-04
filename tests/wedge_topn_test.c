/*
 * Self-check for the end-of-run most-wedging syscalls top-N
 * (stats/dump/syscall.c).  A biarch build's two tables give one number to
 * different syscalls, so each row names one table's syscall with its own
 * ABI's wedges, and a compat syscall past the native table's end is
 * listed too.
 */

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "arch.h"		/* biarch, ARCH_IS_BIARCH */
#include "debug.h"		/* BUG */
#include "shm.h"
#include "stats.h"
#include "stats-internal.h"	/* dump_stats_top_wedging_syscalls */
#include "syscall.h"
#include "tables.h"

#include "fake_parent.h"	/* fake_output_log */

#define NR	3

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

static const char want[] =
	"Top 3 most-wedging syscalls (cumulative; 6 events, 5.500 s wedged total):\n"
	"    native                   [arch=64] events=2 wedged=4.000s avg=2.000s\n"
	"    compat                   [arch=32] events=3 wedged=1.000s avg=0.333s\n"
	"    compat_only              [arch=32] events=1 wedged=0.500s avg=0.500s\n";

void wedge_topn_self_check(void);
void wedge_topn_self_check(void)
{
	struct syscall_wedge_stats *w = &shm->stats.syscall_wedge;

#ifndef ARCH_IS_BIARCH
	/* A uniarch build has the one table. */
	return;
#endif
	biarch = true;
	syscalls_64bit = native_table;
	syscalls_32bit = compat_table;
	max_nr_64bit_syscalls = NR + 1;
	max_nr_32bit_syscalls = NR + 2;

	/* The native syscall wedged twice for four seconds in all, its
	 * twin in the compat table three times for one, and the compat
	 * syscall past the native table's end once for half a second. */
	w->count[NR][0] = 2;
	w->total_us[NR][0] = 4000000;
	w->count[NR][1] = 3;
	w->total_us[NR][1] = 1000000;
	w->count[NR + 1][1] = 1;
	w->total_us[NR + 1][1] = 500000;
	fake_output_log[0] = '\0';
	dump_stats_top_wedging_syscalls();
	if (strstr(fake_output_log, want) == NULL) {
		fprintf(stderr, "\n    wedge top-N printed:\n%s", fake_output_log);
		BUG("wedge top-N: a row took its twin's wedges");
	}

	memset(w->count, 0, sizeof(w->count));
	memset(w->total_us, 0, sizeof(w->total_us));
	biarch = false;
	syscalls_64bit = NULL;
	syscalls_32bit = NULL;
	max_nr_64bit_syscalls = 0;
	max_nr_32bit_syscalls = 0;
	fake_output_log[0] = '\0';
}
