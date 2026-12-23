/*
 * Self-check for the end-of-run most-wedging syscalls top-N and the
 * per-syscall rows (stats/dump/syscall.c).  A biarch build's two tables
 * give one number to different syscalls, so each row names one table's
 * syscall with its own ABI's wedges, and a compat syscall past the native
 * table's end is listed too.  A per-syscall row names the calls that found
 * an edge, which are no count of edges, and the attempts per such call.
 */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "arch.h"		/* biarch, ARCH_IS_BIARCH */
#include "debug.h"		/* BUG */
#include "kcov.h"
#include "picker-context.h"	/* PICKER_CTX_INIT */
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

/* Ten attempts at the native syscall found an edge in four calls, however
 * many edges those found; its twin found none. */
static const char want_native_row[] =
	"native: (attempted:10. success:4. failures:6. edge calls=4 calls/edge call=2.50\n";
static const char want_compat_row[] =
	"compat: (attempted:3. success:3. failures:0. edge calls=0 calls/edge call=n/a\n";

static struct syscall_runtime native_rt = {
	.attempted = 10, .successes = 4, .failures = 6,
};
static struct syscall_runtime compat_rt = {
	.attempted = 3, .successes = 3,
};
static struct syscall_runtime idle_rt;

/* The per-syscall rows of the end-of-run tables. */
static void check_edge_calls_rows(void)
{
	kcov_shm = calloc(1, sizeof(*kcov_shm));
	if (kcov_shm == NULL)
		BUG("per-syscall rows: calloc failed");
	native_entry.rt = &native_rt;
	compat_entry.rt = &compat_rt;
	compat_only_entry.rt = &idle_rt;
	kcov_shm->per_syscall.per_syscall_edges[NR][PICKER_CTX_INIT][0] = 4;

	fake_output_log[0] = '\0';
	dump_stats_per_syscall_tables();
	if (strstr(fake_output_log, want_native_row) == NULL ||
	    strstr(fake_output_log, want_compat_row) == NULL) {
		fprintf(stderr, "\n    per-syscall rows printed:\n%s", fake_output_log);
		BUG("per-syscall rows: edge calls are not labelled as calls");
	}

	free(kcov_shm);
	kcov_shm = NULL;
	native_entry.rt = NULL;
	compat_entry.rt = NULL;
	compat_only_entry.rt = NULL;
}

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

	check_edge_calls_rows();

	memset(w->count, 0, sizeof(w->count));
	memset(w->total_us, 0, sizeof(w->total_us));
	biarch = false;
	syscalls_64bit = NULL;
	syscalls_32bit = NULL;
	max_nr_64bit_syscalls = 0;
	max_nr_32bit_syscalls = 0;
	fake_output_log[0] = '\0';
}
