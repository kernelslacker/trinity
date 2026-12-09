/*
 * Self-check for the per-syscall rows of the --stats timeseries JSONL
 * (stats/log.c).  A window's record drops a row none of whose coverage
 * counters moved, but a syscall that is called without finding coverage
 * still shows up, in the ABI it was called in, at its first call, and a row
 * whose call counts have moved since it was last emitted is emitted again
 * within STATS_TS_CALLS_REFRESH_WINDOWS (30) windows, never sooner unless
 * its coverage moves.
 */

#include <glob.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "arch.h"		/* biarch, ARCH_IS_BIARCH */
#include "child-api.h"		/* canary_active_op */
#include "debug.h"		/* BUG */
#include "kcov.h"		/* kcov_shm */
#include "params.h"		/* show_stats */
#include "pids.h"		/* cached_pid */
#include "stats.h"		/* stats_timeseries_* */
#include "stats_ring.h"	/* parent_stats */
#include "syscall.h"
#include "tables.h"

#define NR		5
#define WINDOWS		33

/* child/child-canary-report.c is not linked: no op is the canary.
 * watchdog_evict_test.c says none is promoted. */
enum child_op_type canary_active_op(void)
{
	return CHILD_OP_SYSCALL;
}

static struct syscall_runtime native_rt = { .active_number = 1 };
static struct syscall_runtime compat_rt = { .active_number = 1 };
static struct syscallentry native_entry = {
	.name = "probe", .number = NR, .rt = &native_rt,
};
static struct syscallentry compat_entry = {
	.name = "probe", .number = NR, .rt = &compat_rt,
};
static const struct syscalltable native_table[NR + 1] = {
	[NR] = { .entry = &native_entry },
};
static const struct syscalltable compat_table[NR + 1] = {
	[NR] = { .entry = &compat_entry },
};

/* @arch's probe row with these counts, as a record prints it. */
static void check_row_edges(const char *rec, const char *arch,
			    unsigned long edges, unsigned long gained,
			    unsigned long kcov, unsigned int attempted,
			    const char *what)
{
	char row[192];

	snprintf(row, sizeof(row),
		 "{\"nr\":%d,\"arch\":\"%s\",\"name\":\"probe\",\"edges\":%lu"
		 ",\"edges_gained\":%lu,\"kcov_calls\":%lu,\"attempted_calls\":%u,",
		 NR, arch, edges, gained, kcov, attempted);
	if (strstr(rec, row) == NULL) {
		fprintf(stderr, "\n    %s: no row %s in\n%s\n", what, row, rec);
		BUG("stats timeseries: a window that should carry a row has none");
	}
}

/* The same before the probe finds an edge. */
static void check_row(const char *rec, const char *arch, unsigned long kcov,
		      unsigned int attempted, const char *what)
{
	check_row_edges(rec, arch, 0, 0, kcov, attempted, what);
}

static void check_no_row(const char *rec, const char *arch, const char *what)
{
	char key[32];

	snprintf(key, sizeof(key), "\"arch\":\"%s\"", arch);
	if (strstr(rec, key) != NULL) {
		fprintf(stderr, "\n    %s: unexpected %s row in\n%s\n",
			what, arch, rec);
		BUG("stats timeseries: a window with nothing to report has a row");
	}
}

void stats_timeseries_self_check(void);
void stats_timeseries_self_check(void)
{
	char dir[] = "/tmp/trinity-stats-timeseries-test.XXXXXX";
	char cwd[PATH_MAX];
	static char file[1 << 20];
	char *rec[WINDOWS + 1];
	glob_t found;
	unsigned long saved_total;
	FILE *f;
	size_t len;
	unsigned int i;

#ifndef ARCH_IS_BIARCH
	/* The twin ABIs need a biarch build's two tables. */
	return;
#endif
	if (getcwd(cwd, sizeof(cwd)) == NULL)
		BUG("stats timeseries: getcwd failed");
	if (mkdtemp(dir) == NULL)
		BUG("stats timeseries: mkdtemp failed");
	/* The sink lands in the launch CWD; keep it out of the tree. */
	if (chdir(dir) != 0)
		BUG("stats timeseries: cannot enter the scratch directory");

	kcov_shm = calloc(1, sizeof(*kcov_shm));
	if (kcov_shm == NULL)
		BUG("stats timeseries: calloc failed");
	biarch = true;
	syscalls_64bit = native_table;
	syscalls_32bit = compat_table;
	max_nr_64bit_syscalls = NR + 1;
	max_nr_32bit_syscalls = NR + 1;

	cached_pid = getpid();
	show_stats = true;
	stats_timeseries_open();
	show_stats = false;

	/* A native syscall called three times, two of them under the kcov
	 * bracket, that has found no edge: the first the consumer hears of
	 * it is its call counts. */
	native_rt.attempted = 3;
	kcov_shm->per_syscall.per_syscall_calls[NR][0][0] = 2;
	stats_timeseries_emit_window(10001);

	/* Nothing moved. */
	stats_timeseries_emit_window(20002);

	/* Only its compat twin, which shares the name and the number, is
	 * called: its row appears and the native one, which has not moved,
	 * does not. */
	compat_rt.attempted = 11;
	kcov_shm->per_syscall.per_syscall_calls[NR][0][1] = 7;
	stats_timeseries_emit_window(30003);

	/* Only the kcov-bracketed count of the native row climbs, then only
	 * the dispatch count: too soon after the row's first sample for a
	 * change of call counts alone to bring it back. */
	kcov_shm->per_syscall.per_syscall_calls[NR][0][0] = 5;
	stats_timeseries_emit_window(40004);
	native_rt.attempted = 4;
	stats_timeseries_emit_window(50005);

	/* Idle windows, up to the 31st, thirty after the native row was
	 * emitted: its call counts differ from those it carried, so it comes
	 * back there though nothing moved in that window. */
	for (i = 6; i <= 31; i++)
		stats_timeseries_emit_window(i * 10001UL);

	/* A call count climbs right after that refresh: no row.  Then the
	 * native probe finds an edge, which brings the row back at once. */
	kcov_shm->per_syscall.per_syscall_calls[NR][0][0] = 6;
	stats_timeseries_emit_window(32 * 10001UL);
	kcov_shm->per_syscall_cmp.per_syscall_diag[NR][0].bucket_bits_real = 1;
	stats_timeseries_emit_window(33 * 10001UL);

	/* The terminal record checks the fleet's op total against the last
	 * window. */
	saved_total = parent_stats.total_op_count;
	parent_stats.total_op_count = 33 * 10001UL;
	stats_timeseries_close();
	parent_stats.total_op_count = saved_total;

	if (glob("stats-timeseries-*.jsonl", 0, NULL, &found) != 0 ||
	    found.gl_pathc != 1)
		BUG("stats timeseries: expected exactly one timeseries file");
	f = fopen(found.gl_pathv[0], "r");
	if (f == NULL)
		BUG("stats timeseries: cannot read the timeseries file back");
	len = fread(file, 1, sizeof(file) - 1, f);
	file[len] = '\0';
	fclose(f);
	if (unlink(found.gl_pathv[0]) != 0)
		BUG("stats timeseries: cannot remove the timeseries file");
	globfree(&found);

	/* One line per window, then the terminal record. */
	rec[0] = file;
	for (i = 1; i <= WINDOWS; i++) {
		char *nl = strchr(rec[i - 1], '\n');

		if (nl == NULL)
			BUG("stats timeseries: fewer records than windows emitted");
		*nl = '\0';
		rec[i] = nl + 1;
	}

	check_row(rec[0], "64", 2, 3, "call-only first sample");
	check_no_row(rec[0], "32", "call-only first sample");
	check_no_row(rec[1], "64", "idle window");
	check_no_row(rec[1], "32", "idle window");
	check_row(rec[2], "32", 7, 11, "twin's first sample");
	check_no_row(rec[2], "64", "twin's window");
	check_no_row(rec[3], "64", "bracketed count only");
	check_no_row(rec[3], "32", "bracketed count only");
	check_no_row(rec[4], "64", "dispatch count only");
	check_no_row(rec[4], "32", "dispatch count only");
	for (i = 5; i < 30; i++) {
		check_no_row(rec[i], "64", "idle window");
		check_no_row(rec[i], "32", "idle window");
	}
	check_row(rec[30], "64", 5, 4, "refresh thirty windows on");
	check_no_row(rec[30], "32", "refresh of an unchanged twin");
	check_no_row(rec[31], "64", "call count right after a refresh");
	check_row_edges(rec[32], "64", 1, 1, 6, 4, "an edge after a refresh");
	check_no_row(rec[32], "32", "an edge on the native twin");

	/* Back to the empty uniarch tables fake_parent.c provides. */
	biarch = false;
	syscalls_64bit = NULL;
	syscalls_32bit = NULL;
	max_nr_64bit_syscalls = 0;
	max_nr_32bit_syscalls = 0;
	free(kcov_shm);
	kcov_shm = NULL;
	if (chdir(cwd) != 0 || rmdir(dir) != 0)
		BUG("stats timeseries: cleanup failed");
}
