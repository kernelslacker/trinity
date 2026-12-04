/*
 * Self-check for the KCOV edge top-Ns (stats/kcov/dump-topn.c).  A
 * biarch build's two tables give one number to different syscalls, so
 * each row names one table's syscall with its own ABI's edges, and a
 * compat syscall past the native table's end is listed too.
 */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "arch.h"		/* biarch, ARCH_IS_BIARCH */
#include "debug.h"		/* BUG */
#include "kcov.h"
#include "picker-context.h"	/* PICKER_CTX_INIT */
#include "syscall.h"
#include "tables.h"

#include "stats/kcov/dump-internal.h"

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
	"Top edge-producing syscalls:\n"
	"  compat                   [arch=32] 7\n"
	"  native                   [arch=64] 5\n"
	"  compat_only              [arch=32] 3\n"
	"Top syscalls by recent edge growth:\n"
	"  compat                   [arch=32] +7\n"
	"  native                   [arch=64] +5\n"
	"  compat_only              [arch=32] +3\n";

static void render(void)
{
	fake_output_log[0] = '\0';
	dump_stats_render_kcov_top_edges_and_cold(NR + 1, native_table);
}

void kcov_topn_self_check(void);
void kcov_topn_self_check(void)
{
#ifndef ARCH_IS_BIARCH
	/* A uniarch build has the one table. */
	return;
#endif
	kcov_shm = calloc(1, sizeof(*kcov_shm));
	if (kcov_shm == NULL)
		BUG("kcov top-N: calloc failed");
	kcov_shm->per_syscall.per_syscall_edges[NR][PICKER_CTX_INIT][0] = 5;
	kcov_shm->per_syscall.per_syscall_edges[NR][PICKER_CTX_INIT][1] = 7;
	kcov_shm->per_syscall.per_syscall_edges[NR + 1][PICKER_CTX_INIT][1] = 3;
	biarch = true;
	syscalls_64bit = native_table;
	syscalls_32bit = compat_table;
	max_nr_64bit_syscalls = NR + 1;
	max_nr_32bit_syscalls = NR + 2;

	render();
	if (strcmp(fake_output_log, want) != 0) {
		fprintf(stderr, "\n    kcov top-N printed:\n%s", fake_output_log);
		BUG("kcov top-N: a row missed its syscall or took its twin's edges");
	}

	/* The first dump's growth snapshot took in every row, so the next
	 * has no growth to report. */
	render();
	if (strstr(fake_output_log, "recent edge growth") != NULL) {
		fprintf(stderr, "\n    kcov top-N printed:\n%s", fake_output_log);
		BUG("kcov top-N: the growth snapshot left a syscall out");
	}

	/* Back to the empty uniarch tables fake_parent.c provides. */
	biarch = false;
	syscalls_64bit = NULL;
	syscalls_32bit = NULL;
	max_nr_64bit_syscalls = 0;
	max_nr_32bit_syscalls = 0;
	fake_output_log[0] = '\0';
	free(kcov_shm);
	kcov_shm = NULL;
}
