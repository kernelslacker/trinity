/*
 * Self-check for the --stats-json KCOV section's top-Ns and cold list
 * (stats/json/kcov.c).  A biarch build's two tables give one number to
 * different syscalls and one name to a syscall's two ABIs, so each row
 * says which ABI and number it names and carries that ABI's own counts,
 * and a compat syscall past the native table's end is listed too.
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

#include "stats/json/internal.h"

#include "fake_parent.h"	/* fake_stdout_capture */

#define NR	3

static struct syscallentry native_entry = { .name = "twin" };
static struct syscallentry compat_entry = { .name = "twin" };
static struct syscallentry compat_only_entry = { .name = "compat_only" };
/* The native table ends at NR.  Its array has an empty slot after the
 * end, so a compat row named from this table finds no entry instead of
 * reading past the array. */
static const struct syscalltable native_table[NR + 2] = {
	[NR] = { .entry = &native_entry },
};
static const struct syscalltable compat_table[NR + 2] = {
	[NR] = { .entry = &compat_entry },
	[NR + 1] = { .entry = &compat_only_entry },
};

/* The section from its first top-N on: the compat twin found the most
 * edges and transitions, the native one the next most, and the compat
 * syscall past the native table's end the fewest.  Only the native twin
 * and that syscall are cold. */
static const char want[] =
	",\"top_syscalls\":["
	"{\"name\":\"twin\",\"nr\":3,\"arch\":\"32\",\"edges\":7},"
	"{\"name\":\"twin\",\"nr\":3,\"arch\":\"64\",\"edges\":5},"
	"{\"name\":\"compat_only\",\"nr\":4,\"arch\":\"32\",\"edges\":3}],"
	"\"top_recent_growth\":["
	"{\"name\":\"twin\",\"nr\":3,\"arch\":\"32\",\"delta\":7},"
	"{\"name\":\"twin\",\"nr\":3,\"arch\":\"64\",\"delta\":5},"
	"{\"name\":\"compat_only\",\"nr\":4,\"arch\":\"32\",\"delta\":3}],"
	"\"top_transition_syscalls\":["
	"{\"name\":\"twin\",\"nr\":3,\"arch\":\"32\",\"transitions\":6},"
	"{\"name\":\"twin\",\"nr\":3,\"arch\":\"64\",\"transitions\":4},"
	"{\"name\":\"compat_only\",\"nr\":4,\"arch\":\"32\",\"transitions\":2}],"
	"\"top_transition_recent_growth\":["
	"{\"name\":\"twin\",\"nr\":3,\"arch\":\"32\",\"delta\":60},"
	"{\"name\":\"twin\",\"nr\":3,\"arch\":\"64\",\"delta\":40},"
	"{\"name\":\"compat_only\",\"nr\":4,\"arch\":\"32\",\"delta\":20}],"
	"\"cold_syscalls\":["
	"{\"name\":\"twin\",\"nr\":3,\"arch\":\"64\",\"edges\":5,"
	"\"last_edge_at\":11},"
	"{\"name\":\"compat_only\",\"nr\":4,\"arch\":\"32\",\"edges\":3,"
	"\"last_edge_at\":13}]}";

/* What the next dump prints once the first has snapshotted every row:
 * the cumulative lists as before, and no growth. */
static const char want_quiet[] =
	",\"top_syscalls\":["
	"{\"name\":\"twin\",\"nr\":3,\"arch\":\"32\",\"edges\":7},"
	"{\"name\":\"twin\",\"nr\":3,\"arch\":\"64\",\"edges\":5},"
	"{\"name\":\"compat_only\",\"nr\":4,\"arch\":\"32\",\"edges\":3}],"
	"\"top_recent_growth\":[],"
	"\"top_transition_syscalls\":["
	"{\"name\":\"twin\",\"nr\":3,\"arch\":\"32\",\"transitions\":6},"
	"{\"name\":\"twin\",\"nr\":3,\"arch\":\"64\",\"transitions\":4},"
	"{\"name\":\"compat_only\",\"nr\":4,\"arch\":\"32\",\"transitions\":2}],"
	"\"top_transition_recent_growth\":[],"
	"\"cold_syscalls\":["
	"{\"name\":\"twin\",\"nr\":3,\"arch\":\"64\",\"edges\":5,"
	"\"last_edge_at\":11},"
	"{\"name\":\"compat_only\",\"nr\":4,\"arch\":\"32\",\"edges\":3,"
	"\"last_edge_at\":13}]}";

/* A uniarch build lists its one table's syscalls, as the native ABI's
 * whatever the compat slots hold. */
static const char want_uniarch[] =
	",\"top_syscalls\":["
	"{\"name\":\"twin\",\"nr\":3,\"arch\":\"64\",\"edges\":5}],"
	"\"top_recent_growth\":["
	"{\"name\":\"twin\",\"nr\":3,\"arch\":\"64\",\"delta\":5}],"
	"\"top_transition_syscalls\":["
	"{\"name\":\"twin\",\"nr\":3,\"arch\":\"64\",\"transitions\":4}],"
	"\"top_transition_recent_growth\":["
	"{\"name\":\"twin\",\"nr\":3,\"arch\":\"64\",\"delta\":40}],"
	"\"cold_syscalls\":["
	"{\"name\":\"twin\",\"nr\":3,\"arch\":\"64\",\"edges\":5,"
	"\"last_edge_at\":11}]}";

/* One ABI's counts for the syscall numbered @nr: its edges, the calls
 * that decide whether it is cold, its transition slots, and when it last
 * found an edge.  The per-call transition count the growth list reads is
 * ten times the slots, so the two lists cannot be told apart by number. */
static void set_counts(unsigned int nr, bool do32, unsigned long edges,
		       unsigned long calls, unsigned long transitions,
		       unsigned long last_edge_at)
{
	struct kcov_per_syscall *ps = &kcov_shm->per_syscall;
	struct kcov_transitions *tr = &kcov_shm->transitions;

	ps->per_syscall_edges[nr][PICKER_CTX_INIT][do32] = edges;
	ps->per_syscall_calls[nr][PICKER_CTX_INIT][do32] = calls;
	ps->last_edge_at[nr][do32] = last_edge_at;
	tr->per_syscall_transition_edges_real[nr][do32] = transitions;
	tr->per_syscall_transition_edges[nr][do32] = 10 * transitions;
}

/* The section from its first top-N on, as json_emit_kcov_section()
 * writes it to stdout. */
static const char *emit(char *json, size_t size)
{
	const char *tail;

	fake_stdout_capture(json_emit_kcov_section, json, size);
	tail = strstr(json, ",\"top_syscalls\":[");
	if (tail == NULL) {
		fprintf(stderr, "\n    json kcov printed:\n%s\n", json);
		BUG("json kcov: the section has no top_syscalls list");
	}
	return tail;
}

void json_kcov_self_check(void);
void json_kcov_self_check(void)
{
	char json[4096];
	const char *got;

#ifndef ARCH_IS_BIARCH
	/* A uniarch build has the one table. */
	return;
#endif
	kcov_shm = calloc(1, sizeof(*kcov_shm));
	if (kcov_shm == NULL)
		BUG("json kcov: calloc failed");
	biarch = true;
	syscalls_64bit = native_table;
	syscalls_32bit = compat_table;
	max_nr_64bit_syscalls = NR + 1;
	max_nr_32bit_syscalls = NR + 2;

	/* The cold ones are past the saturation cap's calls-per-edge ratio,
	 * the compat twin as productive as any. */
	set_counts(NR, false, 5, 5 * KCOV_SAT_CAP_RATIO, 4, 11);
	set_counts(NR, true, 7, 7, 6, 12);
	set_counts(NR + 1, true, 3, 3 * KCOV_SAT_CAP_RATIO, 2, 13);

	got = emit(json, sizeof(json));
	if (strcmp(got, want) != 0) {
		fprintf(stderr, "\n    json kcov printed:\n%s\n", got);
		BUG("json kcov: a row took its twin's counts, missed its ABI or was left out");
	}

	/* The snapshot took in every row of both tables, the compat
	 * syscall past the native table's end included. */
	got = emit(json, sizeof(json));
	if (strcmp(got, want_quiet) != 0) {
		fprintf(stderr, "\n    json kcov printed:\n%s\n", got);
		BUG("json kcov: the growth snapshot left a syscall out");
	}

	/* Back to a uniarch build, whose compat slots still hold the
	 * counts above, with its one table and the previous window's
	 * snapshots cleared. */
	biarch = false;
	syscalls = native_table;
	max_nr_syscalls = NR + 1;
	syscalls_64bit = NULL;
	syscalls_32bit = NULL;
	max_nr_64bit_syscalls = 0;
	max_nr_32bit_syscalls = 0;
	memset(&kcov_shm->per_syscall.per_syscall_edges_previous, 0,
	       sizeof(kcov_shm->per_syscall.per_syscall_edges_previous));
	memset(&kcov_shm->transitions.per_syscall_transition_edges_previous, 0,
	       sizeof(kcov_shm->transitions.per_syscall_transition_edges_previous));
	got = emit(json, sizeof(json));
	if (strcmp(got, want_uniarch) != 0) {
		fprintf(stderr, "\n    json kcov printed:\n%s\n", got);
		BUG("json kcov: a uniarch build listed a compat slot or lost its ABI key");
	}

	/* Back to the empty tables fake_parent.c provides. */
	syscalls = NULL;
	max_nr_syscalls = 0;
	free(kcov_shm);
	kcov_shm = NULL;
}
