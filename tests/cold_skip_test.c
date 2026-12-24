/*
 * Self-check for kcov_syscall_cold_skip_pct() (kcov/cold-skip.c).  A
 * biarch build's two tables give one number to different syscalls (3 is
 * close natively and read in the compat table), so the verdict on one
 * must come from its own ABI's counters and warm-start priors: a dead
 * twin must not make a productive syscall cold, nor a productive twin
 * shield a dead one.
 */

#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>

#include "debug.h"		/* BUG */
#include "kcov.h"
#include "picker-context.h"	/* PICKER_CTX_INIT */

#define NR	3

static void set_counts(bool do32, unsigned long calls, unsigned long edges)
{
	kcov_shm->per_syscall.per_syscall_calls[NR][PICKER_CTX_INIT][do32] = calls;
	kcov_shm->per_syscall.per_syscall_edges[NR][PICKER_CTX_INIT][do32] = edges;
}

static void set_priors(bool do32, unsigned long calls, unsigned long edges)
{
	kcov_shm->per_syscall.per_syscall_calls_prior[NR][do32] = calls;
	kcov_shm->per_syscall.per_syscall_edges_prior[NR][do32] = edges;
}

/* @live_abi has produced edges, the last of them just now; its twin has
 * been called as often for nothing, past the saturation cap's floor. */
static void check_twins(bool live_abi, const char *what)
{
	unsigned int live, dead;

	live = kcov_syscall_cold_skip_pct(NR, live_abi);
	dead = kcov_syscall_cold_skip_pct(NR, !live_abi);
	if (live != 0 || dead != KCOV_SAT_CAP_SKIP_PCT) {
		fprintf(stderr, "\n    cold skip: dead %s twin: live slot %u%%, dead slot %u%% (want 0 and %u)",
			what, live, dead, KCOV_SAT_CAP_SKIP_PCT);
		BUG("cold skip: one ABI's counters judged its twin");
	}
}

void cold_skip_self_check(void);
void cold_skip_self_check(void)
{
	kcov_shm = calloc(1, sizeof(*kcov_shm));
	if (kcov_shm == NULL)
		BUG("cold skip: calloc failed");
	kcov_shm->coverage.total_calls = 10 * KCOV_SAT_CAP_CALLS;
	kcov_shm->per_syscall.last_edge_at[NR][0] = 10 * KCOV_SAT_CAP_CALLS;
	kcov_shm->per_syscall.last_edge_at[NR][1] = 10 * KCOV_SAT_CAP_CALLS;

	set_counts(false, 2 * KCOV_SAT_CAP_CALLS, KCOV_SAT_CAP_CALLS);
	set_counts(true, 2 * KCOV_SAT_CAP_CALLS, 0);
	check_twins(false, "compat");

	set_counts(false, 2 * KCOV_SAT_CAP_CALLS, 0);
	set_counts(true, 2 * KCOV_SAT_CAP_CALLS, KCOV_SAT_CAP_CALLS);
	check_twins(true, "native");

	/* The same from last run's evidence alone: nothing called yet this
	 * run, so only the priors can cap a slot. */
	set_counts(false, 0, 0);
	set_counts(true, 0, 0);
	set_priors(false, 2 * KCOV_SAT_CAP_CALLS, KCOV_SAT_CAP_CALLS);
	set_priors(true, 2 * KCOV_SAT_CAP_CALLS, 0);
	check_twins(false, "compat prior");

	/* Both twins have produced edges, the native one its last just
	 * now, the compat one more than two cold thresholds ago: each is
	 * as stale as its own last edge, which puts the compat syscall on
	 * the ramp's second step. */
	set_priors(false, 0, 0);
	set_priors(true, 0, 0);
	set_counts(false, 2 * KCOV_SAT_CAP_CALLS, KCOV_SAT_CAP_CALLS);
	set_counts(true, 2 * KCOV_SAT_CAP_CALLS, KCOV_SAT_CAP_CALLS);
	kcov_shm->coverage.total_calls = 3 * KCOV_COLD_THRESHOLD;
	kcov_shm->per_syscall.last_edge_at[NR][0] = 3 * KCOV_COLD_THRESHOLD;
	kcov_shm->per_syscall.last_edge_at[NR][1] = KCOV_COLD_THRESHOLD - 1;
	if (kcov_syscall_cold_skip_pct(NR, false) != 0 ||
	    kcov_syscall_cold_skip_pct(NR, true) != 60) {
		fprintf(stderr, "\n    cold skip: fresh native %u%%, stale compat %u%% (want 0 and 60)",
			kcov_syscall_cold_skip_pct(NR, false),
			kcov_syscall_cold_skip_pct(NR, true));
		BUG("cold skip: one ABI's last edge set its twin's staleness");
	}

	/* Just past one cold threshold is the ramp's first step, its 50%
	 * base. */
	kcov_shm->per_syscall.last_edge_at[NR][1] = 2 * KCOV_COLD_THRESHOLD - 1;
	if (kcov_syscall_cold_skip_pct(NR, true) != 50) {
		fprintf(stderr, "\n    cold skip: first step %u%% (want 50)",
			kcov_syscall_cold_skip_pct(NR, true));
		BUG("cold skip: the ramp skipped its 50% first step");
	}

	/* A prior held at KCOV_PRIOR_MAX, the most a load leaves, has room
	 * for this run's count on top: the sum stays past the cap's floor
	 * rather than wrapping to a few calls. */
	set_priors(false, KCOV_PRIOR_MAX, 0);
	set_counts(false, 5, 0);
	if (kcov_syscall_cold_skip_pct(NR, false) != KCOV_SAT_CAP_SKIP_PCT) {
		fprintf(stderr, "\n    cold skip: a full prior and 5 calls: %u%% (want %u)",
			kcov_syscall_cold_skip_pct(NR, false),
			KCOV_SAT_CAP_SKIP_PCT);
		BUG("cold skip: a full prior wrapped with this run's count");
	}

	free(kcov_shm);
	kcov_shm = NULL;
}
