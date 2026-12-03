/*
 * Self-check for frontier_errno_plateau_should_decay()
 * (strategy/strategy-frontier-errno.c).  A biarch build's two tables
 * give one number to different syscalls, so the verdict on one must come
 * from its own ABI's calls, edges, CMP inserts, transitions and errno
 * buckets: a productive twin must not shield a syscall the kernel keeps
 * refusing, nor its successes dilute that syscall's refusals.
 */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "debug.h"		/* BUG */
#include "kcov.h"
#include "picker-context.h"	/* PICKER_CTX_INIT */
#include "strategy.h"

#define NR	3

/* @do32's syscall failed 950 of its 1000 calls with EINVAL and found
 * nothing new. */
static void set_refused(bool do32)
{
	unsigned long *buckets =
		kcov_shm->errno_state.per_syscall_errno[NR][PICKER_CTX_INIT][do32];

	kcov_shm->per_syscall.per_syscall_calls[NR][PICKER_CTX_INIT][do32] = 1000;
	buckets[ERRNO_BUCKET_EINVAL] = 950;
	buckets[ERRNO_BUCKET_SUCCESS] = 50;
}

/* @do32's syscall succeeded on all of its 1000 calls, ten of which found
 * an edge. */
static void set_productive(bool do32)
{
	kcov_shm->per_syscall.per_syscall_calls[NR][PICKER_CTX_INIT][do32] = 1000;
	kcov_shm->per_syscall.per_syscall_edges[NR][PICKER_CTX_INIT][do32] = 10;
	kcov_shm->errno_state.per_syscall_errno[NR][PICKER_CTX_INIT][do32][ERRNO_BUCKET_SUCCESS] = 1000;
}

/* The syscall of @decaying's ABI decays and its twin is kept. */
static void check_twins(bool decaying, const char *what)
{
	bool dead = frontier_errno_plateau_should_decay(NR, decaying);
	bool twin = frontier_errno_plateau_should_decay(NR, !decaying);

	if (!dead || twin) {
		fprintf(stderr, "\n    frontier errno: %s: refused slot %s, twin %s",
			what, dead ? "decays" : "kept", twin ? "decays" : "kept");
		BUG("frontier errno: one ABI's counters judged its twin");
	}
}

void frontier_errno_self_check(void);
void frontier_errno_self_check(void)
{
	kcov_shm = calloc(1, sizeof(*kcov_shm));
	if (kcov_shm == NULL)
		BUG("frontier errno: calloc failed");

	set_refused(false);
	set_productive(true);
	check_twins(false, "productive compat twin");

	memset(kcov_shm, 0, sizeof(*kcov_shm));
	set_refused(true);
	set_productive(false);
	check_twins(true, "productive native twin");

	/* Both refused, but the compat syscall has novelty of its own,
	 * which releases it alone. */
	memset(kcov_shm, 0, sizeof(*kcov_shm));
	set_refused(false);
	set_refused(true);
	kcov_shm->per_syscall_cmp.per_syscall_cmp_inserts[NR][1] = 1;
	check_twins(false, "compat twin with a CMP insert");

	kcov_shm->per_syscall_cmp.per_syscall_cmp_inserts[NR][1] = 0;
	kcov_shm->transitions.per_syscall_transition_edges_real_local[NR][1] = 1;
	check_twins(false, "compat twin with a new transition");

	free(kcov_shm);
	kcov_shm = NULL;
}
