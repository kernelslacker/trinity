/*
 * Self-check for frontier_spare_lane_decide()'s arggen lane
 * (strategy/strategy-frontier-spare.c) and the no-novelty baselines a
 * productive event arms for it (strategy-frontier.c).  A biarch build's
 * two tables give one number to different syscalls, so a twin's CMP
 * insert must not spare a syscall, nor a twin's earlier successes hide
 * a syscall's first one.
 */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "debug.h"		/* BUG */
#include "kcov.h"
#include "picker-context.h"	/* PICKER_CTX_INIT */
#include "shm.h"
#include "strategy.h"

#define NR	3U

static void set_counters(bool do32, unsigned long inserts,
			 unsigned long successes)
{
	kcov_shm->per_syscall_cmp.per_syscall_cmp_inserts[NR][do32] = inserts;
	kcov_shm->errno_state.per_syscall_errno[NR][PICKER_CTX_INIT][do32][ERRNO_BUCKET_SUCCESS] =
		successes;
}

/* Both syscalls find an edge, which arms their baselines; their rings
 * are then emptied so that the arggen lane is the one asked. */
static void arm_baselines(void)
{
	frontier_record_new_edge(NR, false);
	frontier_record_new_edge(NR, true);
	memset(shm->frontier_history[NR], 0, sizeof(shm->frontier_history[NR]));
	memset(shm->frontier_recent_count_cached[NR], 0,
	       sizeof(shm->frontier_recent_count_cached[NR]));
}

static void check_arggen(bool do32, bool want, const char *what)
{
	bool got = frontier_spare_lane_decide(NR, do32) == FRONTIER_SPARE_ARGGEN;

	if (got != want) {
		fprintf(stderr, "\n    frontier spare: %s: arggen spare %d, want %d",
			what, got, want);
		BUG("frontier spare: one ABI's novelty judged for its twin");
	}
}

void frontier_spare_self_check(void);
void frontier_spare_self_check(void)
{
	struct frontier_per_syscall_stats *ps = &shm->stats.frontier.per_syscall;

	kcov_shm = calloc(1, sizeof(*kcov_shm));
	if (kcov_shm == NULL)
		BUG("frontier spare: calloc failed");

	/* The compat syscall's own CMP insert spares it, and not its twin. */
	set_counters(false, 5, 0);
	set_counters(true, 7, 0);
	arm_baselines();
	set_counters(true, 8, 0);
	check_arggen(false, false, "native syscall beside a compat insert");
	check_arggen(true, true, "compat syscall with an insert of its own");

	/* The native syscall's first success spares it, though its twin
	 * had succeeded before. */
	set_counters(false, 5, 0);
	set_counters(true, 8, 3);
	arm_baselines();
	set_counters(false, 5, 1);
	check_arggen(false, true, "first native success beside compat ones");
	check_arggen(true, false, "compat syscall with no new success");

	memset(ps->silent_cmp_baseline[NR], 0, sizeof(ps->silent_cmp_baseline[NR]));
	memset(ps->silent_errno_success_baseline[NR], 0,
	       sizeof(ps->silent_errno_success_baseline[NR]));
	shm->frontier_max_weight_cached = 0;
	free(kcov_shm);
	kcov_shm = NULL;
}
