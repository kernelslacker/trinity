/*
 * The random-rescue classifier (strategy/strategy-rescue.c) and the
 * accounting that feeds it, account_pc_edge_only() in
 * random_syscall/per-syscall-edges.c.  A rescue is a productive call the
 * RANDOM arm picked inside a SR_PLATEAU_FORCE window, not one the frontier
 * or heuristic arm the intervention forced picked, nor a replay or biased
 * chain step; and only a call that had a cmp hint injected is CMP_DERIVED,
 * whatever its syscall's pool holds.
 */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "child.h"
#include "cmp_hints.h"
#include "debug.h"		/* BUG */
#include "fake_parent.h"
#include "minicorpus.h"	/* minicorpus_maybe_snapshot */
#include "random_syscall/strategy-accounting-internal.h"
#include "shm.h"
#include "strategy.h"

#define NR	5

/* persist/minicorpus-snapshot.c is not linked: account_pc_edge_only()'s
 * snapshot cadence has nothing to save here. */
void minicorpus_maybe_snapshot(void)
{
}

static void check_class(struct syscallrecord *rec, struct childdata *child,
			unsigned int cold_skip_pct, bool injected,
			enum random_rescue_class want, const char *what)
{
	enum random_rescue_class got;

	child->cmp_hint_injected_this_call = injected;
	got = classify_random_rescue(rec, child, cold_skip_pct);
	if (got == want)
		return;
	fprintf(stderr, "\n    random rescue: %s: %s, want %s", what,
		random_rescue_class_name(got), random_rescue_class_name(want));
	BUG("random rescue: a rescue went to the wrong class");
}

/* A productive call of @child's under a forced window, and whether it was
 * counted as a rescue of class @want. */
static void check_counted(struct syscallrecord *rec, struct childdata *child,
			  int strategy, enum random_rescue_class want,
			  unsigned long want_count, const char *what)
{
	child->strategy_at_pick = strategy;
	account_pc_edge_only(child, rec, 1, 0);
	if (shm->random_rescue_class_count[want] == want_count)
		return;
	fprintf(stderr, "\n    random rescue: %s: %s counted %lu, want %lu",
		what, random_rescue_class_name(want),
		shm->random_rescue_class_count[want], want_count);
	BUG("random rescue: a call was counted as the wrong rescue");
}

void random_rescue_self_check(void);
void random_rescue_self_check(void)
{
	struct cmp_hints_shared *saved_hints = cmp_hints_shm;
	int saved_reason = __atomic_load_n(&shm->current_selection_reason,
					   __ATOMIC_RELAXED);
	unsigned long saved_pool_edges =
		shm->stats.picker_bandit.bandit_pool_edges_discovered;
	struct syscallrecord rec;
	struct childdata *child;

	cmp_hints_shm = calloc(1, sizeof(*cmp_hints_shm));
	child = fake_childdata_calloc();
	if (cmp_hints_shm == NULL || child == NULL)
		BUG("random rescue: calloc failed");
	memset(&rec, 0, sizeof(rec));
	rec.nr = NR;

	/* A syscall the heuristic's cold-skip would have passed over is
	 * COLD_SKIP first.  Learned constants in its pool say nothing
	 * about this call; one injected into its args does. */
	cmp_hints_shm->pools[NR][0].count = 3;
	check_class(&rec, child, 50, true, RRC_COLD_SKIP, "cold syscall");
	check_class(&rec, child, 0, false, RRC_UNKNOWN,
		    "pool hints, none injected");
	check_class(&rec, child, 0, true, RRC_CMP_DERIVED, "injected hint");
	cmp_hints_shm->pools[NR][0].count = 0;
	check_class(&rec, child, 0, true, RRC_CMP_DERIVED,
		    "injected hint, empty pool now");

	/* Only the RANDOM arm's picks are rescues.  The frontier and
	 * heuristic arms an intervention forces, and replay or biased
	 * chain steps (strategy_at_pick -1), are not, nor is anything
	 * outside a forced window. */
	memset(shm->random_rescue_class_count, 0,
	       sizeof(shm->random_rescue_class_count));
	__atomic_store_n(&shm->current_selection_reason, SR_PLATEAU_FORCE,
			 __ATOMIC_RELAXED);
	child->cmp_hint_injected_this_call = true;
	check_counted(&rec, child, STRATEGY_COVERAGE_FRONTIER, RRC_CMP_DERIVED,
		      0, "frontier pick");
	check_counted(&rec, child, STRATEGY_HEURISTIC, RRC_CMP_DERIVED, 0,
		      "heuristic pick");
	check_counted(&rec, child, -1, RRC_CMP_DERIVED, 0,
		      "replay or biased step");
	check_counted(&rec, child, STRATEGY_RANDOM, RRC_CMP_DERIVED, 1,
		      "random pick");
	__atomic_store_n(&shm->current_selection_reason, SR_NORMAL_UCB,
			 __ATOMIC_RELAXED);
	check_counted(&rec, child, STRATEGY_RANDOM, RRC_CMP_DERIVED, 1,
		      "random pick outside a forced window");

	memset(shm->random_rescue_class_count, 0,
	       sizeof(shm->random_rescue_class_count));
	memset(shm->pc_edge_calls_by_strategy, 0,
	       sizeof(shm->pc_edge_calls_by_strategy));
	memset(shm->pc_edge_count_by_strategy, 0,
	       sizeof(shm->pc_edge_count_by_strategy));
	shm->stats.picker_bandit.bandit_pool_edges_discovered =
		saved_pool_edges;
	__atomic_store_n(&shm->current_selection_reason, saved_reason,
			 __ATOMIC_RELAXED);
	free(child);
	free(cmp_hints_shm);
	cmp_hints_shm = saved_hints;
}

