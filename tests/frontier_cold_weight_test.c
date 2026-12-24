/*
 * Self-check for frontier_cold_weight() and cmp_frontier_weight()
 * (random_syscall/pick-frontier-weight.c), the coverage-frontier
 * picker's weights for a syscall once the frontier ring goes silent.  A
 * biarch build's two tables give one number to different syscalls, so
 * the weight of one must come from its own ABI's call, edge, per-call
 * yield and CMP counters, not its twin's.  The blend arm keeps the
 * call-count weight's zero for a syscall that has found nothing; new
 * transitions lift it out only where they are live.
 */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "child.h"
#include "cmp-frontier.h"	/* CMP_FRONTIER_SIGNAL_SCALE */
#include "debug.h"		/* BUG */
#include "fake_parent.h"
#include "kcov.h"
#include "picker-context.h"	/* PICKER_CTX_INIT */
#include "random-syscall-internal.h"
#include "shm.h"

#define NR	3

/* Owned by kcov/kcov.c in production, where COMBINED is the default.
 * A check about the transition term sets the mode it needs and puts
 * back OFF, which keeps the term out of the blend. */
enum kcov_transition_reward_mode kcov_transition_reward_mode =
	KCOV_TRANSITION_REWARD_OFF;

static void set_counts(bool do32, unsigned long calls, unsigned long edges)
{
	kcov_shm->per_syscall.per_syscall_calls[NR][PICKER_CTX_INIT][do32] = calls;
	kcov_shm->per_syscall.per_syscall_edges[NR][PICKER_CTX_INIT][do32] = edges;
}

static void check_weight(bool do32, struct childdata *child,
			 unsigned long want, const char *what)
{
	unsigned long got = frontier_cold_weight(NR, do32, child);

	if (got != want) {
		fprintf(stderr, "\n    frontier cold weight: %s: %lu, want %lu",
			what, got, want);
		BUG("frontier cold weight: a syscall got the wrong weight");
	}
}

/* As check_weight(), and the blend the A/B note recorded must be
 * @want_noted. */
static void check_noted_weight(bool do32, struct childdata *child,
			       unsigned long want, unsigned long want_noted,
			       const char *what)
{
	unsigned long before = shm->stats.frontier.plateau.blend_new_weight_sum;
	unsigned long noted;

	check_weight(do32, child, want, what);
	noted = shm->stats.frontier.plateau.blend_new_weight_sum - before;
	if (noted != want_noted) {
		fprintf(stderr, "\n    frontier cold weight: %s: noted %lu, want %lu",
			what, noted, want_noted);
		BUG("frontier cold weight: the A/B note saw the wrong blend");
	}
}

void frontier_cold_weight_self_check(void);
void frontier_cold_weight_self_check(void)
{
	struct childdata *blend_child;

	kcov_shm = calloc(1, sizeof(*kcov_shm));
	blend_child = fake_childdata_calloc();
	if (kcov_shm == NULL || blend_child == NULL)
		BUG("frontier cold weight: calloc failed");

	/* One call in four of the native syscall found an edge; its twin,
	 * called as often, never did, which leaves it no weight. */
	set_counts(false, 1000, 250);
	set_counts(true, 1000, 0);
	check_weight(false, NULL, FRONTIER_COLD_SCALE * 3 / 4,
		     "native syscall beside a dead twin");
	check_weight(true, NULL, 0, "dead compat syscall beside a live twin");

	/* The blend adds credit for each call's bucket transitions and
	 * the width of its traces; a twin's yield must not lower the
	 * weight. */
	blend_child->frontier_blend_arm_b = true;
	kcov_shm->per_syscall_cmp.per_syscall_diag[NR][1].bucket_bits_real = 1UL << 20;
	kcov_shm->per_syscall_cmp.per_syscall_diag[NR][1].distinct_pcs = 1UL << 20;
	check_weight(false, blend_child, FRONTIER_COLD_SCALE * 3 / 4,
		     "blend of a native syscall beside a yielding twin");

	/* The twin never found an edge.  The PCs its calls walked are no
	 * discovery, nor are bucket bits a warm start reloaded from an
	 * earlier session while its edges started over, so the blend
	 * leaves it the call-count weight's zero, with or without them. */
	check_weight(true, blend_child, 0,
		     "blend of a dead compat syscall with reloaded bucket bits");
	kcov_shm->per_syscall_cmp.per_syscall_diag[NR][1].bucket_bits_real = 0;
	check_weight(true, blend_child, 0,
		     "blend of a dead compat syscall that walked PCs");
	kcov_shm->per_syscall_cmp.per_syscall_diag[NR][1].distinct_pcs = 0;
	check_weight(true, blend_child, 0,
		     "blend of a dead compat syscall with no trace");

	/* New transitions are a discovery the edge count misses: where
	 * they are live, 2^20 of them lift a syscall with no edge out of
	 * the zero, by an ilog2 of 20 for them and 40 for its trace
	 * width.  The call-count arm still gives it none. */
	kcov_transition_reward_mode = KCOV_TRANSITION_REWARD_COMBINED;
	kcov_shm->per_syscall_cmp.per_syscall_diag[NR][1].distinct_pcs = 1UL << 20;
	kcov_shm->transitions.per_syscall_transition_edges_real_local[NR][1] = 1UL << 20;
	check_weight(true, blend_child,
		     FRONTIER_COLD_SCALE - 60 * FRONTIER_COLD_SCALE / 1000,
		     "blend of a compat syscall that found only transitions");
	check_weight(true, NULL, 0,
		     "compat syscall that found only transitions");
	kcov_shm->transitions.per_syscall_transition_edges_real_local[NR][1] = 0;
	kcov_shm->per_syscall_cmp.per_syscall_diag[NR][1].bucket_bits_real = 1UL << 20;
	kcov_transition_reward_mode = KCOV_TRANSITION_REWARD_OFF;

	/* With the transition term live, a twin's new transitions must not
	 * lower the weight either, while the syscall's own do: 2^20 of
	 * them add an ilog2 of 20 to its 250 productive calls. */
	kcov_transition_reward_mode = KCOV_TRANSITION_REWARD_COMBINED;
	kcov_shm->transitions.per_syscall_transition_edges_real_local[NR][1] = 1UL << 20;
	check_weight(false, blend_child, FRONTIER_COLD_SCALE * 3 / 4,
		     "blend of a native syscall beside a twin's transitions");
	kcov_shm->transitions.per_syscall_transition_edges_real_local[NR][0] = 1UL << 20;
	check_noted_weight(false, blend_child,
			   FRONTIER_COLD_SCALE - 270 * FRONTIER_COLD_SCALE / 1000,
			   FRONTIER_COLD_SCALE - 270 * FRONTIER_COLD_SCALE / 1000,
			   "blend of a native syscall's own transitions");

	/* Shadow-only measures the transitions without acting on them:
	 * the A/B note gets the blend with them, the blend arm the weight
	 * OFF gives it.  That leaves a compat syscall whose only discovery
	 * is transitions in the zero, though the note credits its 2^20
	 * bucket bits, trace width and transitions with an ilog2 of 80. */
	kcov_transition_reward_mode = KCOV_TRANSITION_REWARD_SHADOW_ONLY;
	check_noted_weight(false, blend_child, FRONTIER_COLD_SCALE * 3 / 4,
			   FRONTIER_COLD_SCALE - 270 * FRONTIER_COLD_SCALE / 1000,
			   "shadow blend of a native syscall's own transitions");
	check_noted_weight(true, blend_child, 0,
			   FRONTIER_COLD_SCALE - 80 * FRONTIER_COLD_SCALE / 1000,
			   "shadow blend of a compat syscall that found only transitions");
	kcov_transition_reward_mode = KCOV_TRANSITION_REWARD_OFF;

	free(blend_child);
	free(kcov_shm);
	kcov_shm = NULL;
}

static void check_cmp_weight(bool do32, unsigned long want, const char *what)
{
	unsigned long got = cmp_frontier_weight(NR, do32);

	if (got != want) {
		fprintf(stderr, "\n    cmp frontier weight: %s: %lu, want %lu",
			what, got, want);
		BUG("cmp frontier weight: one ABI's CMP counters weighed its twin");
	}
}

/* @do32's syscall has made 255 pool inserts and turned every one of
 * its 64 injected hints into a PC edge, each worth an ilog2 of 8;
 * its twin has done nothing. */
static void set_cmp_yield(bool do32)
{
	struct kcov_cmp_hint_ps *ps = &kcov_shm->cmp_hint_ps;

	memset(kcov_shm, 0, sizeof(*kcov_shm));
	kcov_shm->per_syscall_cmp.per_syscall_cmp_inserts[NR][do32] = 255;
	ps->per_syscall_cmp_injected[NR][do32] = 64;
	ps->per_syscall_cmp_hint_pc_wins[NR][do32] = 64;
}

void cmp_frontier_weight_self_check(void);
void cmp_frontier_weight_self_check(void)
{
	kcov_shm = calloc(1, sizeof(*kcov_shm));
	if (kcov_shm == NULL)
		BUG("cmp frontier weight: calloc failed");

	set_cmp_yield(false);
	check_cmp_weight(false, 16 * CMP_FRONTIER_SIGNAL_SCALE,
			 "native syscall beside a dead twin");
	check_cmp_weight(true, 0, "dead compat syscall beside a live twin");

	set_cmp_yield(true);
	check_cmp_weight(true, 16 * CMP_FRONTIER_SIGNAL_SCALE,
			 "compat syscall beside a dead twin");
	check_cmp_weight(false, 0, "dead native syscall beside a live twin");

	/* Childops make native calls alone, so the 15 inserts their lane
	 * made under NR, an ilog2 of 4, are the native syscall's. */
	kcov_shm->childop_cmp.childop_cmp_pool_inserts[NR] = 15;
	check_cmp_weight(false, 4 * CMP_FRONTIER_SIGNAL_SCALE,
			 "native syscall with childop inserts alone");
	check_cmp_weight(true, 16 * CMP_FRONTIER_SIGNAL_SCALE,
			 "compat syscall beside childop inserts");

	free(kcov_shm);
	kcov_shm = NULL;
}
