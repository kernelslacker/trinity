/*
 * Self-check for the picker-context stamp's bound.  context_id sits in
 * shared childdata, where a stray store can leave any value, and it
 * indexes the [nr][PICKER_NCTX] tables the picker reads and the
 * per-call accounting writes: a stamp past the axis must take the INIT
 * slice, not a slot of the next syscall's row.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include "child.h"
#include "debug.h"		/* BUG */
#include "fake_parent.h"
#include "kcov.h"
#include "picker-context.h"
#include "shm.h"
#include "strategy.h"

extern struct childdata *fake_this_child;	/* fake_shm.c */

#define NR	3

void picker_ctx_self_check(void);
void picker_ctx_self_check(void)
{
	struct childdata *child;
	unsigned int i;

	child = fake_childdata_calloc();
	kcov_shm = calloc(1, sizeof(*kcov_shm));
	if (child == NULL || kcov_shm == NULL)
		BUG("picker ctx: calloc failed");
	/* One past the axis: unclamped, [NR][stamp] is [NR + 1][INIT]. */
	child->context_id = PICKER_NCTX;
	fake_this_child = child;

	/* The anti-prior gate: NR's own weight refuses every draw, the
	 * next row's takes every one. */
	shm->plateau_anti_prior_baseline_calls = 1;
	shm->plateau_anti_prior_accept_weight[NR][PICKER_CTX_INIT][0] = 0;
	shm->plateau_anti_prior_accept_weight[NR + 1][PICKER_CTX_INIT][0] = UINT8_MAX;
	for (i = 0; i < 64; i++)
		if (plateau_anti_prior_accept(NR, false))
			BUG("picker ctx: a stamp past the axis read the next syscall's anti-prior weight");

	/* The wall lever: NR is not suppressed, the next row is. */
	kcov_shm->plateau.plateau_active = true;
	shm->wall_lever_baseline_calls = 1;
	shm->wall_lever_suppress[NR + 1][PICKER_CTX_INIT][0] = 1;
	if (wall_lever_should_suppress_shadow(NR, false))
		BUG("picker ctx: a stamp past the axis read the next syscall's wall-lever verdict");

	shm->plateau_anti_prior_baseline_calls = 0;
	shm->plateau_anti_prior_accept_weight[NR + 1][PICKER_CTX_INIT][0] = 0;
	shm->wall_lever_baseline_calls = 0;
	shm->wall_lever_suppress[NR + 1][PICKER_CTX_INIT][0] = 0;
	fake_this_child = NULL;
	free(kcov_shm);
	kcov_shm = NULL;
	free(child);
}
