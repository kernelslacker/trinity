/*
 * Self-check for the per-syscall tables plateau_anti_prior_refresh_
 * baseline() and wall_lever_refresh_baseline() (strategy/strategy-
 * plateau.c) publish.  A biarch build's two tables give one number to
 * different syscalls, so each one's anti-prior weight and wall-lever
 * verdict must come from its own ABI's calls and edges: a busy twin must
 * not make a cold syscall look hot, nor a productive twin shield a dead
 * one.
 */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "arch.h"		/* biarch */
#include "debug.h"		/* BUG */
#include "kcov.h"
#include "picker-context.h"	/* PICKER_CTX_INIT */
#include "shm.h"
#include "strategy.h"

#define NR	3

static void set_slot(bool do32, unsigned long calls, unsigned long edges)
{
	kcov_shm->per_syscall.per_syscall_calls[NR][PICKER_CTX_INIT][do32] = calls;
	kcov_shm->per_syscall.per_syscall_edges[NR][PICKER_CTX_INIT][do32] = edges;
}

void plateau_weights_self_check(void);
void plateau_weights_self_check(void)
{
	uint8_t native, compat;

	kcov_shm = calloc(1, sizeof(*kcov_shm));
	if (kcov_shm == NULL)
		BUG("plateau weights: calloc failed");
	biarch = true;
	shm->nr_active_64bit_syscalls = 50;
	shm->nr_active_32bit_syscalls = 50;

	/* 1010 calls over 100 active syscalls is a mean of 10, so with
	 * strategy-plateau.c's maximum boost of 8 the anti-prior floor is
	 * 1 call and the ceiling 80.  The native syscall's 1000 calls hit
	 * the ceiling, a weight of 8 * 10 / 80; its twin's 10 are the
	 * mean, a weight of 8. */
	set_slot(false, 1000, 0);
	set_slot(true, 10, 0);
	plateau_anti_prior_refresh_baseline();
	native = shm->plateau_anti_prior_accept_weight[NR][PICKER_CTX_INIT][0];
	compat = shm->plateau_anti_prior_accept_weight[NR][PICKER_CTX_INIT][1];
	if (native != 1 || compat != 8) {
		fprintf(stderr, "\n    plateau weights: anti-prior native %u, compat %u (want 1 and 8)",
			native, compat);
		BUG("plateau weights: a busy twin made a cold syscall look hot");
	}

	/* 8000 calls over 100 active syscalls is a mean of 80, so the wall
	 * lever qualifies a slot at 320 calls without an edge.  Both
	 * syscalls have 4000 calls; only the compat one ever found an
	 * edge, so only the native one is dead weight. */
	set_slot(false, 4000, 0);
	set_slot(true, 4000, 1);
	wall_lever_refresh_baseline();
	native = shm->wall_lever_suppress[NR][PICKER_CTX_INIT][0];
	compat = shm->wall_lever_suppress[NR][PICKER_CTX_INIT][1];
	if (native != 1 || compat != 0) {
		fprintf(stderr, "\n    plateau weights: wall lever native %u, compat %u (want 1 and 0)",
			native, compat);
		BUG("plateau weights: a productive twin shielded a dead syscall");
	}

	biarch = false;
	shm->nr_active_64bit_syscalls = 0;
	shm->nr_active_32bit_syscalls = 0;
	shm->plateau_anti_prior_baseline_calls = 0;
	shm->wall_lever_baseline_calls = 0;
	memset(shm->plateau_anti_prior_accept_weight, 0,
	       sizeof(shm->plateau_anti_prior_accept_weight));
	memset(shm->wall_lever_suppress, 0, sizeof(shm->wall_lever_suppress));
	free(kcov_shm);
	kcov_shm = NULL;
}
