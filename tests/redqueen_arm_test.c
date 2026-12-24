/*
 * Self-check for the RedQueen re-exec tail of dispatch_step()
 * (random_syscall/dispatch-step.c), run on a CMP-mode child whose kcov
 * is off and whose syscalls the test answers: the burst-drain arms only
 * drain differently inside a CMP_RISING_PC_FLAT plateau burst, so only a
 * burst's re-execs count against an arm, by the operands they turned up;
 * and a re-exec, which no picker chose, completes no arm's pick.
 */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "arg-decoder.h"		/* output_syscall_prefix */
#include "child.h"
#include "child-api.h"			/* child_syscall_ring_push */
#include "debug.h"			/* BUG */
#include "fake_parent.h"
#include "kcov.h"
#include "minicorpus.h"			/* minicorpus_mut_attrib_* */
#include "random_syscall/strategy-accounting-internal.h"	/* maybe_rotate_strategy */
#include "shm.h"
#include "strategy.h"			/* PLATEAU_HYPOTHESIS_CMP_RISING_PC_FLAT */
#include "syscall.h"
#include "tables.h"

extern bool (*fake_syscall)(long number, const unsigned long a[6],
			    long *ret);	/* landlock_test.c */

/* chain_bias_test.c wraps dispatch_step(); this test runs the real one. */
bool __real_dispatch_step(struct childdata *child, struct syscallentry *entry,
			  bool *found_new, unsigned long *new_cmp_out,
			  unsigned long *new_transition_out);

/* What dispatch_step() reaches that the test binary does not link. */
void output_syscall_prefix(struct syscallrecord *rec, struct syscallentry *entry)
{
	(void) rec;
	(void) entry;
}

void output_syscall_postfix(struct syscallrecord *rec)
{
	(void) rec;
}

void child_syscall_ring_push(struct child_syscall_ring *ring,
			     const struct syscallrecord *rec)
{
	(void) ring;
	(void) rec;
}

/* random_syscall/strategy-rotate.c is in the link for epoch_reset_test.c,
 * so the rotation the dispatch step ends with is wrapped, not stubbed. */
void __wrap_maybe_rotate_strategy(void);
void __wrap_maybe_rotate_strategy(void)
{
}

void minicorpus_mut_attrib_commit(bool found_new)
{
	(void) found_new;
}

void minicorpus_mut_attrib_set_cmp_source(void)
{
}

/* The comparisons each collect turns up: the dispatched call's, which
 * opens the re-exec gate, then the re-exec's. */
#define PARENT_CMPS	1
#define REEXEC_CMPS	3

static unsigned int collects;

unsigned long kcov_collect_cmp(struct kcov_child *kc, unsigned int nr,
			       bool do32, bool is_explorer,
			       int strategy_at_pick)
{
	(void) kc;
	(void) nr;
	(void) do32;
	(void) is_explorer;
	(void) strategy_at_pick;
	return collects++ == 0 ? PARENT_CMPS : REEXEC_CMPS;
}

static bool answer_every_call(long number, const unsigned long a[6],
			      long *ret)
{
	(void) number;
	(void) a;
	*ret = 0;
	return true;
}

static struct syscall_runtime target_rt;

static struct syscallentry target = {
	.name = "target",
	.num_args = 1,
	.rt = &target_rt,
};

/* One dispatch of slot 0 with one pin staged for a re-exec. */
static void dispatch_with_pin(struct childdata *child)
{
	struct reexec_pending pin = {
		.value = 0x41414141UL,
		.size = sizeof(unsigned long),
		.slot = 1,
		.field_kind = REEXEC_FIELD_NONE,
	};

	child->syscall.nr = 0;
	child->syscall.do32bit = false;
	child->reexec_pending[0] = pin;
	child->reexec_pending_count = 1;
	collects = 0;
	__real_dispatch_step(child, &target, NULL, NULL, NULL);
}

static void arm_counts_only_in_burst(struct childdata *child)
{
	struct kcov_reexec_arms *arms = &kcov_shm->reexec_arms;
	unsigned int tries;

	/* Outside a burst the 1-in-4 rate gate decides; dispatch until it
	 * lets a re-exec through. */
	for (tries = 0; tries < 64 &&
	     kcov_shm->reexec_flat.reexec_attempts == 0; tries++)
		dispatch_with_pin(child);
	if (kcov_shm->reexec_flat.reexec_attempts == 0)
		BUG("redqueen arm: the rate gate never let a re-exec through");
	if (arms->reexec_attempts_by_arm[0] != 0 ||
	    arms->reexec_attempts_by_arm[1] != 0 ||
	    arms->reexec_new_cmps_by_arm[0] != 0 ||
	    arms->reexec_new_cmps_by_arm[1] != 0)
		BUG("redqueen arm: a re-exec outside a plateau burst counted against an arm");

	kcov_shm->plateau.plateau_active = true;
	__atomic_store_n(&shm->plateau_current_hypothesis,
			 PLATEAU_HYPOTHESIS_CMP_RISING_PC_FLAT, __ATOMIC_RELAXED);
	dispatch_with_pin(child);
	if (arms->reexec_attempts_by_arm[1] != 1 ||
	    arms->reexec_new_cmps_by_arm[1] != REEXEC_CMPS ||
	    arms->reexec_attempts_by_arm[0] != 0 ||
	    arms->reexec_new_cmps_by_arm[0] != 0) {
		fprintf(stderr, "\n    redqueen arm: arm B %lu attempts, %lu cmps",
			arms->reexec_attempts_by_arm[1],
			arms->reexec_new_cmps_by_arm[1]);
		BUG("redqueen arm: a burst re-exec was not counted against its arm");
	}
}

/* An explorer's pick is credited to RANDOM, so its dispatched call
 * completes one RANDOM pick; the re-exec the burst then fires must not
 * complete another. */
static void reexec_completes_no_pick(struct childdata *child)
{
	unsigned long attempts = kcov_shm->reexec_flat.reexec_attempts;
	unsigned long before =
		shm->strategy_completed_calls[STRATEGY_RANDOM];

	child->is_explorer = true;
	child->pick_credited_arm = STRATEGY_RANDOM;
	dispatch_with_pin(child);
	child->is_explorer = false;
	if (kcov_shm->reexec_flat.reexec_attempts != attempts + 1)
		BUG("redqueen arm: the burst fired no re-exec");
	if (shm->strategy_completed_calls[STRATEGY_RANDOM] != before + 1) {
		fprintf(stderr, "\n    redqueen arm: RANDOM completed %lu picks, want 1",
			shm->strategy_completed_calls[STRATEGY_RANDOM] - before);
		BUG("redqueen arm: a re-exec completed an explorer's pick");
	}
}

void redqueen_arm_self_check(void);
void redqueen_arm_self_check(void)
{
	struct kcov_shared *saved_kcov = kcov_shm;
	int saved_hyp = __atomic_load_n(&shm->plateau_current_hypothesis,
					__ATOMIC_RELAXED);
	struct syscalltable table = { .entry = &target };
	struct childdata *child;

	kcov_shm = calloc(1, sizeof(*kcov_shm));
	child = fake_childdata_calloc();
	if (kcov_shm == NULL || child == NULL)
		BUG("redqueen arm: calloc failed");
	child->fail_nth_fd = -1;
	child->kcov.mode = KCOV_MODE_CMP;
	child->redqueen_enabled = true;
	child->burst_drain_arm_b = true;
	child->strategy_at_pick = -1;
	child->pick_credited_arm = -1;
	syscalls = syscalls_32bit = syscalls_64bit = &table;
	max_nr_syscalls = max_nr_32bit_syscalls = max_nr_64bit_syscalls = 1;
	fake_syscall = answer_every_call;

	arm_counts_only_in_burst(child);
	reexec_completes_no_pick(child);

	fake_syscall = NULL;
	syscalls = syscalls_32bit = syscalls_64bit = NULL;
	max_nr_syscalls = max_nr_32bit_syscalls = max_nr_64bit_syscalls = 0;
	__atomic_store_n(&shm->plateau_current_hypothesis, saved_hyp,
			 __ATOMIC_RELAXED);
	free(child);
	free(kcov_shm);
	kcov_shm = saved_kcov;
}
