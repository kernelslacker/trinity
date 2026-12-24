/*
 * Self-check for the minicorpus field mutator's structured shadow
 * (persist/minicorpus-field-mutate.c): it reads the live picker's draw,
 * so it agrees with the live pick whenever the two op distributions
 * match, and parts from it where they do not.
 */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "child.h"
#include "debug.h"		/* BUG */
#include "fake_parent.h"
#include "minicorpus.h"
#include "syscall.h"		/* struct arg_param, ARG_RANGE */

#include "persist/minicorpus-internal.h"	/* minicorpus_mutate_arg_stacked */

extern struct childdata *fake_this_child;	/* fake_shm.c */

/* persist/minicorpus-accounting.c is not linked: nothing here commits
 * the attribution the mutator stashes. */
unsigned int mut_attrib[MUT_NUM_OPS];
unsigned int mut_structured_attrib[MUT_NUM_OPS];

#define SHADOW_SAMPLES	4000UL

static const struct arg_param range_param = {
	.range = { .low = 0, .hi = 100 },
};

/* One single-op mutation per sample on a structured ARG_RANGE slot,
 * from an Arm B child; returns how many the shadow sampled. */
static unsigned long run_samples(void)
{
	unsigned long i;

	minicorpus_shm->mut_structured_shadow_samples = 0;
	minicorpus_shm->mut_structured_shadow_divergences = 0;
	for (i = 0; i < SHADOW_SAMPLES; i++)
		(void) minicorpus_mutate_arg_stacked(50, 1, ARG_RANGE,
						     &range_param);
	return minicorpus_shm->mut_structured_shadow_samples;
}

/* Structured stats equal to the live ones double every op's weight, so
 * the shadow's distribution is the live one and no pick may differ. */
static void matched_distributions_agree(void)
{
	unsigned int i;

	for (i = 0; i < MUT_NUM_OPS; i++) {
		minicorpus_shm->mut_trials[i] = 10 + 3 * i;
		minicorpus_shm->mut_wins[i] = i;
		minicorpus_shm->mut_structured_trials[i] = 10 + 3 * i;
		minicorpus_shm->mut_structured_wins[i] = i;
	}
	if (run_samples() != SHADOW_SAMPLES)
		BUG("field mutate: the shadow skipped a structured slot");
	if (minicorpus_shm->mut_structured_shadow_divergences != 0) {
		fprintf(stderr, "\n    field mutate: %lu of %lu picks diverged",
			minicorpus_shm->mut_structured_shadow_divergences,
			SHADOW_SAMPLES);
		BUG("field mutate: the shadow diverged from a matching distribution");
	}
}

/* Structured stats that favour op 0 move mass the live picker does not
 * have, so some picks must differ.  On one shared draw the live and
 * combined distributions overlap on about 42% of it, so about 58% of
 * picks differ; a shadow drawing on its own would differ at 87.5%, and
 * one weighing the structured arm alone at about 84%. */
static void skewed_distributions_diverge(void)
{
	unsigned long div;
	unsigned int i;

	for (i = 0; i < MUT_NUM_OPS; i++) {
		minicorpus_shm->mut_trials[i] = 0;
		minicorpus_shm->mut_wins[i] = 0;
		minicorpus_shm->mut_structured_trials[i] = 1000;
		minicorpus_shm->mut_structured_wins[i] = i == 0 ? 1000 : 0;
	}
	if (run_samples() != SHADOW_SAMPLES)
		BUG("field mutate: the shadow skipped a structured slot");
	div = minicorpus_shm->mut_structured_shadow_divergences;
	if (div == 0 || div >= SHADOW_SAMPLES * 7 / 10) {
		fprintf(stderr, "\n    field mutate: %lu of %lu picks diverged",
			div, SHADOW_SAMPLES);
		BUG("field mutate: the shadow did not track a skewed distribution");
	}
}

void field_mutate_self_check(void);
void field_mutate_self_check(void)
{
	struct minicorpus_shared *saved_shm = minicorpus_shm;
	struct childdata *saved_child = fake_this_child;
	struct childdata *child = fake_childdata_calloc();

	minicorpus_shm = calloc(1, sizeof(*minicorpus_shm));
	if (minicorpus_shm == NULL || child == NULL)
		BUG("field mutate: calloc failed");
	child->mut_structured_arm_b = true;
	fake_this_child = child;

	matched_distributions_agree();
	skewed_distributions_diverge();

	fake_this_child = saved_child;
	free(child);
	free(minicorpus_shm);
	minicorpus_shm = saved_shm;
	memset(mut_attrib, 0, sizeof(mut_attrib));
	memset(mut_structured_attrib, 0, sizeof(mut_structured_attrib));
}
