/*
 * The random-rescue classifier (strategy/strategy-rescue.c): only a rescue
 * that had a cmp hint injected into its args is CMP_DERIVED, whatever its
 * syscall's pool holds.
 */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "child.h"
#include "cmp_hints.h"
#include "debug.h"		/* BUG */
#include "strategy.h"

#define NR	5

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

void random_rescue_self_check(void);
void random_rescue_self_check(void)
{
	struct cmp_hints_shared *saved_hints = cmp_hints_shm;
	struct syscallrecord rec;
	struct childdata *child;

	cmp_hints_shm = calloc(1, sizeof(*cmp_hints_shm));
	child = calloc(1, sizeof(*child));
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

	free(child);
	free(cmp_hints_shm);
	cmp_hints_shm = saved_hints;
}

