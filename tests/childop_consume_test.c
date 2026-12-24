/*
 * The childop CMP consume resolver (cmp_hints/childop_consume.c) is
 * shadow-only: it counts what a consume at a childop field site would
 * pick and returns the caller's fallback.  It must leave the run as it
 * found it -- no draw from the main RNG stream, nothing in the consumed
 * stash a dedicated alt-op child never drains -- and it reads the
 * childop harvest lane for the syscall ahead of the durable pool.
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include "child.h"
#include "childop-cmp.h"
#include "cmp_hints.h"
#include "debug.h"		/* BUG */
#include "fake_parent.h"
#include "kcov.h"
#include "rnd.h"		/* rnd_state */

extern struct childdata *fake_this_child;	/* fake_shm.c */

#define NR	7

static struct kcov_childop_cmp_consume *counts;

/* @want_pick, @want_miss and @want_differs are the counts after a
 * consume of @fallback that must come back unchanged. */
static void consume(enum cmp_hint_use use, unsigned long old,
		    unsigned long fallback, unsigned long want_pick,
		    unsigned long want_miss, unsigned long want_differs,
		    const char *what)
{
	unsigned long got = childop_cmp_value(NR, use, old, fallback);

	if (got == fallback &&
	    counts->childop_cmp_consume_would_pick[NR] == want_pick &&
	    counts->childop_cmp_consume_would_miss[NR] == want_miss &&
	    counts->childop_cmp_consume_would_value_differs[NR] == want_differs)
		return;
	fprintf(stderr, "\n    childop consume: %s: returned %lu for %lu, "
		"pick %lu miss %lu differs %lu, want %lu %lu %lu", what,
		got, fallback, counts->childop_cmp_consume_would_pick[NR],
		counts->childop_cmp_consume_would_miss[NR],
		counts->childop_cmp_consume_would_value_differs[NR],
		want_pick, want_miss, want_differs);
	BUG("childop consume: the shadow resolver counted the wrong answer");
}

void childop_consume_self_check(void);
void childop_consume_self_check(void)
{
	struct kcov_shared *saved_kcov = kcov_shm;
	struct cmp_hints_shared *saved_hints = cmp_hints_shm;
	enum childop_cmp_consume_mode saved_mode = childop_cmp_consume_mode;
	struct cmp_hint_pool *pool;
	struct cmp_recent_pool *lane;
	struct childdata *child;
	uint64_t rng;
	unsigned int i;

	kcov_shm = calloc(1, sizeof(*kcov_shm));
	cmp_hints_shm = calloc(1, sizeof(*cmp_hints_shm));
	child = fake_childdata_calloc();
	if (kcov_shm == NULL || cmp_hints_shm == NULL || child == NULL)
		BUG("childop consume: calloc failed");
	fake_this_child = child;
	counts = &kcov_shm->childop_cmp_consume;
	pool = &cmp_hints_shm->pools[NR][0];
	lane = &cmp_hints_shm->childop_recent_pools[NR][0];
	rng = rnd_state;

	/* Off looks at nothing. */
	childop_cmp_consume_mode = CHILDOP_CMP_CONSUME_OFF;
	pool->entries[0].value = 77;
	pool->count = 1;
	consume(CMP_HINT_EXACT, 0, 5, 0, 0, 0, "off");

	/* Nothing in either pool is a miss. */
	childop_cmp_consume_mode = CHILDOP_CMP_CONSUME_ON;
	pool->count = 0;
	consume(CMP_HINT_EXACT, 0, 5, 0, 1, 0, "empty pools");

	/* A durable hint is a pick, and it would change the arg unless
	 * the consume could have left it where it was: the constant for
	 * EXACT, one either side of it too for BOUNDARY, the three mixes
	 * into a running mask for FLAG_MASK. */
	pool->count = 1;
	consume(CMP_HINT_EXACT, 0, 5, 1, 1, 1, "durable hint");
	consume(CMP_HINT_EXACT, 0, 77, 2, 1, 1, "durable hint, same value");
	consume(CMP_HINT_BOUNDARY, 0, 78, 3, 1, 1, "boundary, one above");
	consume(CMP_HINT_BOUNDARY, 0, 76, 4, 1, 1, "boundary, one below");
	consume(CMP_HINT_BOUNDARY, 0, 79, 5, 1, 2, "boundary, two above");
	consume(CMP_HINT_FLAG_MASK, 0x100, 0x100 ^ 77, 6, 1, 2,
		"mask, toggled in");
	consume(CMP_HINT_FLAG_MASK, 0x100, 77, 7, 1, 3, "mask, bare constant");
	consume(CMP_HINT_FLAG_MASK, 0, 77, 8, 1, 3, "no mask, bare constant");

	/* The childop harvest lane for the syscall comes first. */
	lane->entries[0].value = 1234;
	lane->count = 1;
	consume(CMP_HINT_EXACT, 0, 77, 9, 1, 4, "lane ahead of the durable pool");
	consume(CMP_HINT_EXACT, 0, 1234, 10, 1, 4, "lane hint, same value");

	/* A count past its cap is a scribble, read as empty. */
	lane->count = CMP_RECENT_PER_SYSCALL + 1;
	consume(CMP_HINT_EXACT, 0, 77, 11, 1, 4, "scribbled lane count");
	pool->count = CMP_HINTS_PER_SYSCALL + 1;
	consume(CMP_HINT_EXACT, 0, 77, 11, 2, 4, "both counts scribbled");

	/* A dedicated alt-op child consumes and never generates a
	 * syscall, so nothing would drain a stash: none may fill. */
	pool->count = 1;
	for (i = 0; i < 4 * CMP_HINT_CONSUMED_STASH_MAX; i++)
		(void)childop_cmp_value(NR, CMP_HINT_EXACT, 0, i);
	if (child->cmp_hints_consumed_count != 0 ||
	    kcov_shm->hint_flat.cmp_hint_stash_overflow != 0)
		BUG("childop consume: a shadow consume filled the stash");

	if (rnd_state != rng)
		BUG("childop consume: a shadow consume drew from the main RNG stream");

	fake_this_child = NULL;
	free(child);
	free(cmp_hints_shm);
	free(kcov_shm);
	cmp_hints_shm = saved_hints;
	kcov_shm = saved_kcov;
	childop_cmp_consume_mode = saved_mode;
}
