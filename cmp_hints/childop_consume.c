/*
 * SHADOW consume-side resolver for the childop CMP path.  childop_cmp_value()
 * peeks at the hint a consume at a childop field site would find and counts
 * the answer, but always returns the caller's rng fallback, so no arg
 * changes.  Per-mode contract: include/childop-cmp.h; counters:
 * childop_cmp_consume_* in include/kcov.h.
 */

#include <stdbool.h>

#include "childop-cmp.h"
#include "cmp_hints.h"
#include "kcov.h"
#include "syscall.h"

/*
 * One hint value for @nr from the childop harvest lane trinity_cmp_syscall()
 * fills for it, else from its durable pool, in *value; false when both are
 * empty.  Read-only, so a shadow consume leaves the run as it found it: the
 * entry is chosen by @seed, a draw the caller already made, not from the main
 * RNG stream, and there is no stats-ring enqueue, consumed-stash entry,
 * live-pick arm stamp or shared-tier serve.  A count past its cap is a
 * scribble, read as empty; latching the pool corrupted is the live reader's
 * job.  Lockless like cmp_hints_try_get_ex(): a torn entry is still a value
 * the pool held.
 */
static bool childop_cmp_peek(unsigned int nr, unsigned long seed,
			     unsigned long *value)
{
	const struct cmp_recent_pool *lane =
		&cmp_hints_shm->childop_recent_pools[nr][0];
	const struct cmp_hint_pool *pool = &cmp_hints_shm->pools[nr][0];
	unsigned int count;

	count = __atomic_load_n(&lane->count, __ATOMIC_ACQUIRE);
	if (count > 0 && count <= CMP_RECENT_PER_SYSCALL) {
		*value = lane->entries[seed % count].value;
		return true;
	}
	count = __atomic_load_n(&pool->count, __ATOMIC_ACQUIRE);
	if (count > 0 && count <= CMP_HINTS_PER_SYSCALL) {
		*value = pool->entries[seed % count].value;
		return true;
	}
	return false;
}

/* Whether consuming @c could leave the arg at @fallback: one of the values
 * cmp_hint_apply_transform() can return for @use.  Its draw is not made
 * here, so a consume counts as changing the arg only when it would whichever
 * way the draw went. */
static bool consume_could_keep(unsigned long c, enum cmp_hint_use use,
			       unsigned long old, unsigned long fallback)
{
	switch (use) {
	case CMP_HINT_BOUNDARY:
		return fallback == c - 1 || fallback == c || fallback == c + 1;
	case CMP_HINT_FLAG_MASK:
		if (old != 0)
			return fallback == (old | c) ||
			       fallback == (old & ~c) ||
			       fallback == (old ^ c);
		return fallback == c;
	case CMP_HINT_EXACT:
		break;
	}
	return fallback == c;
}

unsigned long childop_cmp_value(unsigned int nr, enum cmp_hint_use use,
				unsigned long old, unsigned long fallback)
{
	unsigned long value;

	/* OFF default: byte-for-byte identical to a direct rng draw.
	 * No pool read, no counter bump, no shm access -- the field-site
	 * pick stream is preserved bit-for-bit against a build without
	 * the knob for a given seed. */
	if (__atomic_load_n(&childop_cmp_consume_mode, __ATOMIC_RELAXED) ==
	    CHILDOP_CMP_CONSUME_OFF)
		return fallback;

	/* Degrade-safe: kcov_shm-less / cmp_hints_shm-less / out-of-range
	 * nr short-circuits before any counter access, matching the
	 * harvest-side childop_cmp_collect() convention. */
	if (kcov_shm == NULL || cmp_hints_shm == NULL || nr >= MAX_NR_SYSCALL)
		return fallback;

	/* do32 is false throughout: childops issue native 64-bit syscalls
	 * only, so the lane and the pool read are the native ones. */
	if (!childop_cmp_peek(nr, fallback, &value)) {
		__atomic_fetch_add(
			&kcov_shm->childop_cmp_consume.childop_cmp_consume_would_miss[nr], 1UL,
			__ATOMIC_RELAXED);
		return fallback;
	}

	__atomic_fetch_add(
		&kcov_shm->childop_cmp_consume.childop_cmp_consume_would_pick[nr], 1UL,
		__ATOMIC_RELAXED);
	if (!consume_could_keep(value, use, old, fallback))
		__atomic_fetch_add(
		    &kcov_shm->childop_cmp_consume.childop_cmp_consume_would_value_differs[nr],
		    1UL, __ATOMIC_RELAXED);

	/* SHADOW contract: the peeked hint is OBSERVED, never used to
	 * change an arg.  Return the rng fallback unconditionally so the
	 * syscall receives byte-for-byte the same value it would have
	 * under --childop-cmp-consume=off. */
	return fallback;
}
