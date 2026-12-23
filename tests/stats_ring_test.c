/*
 * Self-check for the per-slot delta ceiling stats_ring_drain_all() applies
 * (stats/stats-ring.c).  A child stages the PCs of every kcov call since its
 * last flush and publishes them as one STATS_FIELD_TOTAL_PCS slot, so what
 * one slot may carry is a flush window of full traces, which follows
 * --kcov-trace-size; a slot past that is a stomped one.  A childdata ring
 * pointer that differs from the parent's canary is reported and counted
 * once per overwrite, not by every drain that finds it still wrong.
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "child.h"		/* struct childdata */
#include "debug.h"		/* BUG */
#include "kcov.h"		/* KCOV_TRACE_SIZE, KCOV_LOCAL_STATS_FLUSH_SYSCALLS */
#include "params.h"		/* kcov_trace_size */
#include "pids.h"
#include "shm.h"
#include "stats_ring.h"

#include "fake_parent.h"

bool __real_stats_ring_enqueue(struct stats_ring *ring, enum stats_field field,
			       uint16_t aux, uint32_t delta);
void __real_stats_ring_init(struct stats_ring *ring);

/* What parent_stats.total_pcs gains when child 0 publishes one slot of
 * @delta and the parent drains it. */
static unsigned long drained_pcs(uint32_t delta)
{
	unsigned long before = parent_stats.total_pcs;

	if (!__real_stats_ring_enqueue(children[0]->stats_ring,
				       STATS_FIELD_TOTAL_PCS, 0, delta))
		BUG("stats ring: cannot enqueue a TOTAL_PCS slot");
	stats_ring_drain_all();
	return parent_stats.total_pcs - before;
}

static void check_drained(uint32_t delta, unsigned long want, const char *what)
{
	unsigned long got = drained_pcs(delta);

	if (got != want) {
		fprintf(stderr, "\n    %s: slot of %u drained as %lu, want %lu"
			" (kcov_trace_size %u)\n", what, (unsigned int)delta,
			got, want, kcov_trace_size);
		BUG("stats ring: TOTAL_PCS slot drained at the wrong ceiling");
	}
}

/* The overwrite lines the drain logged since the log was last cleared. */
static unsigned int overwrite_lines(void)
{
	const char *p = fake_output_log;
	unsigned int n = 0;

	while ((p = strstr(p, "ring pointer")) != NULL) {
		n++;
		p++;
	}
	return n;
}

/*
 * A scribbled pointer stays wrong until the slot is respawned: five drains
 * over it count and report the overwrite once, a second slot scribbled
 * meanwhile is reported on its own, a restored pointer drains quietly, and
 * a second scribble of it counts again.
 */
static void check_scribble_is_counted_once(void)
{
	static struct stats_ring other;
	struct stats_ring *good0 = children[0]->stats_ring;
	struct stats_ring *good1 = children[1]->stats_ring;
	unsigned long before = shm->stats.diag.stats_ring_overwritten;
	unsigned int n;

	stats_ring_drain_all();
	fake_output_log[0] = '\0';

	children[0]->stats_ring = &other;
	for (n = 0; n < 5; n++)
		stats_ring_drain_all();
	if (shm->stats.diag.stats_ring_overwritten != before + 1 ||
	    overwrite_lines() != 1)
		BUG("stats ring: one overwrite was counted or logged more than once");

	children[1]->stats_ring = &other;
	stats_ring_drain_all();
	stats_ring_drain_all();
	if (shm->stats.diag.stats_ring_overwritten != before + 2 ||
	    overwrite_lines() != 2)
		BUG("stats ring: a second slot's overwrite was lost or repeated");

	children[0]->stats_ring = good0;
	stats_ring_drain_all();
	if (shm->stats.diag.stats_ring_overwritten != before + 2 ||
	    overwrite_lines() != 2)
		BUG("stats ring: a restored pointer was counted");

	children[0]->stats_ring = &other;
	stats_ring_drain_all();
	stats_ring_drain_all();
	children[0]->stats_ring = good0;
	children[1]->stats_ring = good1;
	if (shm->stats.diag.stats_ring_overwritten != before + 3 ||
	    overwrite_lines() != 3)
		BUG("stats ring: a second scribble of a restored pointer was not counted once");
}

void stats_ring_self_check(void);
void stats_ring_self_check(void)
{
	const unsigned int saved = kcov_trace_size;
	unsigned int i;

	fake_parent_reset();
	for_each_child(i)
		__real_stats_ring_init(children[i]->stats_ring);

	/* Three full default-size traces in one slot: a flush window of
	 * calls that each filled the buffer is nothing a flush cannot
	 * carry, and a ceiling of one buffer drops two thirds of it. */
	kcov_trace_size = KCOV_TRACE_SIZE;
	check_drained(3 * KCOV_TRACE_SIZE, 3UL * KCOV_TRACE_SIZE,
		      "default buffer");

	/* A raised buffer: one full trace is already past the default
	 * size. */
	kcov_trace_size = 4 * KCOV_TRACE_SIZE;
	check_drained(4 * kcov_trace_size, 4UL * kcov_trace_size,
		      "raised buffer");

	/* A window of KCOV_LOCAL_STATS_FLUSH_SYSCALLS calls, each at the
	 * most kcov_trace_size - 1 PCs, is the most a slot can carry; a
	 * stomped slot is held to it. */
	kcov_trace_size = KCOV_TRACE_SIZE;
	check_drained(UINT32_MAX,
		      (unsigned long)KCOV_LOCAL_STATS_FLUSH_SYSCALLS *
		      (kcov_trace_size - 1), "stomped slot");

	/* At the largest buffer a window's worth exceeds what the 32-bit
	 * delta holds, so the ceiling saturates rather than wraps. */
	kcov_trace_size = KCOV_TRACE_SIZE_MAX;
	check_drained(UINT32_MAX, UINT32_MAX, "largest buffer");

	kcov_trace_size = saved;

	check_scribble_is_counted_once();
}
