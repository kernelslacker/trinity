/*
 * Self-check for frontier_window_advance(): each rotation keeps a syscall's
 * cached frontier weight equal to what its ring holds, so the picker's
 * weight and the ring it summarises cannot drift apart.  The live-miss
 * cooldown halves both, for the cold syscall alone and not its twin in
 * the other table, and an edge recorded after it is aged out only when
 * its own slot retires.
 */

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "arch.h"		/* biarch */
#include "debug.h"		/* BUG */
#include "picker-context.h"
#include "shm.h"
#include "strategy.h"
#include "tables.h"		/* max_nr_syscalls */

#define NR	0U

static uint32_t ring_sum(unsigned int abi)
{
	uint32_t sum = 0;
	unsigned int s;

	for (s = 0; s < FRONTIER_DECAY_WINDOWS; s++)
		sum += shm->frontier_history[NR][PICKER_CTX_INIT][abi][s];
	return sum;
}

/* Every slot of table @abi's ring holds 4. */
static void fill_ring(unsigned int abi)
{
	unsigned int s;

	for (s = 0; s < FRONTIER_DECAY_WINDOWS; s++)
		shm->frontier_history[NR][PICKER_CTX_INIT][abi][s] = 4;
	shm->frontier_recent_count_cached[NR][PICKER_CTX_INIT][abi] =
		ring_sum(abi);
}

/* A producer's new edge, as frontier_record_new_edge() records it. */
static void record_edge(void)
{
	uint32_t slot = shm->frontier_slot & (FRONTIER_DECAY_WINDOWS - 1);

	shm->frontier_history[NR][PICKER_CTX_INIT][0][slot]++;
	shm->frontier_recent_count_cached[NR][PICKER_CTX_INIT][0]++;
}

static void rotate_in_sync(const char *what)
{
	unsigned long clamped = shm->stats.frontier.core.underflow_prevented;
	unsigned int abi;

	frontier_window_advance();
	for (abi = 0; abi < 2; abi++)
		if (shm->frontier_recent_count_cached[NR][PICKER_CTX_INIT][abi] !=
		    ring_sum(abi))
			BUG(what);
	if (shm->stats.frontier.core.underflow_prevented != clamped)
		BUG("frontier window: a rotation took more off the weight than it held");
}

void frontier_window_self_check(void);
void frontier_window_self_check(void)
{
	unsigned long *streak =
		shm->stats.frontier.per_syscall.live_miss_streak_per_syscall[NR];
	unsigned int i;

	biarch = false;
	max_nr_syscalls = NR + 1;
	memset(shm->frontier_history[NR], 0, sizeof(shm->frontier_history[NR]));
	fill_ring(0);
	shm->frontier_slot = FRONTIER_DECAY_WINDOWS - 1;

	streak[0] = FRONTIER_LIVE_MISS_COOLDOWN;
	rotate_in_sync("frontier window: the cooldown halved the weight but not the ring");
	if (ring_sum(0) != 7 * 2)
		BUG("frontier window: the cooldown did not halve the live slots");

	streak[0] = 0;
	rotate_in_sync("frontier window: a rotation after the cooldown left the weight off the ring");
	record_edge();
	for (i = 0; i < FRONTIER_DECAY_WINDOWS - 1; i++)
		rotate_in_sync("frontier window: an edge after the cooldown left the weight off the ring");
	if (ring_sum(0) != 1)
		BUG("frontier window: an edge recorded after the cooldown aged out before its slot");
	rotate_in_sync("frontier window: the edge's own slot did not take it off the weight");
	if (ring_sum(0) != 0)
		BUG("frontier window: an edge outlived its slot");

	/* A biarch build's two tables give one number to different
	 * syscalls, so the native syscall's misses cool its ring alone. */
	biarch = true;
	max_nr_64bit_syscalls = NR + 1;
	max_nr_32bit_syscalls = NR + 1;
	fill_ring(0);
	fill_ring(1);
	streak[0] = FRONTIER_LIVE_MISS_COOLDOWN;
	rotate_in_sync("frontier window: a biarch cooldown halved a weight but not its ring");
	if (ring_sum(0) != 7 * 2 || ring_sum(1) != 7 * 4)
		BUG("frontier window: a syscall's misses cooled its twin in the other table");

	streak[0] = 0;
	biarch = false;
	max_nr_64bit_syscalls = 0;
	max_nr_32bit_syscalls = 0;
	memset(shm->frontier_history[NR], 0, sizeof(shm->frontier_history[NR]));
	memset(shm->frontier_recent_count_cached[NR], 0,
	       sizeof(shm->frontier_recent_count_cached[NR]));
	shm->frontier_slot = 0;
	shm->frontier_max_weight_cached = 0;
	max_nr_syscalls = 0;
}
