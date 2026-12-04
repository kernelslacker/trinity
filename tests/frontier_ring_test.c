/*
 * Self-check for the frontier ring's producers and reader
 * (strategy/strategy-frontier.c).  A biarch build's two tables give one
 * number to different syscalls, so an edge one of them finds must raise
 * its own frontier weight and not its twin's, and release its own
 * streaks alone; the cached max is the heaviest syscall's own weight.
 */

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "arch.h"		/* biarch */
#include "debug.h"		/* BUG */
#include "shm.h"
#include "strategy.h"
#include "tables.h"		/* max_nr_*_syscalls */

#define NR	3U

/* strategy/strategy.c is not linked. */
enum context_pool_mode context_pool_mode = CONTEXT_POOL_MODE_OFF;

static void check_weights(unsigned long native, unsigned long compat,
			  unsigned int max, const char *what)
{
	if (frontier_recent_count(NR, false) == native &&
	    frontier_recent_count(NR, true) == compat &&
	    shm->frontier_max_weight_cached == max)
		return;
	fprintf(stderr, "\n    frontier ring: %s: native %lu, compat %lu, max %u (want %lu, %lu and %u)",
		what, frontier_recent_count(NR, false),
		frontier_recent_count(NR, true),
		shm->frontier_max_weight_cached, native, compat, max);
	BUG("frontier ring: one ABI's edges weighed for its twin");
}

static void full_turn(void)
{
	unsigned int i;

	for (i = 0; i < FRONTIER_DECAY_WINDOWS; i++)
		frontier_window_advance();
}

void frontier_ring_self_check(void);
void frontier_ring_self_check(void)
{
	unsigned long *live_miss =
		shm->stats.frontier.per_syscall.live_miss_streak_per_syscall[NR];
	unsigned long *silent =
		shm->stats.frontier.per_syscall.silent_streak_per_syscall[NR];

	biarch = true;
	max_nr_64bit_syscalls = NR + 1;
	max_nr_32bit_syscalls = NR + 1;

	live_miss[0] = FRONTIER_LIVE_MISS_COOLDOWN;
	live_miss[1] = FRONTIER_LIVE_MISS_COOLDOWN;
	silent[0] = FRONTIER_SHADOW_DECAY_STREAK;
	silent[1] = FRONTIER_SHADOW_DECAY_STREAK;
	frontier_record_new_edge(NR, true);
	check_weights(0, 1, 1, "one compat edge");
	if (live_miss[0] != FRONTIER_LIVE_MISS_COOLDOWN || live_miss[1] != 0 ||
	    silent[0] != FRONTIER_SHADOW_DECAY_STREAK || silent[1] != 0) {
		fprintf(stderr, "\n    frontier ring: after a compat edge, LIVE-miss streaks native %lu, compat %lu; silent native %lu, compat %lu",
			live_miss[0], live_miss[1], silent[0], silent[1]);
		BUG("frontier ring: an edge released its twin's streaks");
	}
	live_miss[0] = 0;
	silent[0] = 0;
	frontier_record_new_edge(NR, true);
	frontier_record_new_edge(NR, false);
	check_weights(1, 2, 2, "two compat edges and a native one");

	/* A rotation recomputes the max from what each ABI's ring holds;
	 * the edges' own slot retires only after a full turn. */
	frontier_window_advance();
	check_weights(1, 2, 2, "a rotation");
	full_turn();
	check_weights(0, 0, 0, "a full turn of the ring");

	/* Past the native table's end, the compat table's length still
	 * takes the rotation to the compat syscall's ring. */
	max_nr_64bit_syscalls = NR;
	frontier_record_new_edge(NR, true);
	full_turn();
	check_weights(0, 0, 0, "a full turn past the native table's end");

	biarch = false;
	max_nr_64bit_syscalls = 0;
	max_nr_32bit_syscalls = 0;
	shm->frontier_slot = 0;
}
