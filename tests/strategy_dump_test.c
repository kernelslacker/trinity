/*
 * Self-check for the per-syscall rows of the end-of-run strategy summary
 * (stats/dump/strategy.c).  A biarch build's two tables give one number
 * to different syscalls, so each row names one table's syscall with its
 * own ABI's count, and a compat syscall past the native table's end is
 * listed too.  The bandit block's edge race (strategy/strategy-stats-dump.c)
 * counts the slots that earn edges: the dedicated alt-op slots, which run
 * their childop, are in neither pool.
 */

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "arch.h"		/* biarch, ARCH_IS_BIARCH */
#include "debug.h"		/* BUG */
#include "main-internal.h"	/* zombie_quarantined */
#include "params.h"
#include "picker-context.h"	/* PICKER_CTX_INIT, PICKER_CTX_USERNS */
#include "shm.h"
#include "stats.h"
#include "stats-internal.h"	/* dump_stats_strategy_summary */
#include "strategy.h"
#include "syscall.h"
#include "tables.h"

#include "fake_parent.h"	/* fake_output_log */

#define NR	3

/* strategy/strategy.c, which the test binary does not link, names the
 * picker on the first line of the bandit block. */
const char *picker_mode_name(enum picker_mode_t mode)
{
	(void)mode;
	return "test";
}

static struct syscallentry native_entry = { .name = "native" };
static struct syscallentry compat_entry = { .name = "compat" };
static struct syscallentry compat_only_entry = { .name = "compat_only" };
static const struct syscalltable native_table[NR + 1] = {
	[NR] = { .entry = &native_entry },
};
static const struct syscalltable compat_table[NR + 2] = {
	[NR] = { .entry = &compat_entry },
	[NR + 1] = { .entry = &compat_only_entry },
};

static const char want_satcool[] =
	"frontier_satcool_would_skip per-syscall top 3:\n"
	"  compat [arch=32]=6\n"
	"  native [arch=64]=4\n"
	"  compat_only [arch=32]=2\n"
	"frontier_satcool_would_skip per-syscall total: 12\n";

static const char want_barren[] =
	"frontier_barren_would_skip per-syscall top 3:\n"
	"  compat [arch=32]=8\n"
	"  compat_only [arch=32]=3\n"
	"  native [arch=64]=1\n"
	"frontier_barren_would_skip per-syscall total: 12\n";

static const char want_live_would_skip[] =
	"frontier_live_would_skip per-syscall top 3:\n"
	"  native [arch=64]=7\n"
	"  compat_only [arch=32]=5\n"
	"  compat [arch=32]=2\n"
	"frontier_live_would_skip per-syscall total: 14\n";

static const char want_live_cool_skip[] =
	"frontier_live_cool_would_skip per-syscall top 3:\n"
	"  native [arch=64]=3\n"
	"  compat_only [arch=32]=2\n"
	"  compat [arch=32]=1\n"
	"frontier_live_cool_would_skip per-syscall total: 6\n";

static const char want_live_cool_spare[] =
	"frontier_live_cool_would_spare per-syscall top 2:\n"
	"  compat [arch=32]=5\n"
	"  native [arch=64]=2\n"
	"frontier_live_cool_would_spare per-syscall total: 7\n";

static const char want_context[] =
	"context_regular_suppressed_would_skip per-syscall top 3:\n"
	"  native [arch=64]=9\n"
	"  compat [arch=32]=4\n"
	"  compat_only [arch=32]=1\n"
	"context_regular_suppressed_would_skip per-syscall total: 14\n";

static const char want_wall_lever[] =
	"Top wall-lever would-suppress syscalls (running, shadow-only):\n"
	"  compat                   [arch=32] 7\n"
	"  native                   [arch=64] 5\n"
	"  compat_only              [arch=32] 3\n";

/* How many times @needle is in what the dump printed. */
static unsigned int occurrences(const char *needle)
{
	const char *p = fake_output_log;
	unsigned int n = 0;

	while ((p = strstr(p, needle)) != NULL) {
		n++;
		p += strlen(needle);
	}
	return n;
}

/* The edge race with the dedicated slots on syscalls, as the run named by
 * @what has them: they are bandit slots like the rest. */
static void edge_race_counts_the_dedicated_slots(const char *what)
{
	static const char want[] =
		"    explorer: 2 children, 30 edges (15 per child)\n"
		"    bandit:   14 children, 100 edges (7 per child)\n"
		"    fleet share: explorer 2/16 children (12.5%)\n"
		"    verdict: explorer pool at parity (edge-share/fleet-share ratio 1.84x)\n";

	fake_output_log[0] = '\0';
	dump_stats_strategy_summary();
	if (strstr(fake_output_log, want) == NULL) {
		fprintf(stderr, "\n    %s, strategy summary printed:\n%s", what,
			fake_output_log);
		BUG("strategy dump: the dedicated slots are not bandit slots where they run syscalls");
	}
}

/*
 * The edge race of the bandit block, over a fleet of sixteen slots of which
 * the first four are dedicated alt-op slots and the next two the explorer
 * pool: two dedicated slots are quarantined, so two are live.  Those run
 * their childop and earn no edges, so the bandit pool is the other twelve
 * and the explorer's fleet share is of fourteen, not sixteen.  Where
 * --dry-run, -c, -r or -g puts the dedicated slots on syscalls they are
 * bandit slots.
 */
static void edge_race_leaves_out_the_dedicated_slots(void)
{
	static const char want_live[] =
		"    explorer: 2 children, 30 edges (15 per child)\n"
		"    bandit:   12 children, 100 edges (8 per child)\n"
		"    fleet share: explorer 2/14 children (14.2%)\n"
		"    verdict: explorer pool at parity (edge-share/fleet-share ratio 1.61x)\n";

	fake_parent_reset();
	alt_op_children = 4;
	explorer_children = 2;
	zombie_quarantined[1] = true;
	zombie_quarantined[3] = true;
	shm->stats.picker_bandit.explorer_pool_edges_discovered = 30;
	shm->stats.picker_bandit.bandit_pool_edges_discovered = 100;

	fake_output_log[0] = '\0';
	dump_stats_strategy_summary();
	if (strstr(fake_output_log, want_live) == NULL) {
		fprintf(stderr, "\n    strategy summary printed:\n%s", fake_output_log);
		BUG("strategy dump: the edge race counts the dedicated alt-op slots as bandit");
	}

	dry_run = true;
	edge_race_counts_the_dedicated_slots("--dry-run");
	dry_run = false;
	do_specific_syscall = true;
	edge_race_counts_the_dedicated_slots("-c");
	do_specific_syscall = false;
	random_selection = true;
	edge_race_counts_the_dedicated_slots("-r");
	random_selection = false;
	desired_group = GROUP_VM;
	edge_race_counts_the_dedicated_slots("-g");
	desired_group = GROUP_NONE;

	shm->stats.picker_bandit.explorer_pool_edges_discovered = 0;
	shm->stats.picker_bandit.bandit_pool_edges_discovered = 0;
	alt_op_children = 0;
	explorer_children = 0;
	fake_parent_reset();
	fake_output_log[0] = '\0';
}

void strategy_dump_self_check(void);
void strategy_dump_self_check(void)
{
	unsigned long (*would_suppress)[2] =
		shm->stats.picker_bandit.wall_lever_would_suppress;
	struct frontier_per_syscall_stats *fp = &shm->stats.frontier.per_syscall;
	enum frontier_barren_demote_mode barren_mode = frontier_barren_demote_mode;
	enum context_pool_mode context_mode = context_pool_mode;
	struct context_suppress_stats *cs = &shm->stats.context_suppress;

#ifndef ARCH_IS_BIARCH
	/* A uniarch build has the one table. */
	return;
#endif
	biarch = true;
	syscalls_64bit = native_table;
	syscalls_32bit = compat_table;
	max_nr_64bit_syscalls = NR + 1;
	max_nr_32bit_syscalls = NR + 2;

	/* The wall lever would have turned the native syscall away five
	 * times, its twin in the compat table seven, and the compat
	 * syscall past the native table's end three. */
	would_suppress[NR][0] = 5;
	would_suppress[NR][1] = 7;
	would_suppress[NR + 1][1] = 3;
	/* The saturation cooldown would have spared the native syscall four
	 * times, its twin six, and the compat syscall past the native
	 * table's end two. */
	fp->satcool_would_skip_per_syscall[NR][0] = 4;
	fp->satcool_would_skip_per_syscall[NR][1] = 6;
	fp->satcool_would_skip_per_syscall[NR + 1][1] = 2;
	/* The floored-barren demote, which the test binary leaves OFF, in
	 * SHADOW: one native would-skip, eight compat ones and three past
	 * the native table's end. */
	frontier_barren_demote_mode = FRONTIER_BARREN_DEMOTE_MODE_SHADOW_ONLY;
	fp->barren_would_skip_per_syscall[NR][0] = 1;
	fp->barren_would_skip_per_syscall[NR][1] = 8;
	fp->barren_would_skip_per_syscall[NR + 1][1] = 3;
	/* The LIVE-regime miss streak would have cooled the native syscall
	 * seven times, its twin twice and the compat syscall past the
	 * native table's end five times. */
	shm->stats.frontier.cooldown.live_would_skip_per_syscall[NR][0] = 7;
	shm->stats.frontier.cooldown.live_would_skip_per_syscall[NR][1] = 2;
	shm->stats.frontier.cooldown.live_would_skip_per_syscall[NR + 1][1] = 5;
	/* The LIVE cooldown discriminator would have cooled the native
	 * syscall three times, its twin once and the compat syscall past
	 * the native table's end twice, and spared the native one twice
	 * and its twin five times. */
	shm->stats.frontier.discriminator.live_cool_would_skip_per_syscall[NR][0] = 3;
	shm->stats.frontier.discriminator.live_cool_would_skip_per_syscall[NR][1] = 1;
	shm->stats.frontier.discriminator.live_cool_would_skip_per_syscall[NR + 1][1] = 2;
	shm->stats.frontier.discriminator.live_cool_would_spare_per_syscall[NR][0] = 2;
	shm->stats.frontier.discriminator.live_cool_would_spare_per_syscall[NR][1] = 5;
	/* The context pool, which the test binary leaves OFF, in SHADOW:
	 * the native syscall would have been suppressed nine times across
	 * both picker contexts, its twin four times and the compat syscall
	 * past the native table's end once. */
	context_pool_mode = CONTEXT_POOL_MODE_SHADOW_ONLY;
	cs->would_skip_per_syscall[NR][PICKER_CTX_INIT][0] = 6;
	cs->would_skip_per_syscall[NR][PICKER_CTX_USERNS][0] = 3;
	cs->would_skip_per_syscall[NR][PICKER_CTX_INIT][1] = 4;
	cs->would_skip_per_syscall[NR + 1][PICKER_CTX_INIT][1] = 1;
	fake_output_log[0] = '\0';
	dump_stats_strategy_summary();
	if (strstr(fake_output_log, want_wall_lever) == NULL) {
		fprintf(stderr, "\n    strategy summary printed:\n%s", fake_output_log);
		BUG("strategy dump: a wall-lever row took its twin's count");
	}
	if (strstr(fake_output_log, want_satcool) == NULL) {
		fprintf(stderr, "\n    strategy summary printed:\n%s", fake_output_log);
		BUG("strategy dump: a saturation-cooldown row took its twin's count");
	}
	if (strstr(fake_output_log, want_barren) == NULL) {
		fprintf(stderr, "\n    strategy summary printed:\n%s", fake_output_log);
		BUG("strategy dump: a barren-demote row took its twin's count");
	}
	if (strstr(fake_output_log, want_live_would_skip) == NULL) {
		fprintf(stderr, "\n    strategy summary printed:\n%s", fake_output_log);
		BUG("strategy dump: a LIVE-cooldown row took its twin's count");
	}
	if (strstr(fake_output_log, want_live_cool_skip) == NULL ||
	    strstr(fake_output_log, want_live_cool_spare) == NULL) {
		fprintf(stderr, "\n    strategy summary printed:\n%s", fake_output_log);
		BUG("strategy dump: a live-cool row took its twin's count");
	}
	if (strstr(fake_output_log, want_context) == NULL) {
		fprintf(stderr, "\n    strategy summary printed:\n%s", fake_output_log);
		BUG("strategy dump: a context-suppressed row took its twin's count");
	}

	/* With the eligibility gate open the eligible block adds its own rows,
	 * and neither a second would-suppress total nor a second top-N: the
	 * running block prints those on every dump. */
	shm->stats.picker_bandit.wall_lever_eligible_total = 4;
	shm->stats.picker_bandit.wall_lever_would_suppress_total = 15;
	fake_output_log[0] = '\0';
	dump_stats_strategy_summary();
	if (occurrences("wall_lever_eligible_total") != 1 ||
	    occurrences("wall_lever_would_suppress_total") != 1 ||
	    occurrences("Top wall-lever would-suppress") != 1) {
		fprintf(stderr, "\n    strategy summary printed:\n%s", fake_output_log);
		BUG("strategy dump: the wall-lever total or top-N is printed twice");
	}
	shm->stats.picker_bandit.wall_lever_eligible_total = 0;
	shm->stats.picker_bandit.wall_lever_would_suppress_total = 0;

	memset(shm->stats.picker_bandit.wall_lever_would_suppress, 0,
	       sizeof(shm->stats.picker_bandit.wall_lever_would_suppress));
	memset(fp->satcool_would_skip_per_syscall, 0,
	       sizeof(fp->satcool_would_skip_per_syscall));
	memset(fp->barren_would_skip_per_syscall, 0,
	       sizeof(fp->barren_would_skip_per_syscall));
	frontier_barren_demote_mode = barren_mode;
	memset(cs->would_skip_per_syscall, 0, sizeof(cs->would_skip_per_syscall));
	context_pool_mode = context_mode;
	memset(shm->stats.frontier.cooldown.live_would_skip_per_syscall, 0,
	       sizeof(shm->stats.frontier.cooldown.live_would_skip_per_syscall));
	memset(shm->stats.frontier.discriminator.live_cool_would_skip_per_syscall, 0,
	       sizeof(shm->stats.frontier.discriminator.live_cool_would_skip_per_syscall));
	memset(shm->stats.frontier.discriminator.live_cool_would_spare_per_syscall, 0,
	       sizeof(shm->stats.frontier.discriminator.live_cool_would_spare_per_syscall));
	biarch = false;
	syscalls_64bit = NULL;
	syscalls_32bit = NULL;
	max_nr_64bit_syscalls = 0;
	max_nr_32bit_syscalls = 0;
	fake_output_log[0] = '\0';

	edge_race_leaves_out_the_dedicated_slots();
}
