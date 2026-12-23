/*
 * Self-check for the KCOV edge, noisy-attribution and local-versus-
 * remote top-Ns (stats/kcov/dump-topn.c, dump-remote.c).  A biarch
 * build's two tables give one number to different syscalls, so each row
 * names one table's syscall with its own ABI's counts, and a compat
 * syscall past the native table's end is listed too.
 */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "arch.h"		/* biarch, ARCH_IS_BIARCH */
#include "debug.h"		/* BUG */
#include "kcov.h"
#include "params.h"		/* frontier_noise_sample */
#include "picker-context.h"	/* PICKER_CTX_INIT */
#include "shm.h"
#include "syscall.h"
#include "tables.h"

#include "stats/kcov/dump-internal.h"

#include "fake_parent.h"	/* fake_output_log */

#define NR	3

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

static const char want[] =
	"Top edge-producing syscalls:\n"
	"  compat                   [arch=32] 7\n"
	"  native                   [arch=64] 5\n"
	"  compat_only              [arch=32] 3\n"
	"Top syscalls by recent edge growth:\n"
	"  compat                   [arch=32] +7\n"
	"  native                   [arch=64] +5\n"
	"  compat_only              [arch=32] +3\n";

static const char want_noisy[] =
	"Top syscalls by sampled noisy attribution (N=4, SHADOW):\n"
	"  name                     arch         samples      edges      est_noisy edges/est_noisy    edges_local spare_lane\n"
	"  compat                   [arch=32]          5         35             40          87.5%             28   windowed\n"
	"  native                   [arch=64]          3         24            120          20.0%             20   windowed\n";

static const char want_local_remote[] =
	"Local vs remote PC yield per syscall (top by combined calls):\n"
	"  syscall                  arch       loc_calls loc_eCalls loc_eCount  rem_calls rem_eCalls rem_eCount\n"
	"  compat                   [arch=32]         20          5          9          1          0          0\n"
	"  native                   [arch=64]         10          0          0          4          3          6\n";

static const char want_remote_only[] =
	"Remote-only edge winners (by rem_eCount/rem_eCalls):\n"
	"  syscall                  arch       loc_calls  rem_calls rem_eCalls rem_eCount     rate\n"
	"  native                   [arch=64]         10          4          3          6    2.000\n";

static const char want_remote_enable[] =
	"Per-syscall remote-enable health (by req-succ gap):\n"
	"  syscall                  arch             req       succ       fail     fb_loc        gap    gRate\n"
	"  compat                   [arch=32]        600        400        200        200        200    0.333\n"
	"  native                   [arch=64]        100         90         10         10         10    0.100\n";

static const char want_wasted[] =
	"Wasted-remote syscalls (req >= 512, rem_eCalls == 0):\n"
	"  fl syscall                  arch             req       succ       fail     fb_loc  rem_calls rem_eCount\n"
	"  -  compat                   [arch=32]        600        400        200        200          1          0\n";

static const char want_producers[] =
	"Top remote-edge producers (by rem_eCount):\n"
	"  fl entry                    arch       loc_calls loc_eCalls loc_eCount  rem_calls rem_eCalls rem_eCount  loc_r  rem_r\n"
	"  H  native                   [arch=64]         10          0          0          4          3          6  0.000  0.750\n";

/* One ABI's remote-enable outcomes for syscall NR. */
static void set_remote_enable(bool do32, unsigned long req,
			      unsigned long succ, unsigned long fail)
{
	struct kcov_remote_enable *re = &kcov_shm->remote_enable;

	re->remote_enable_requested[NR][do32] = req;
	re->remote_enable_succeeded[NR][do32] = succ;
	re->remote_enable_failed[NR][do32] = fail;
	re->remote_fallback_to_local[NR][do32] = fail;
}

/* One ABI's local and remote PC samples of syscall NR. */
static void set_pc(bool do32, unsigned long lc, unsigned long lec,
		   unsigned long len, unsigned long rc, unsigned long rec,
		   unsigned long ren)
{
	struct kcov_pc_ctx *pc = &kcov_shm->pc_ctx;

	pc->local_pc_calls[NR][do32] = lc;
	pc->local_pc_edge_calls[NR][do32] = lec;
	pc->local_pc_edge_count[NR][do32] = len;
	pc->remote_pc_calls[NR][do32] = rc;
	pc->remote_pc_edge_calls[NR][do32] = rec;
	pc->remote_pc_edge_count[NR][do32] = ren;
}

static void render(void)
{
	fake_output_log[0] = '\0';
	dump_stats_render_kcov_top_edges_and_cold();
}

void kcov_topn_self_check(void);
void kcov_topn_self_check(void)
{
	struct kcov_per_syscall *ps;

#ifndef ARCH_IS_BIARCH
	/* A uniarch build has the one table. */
	return;
#endif
	kcov_shm = calloc(1, sizeof(*kcov_shm));
	if (kcov_shm == NULL)
		BUG("kcov top-N: calloc failed");
	ps = &kcov_shm->per_syscall;
	kcov_shm->per_syscall.per_syscall_edges[NR][PICKER_CTX_INIT][0] = 5;
	kcov_shm->per_syscall.per_syscall_edges[NR][PICKER_CTX_INIT][1] = 7;
	kcov_shm->per_syscall.per_syscall_edges[NR + 1][PICKER_CTX_INIT][1] = 3;
	biarch = true;
	syscalls_64bit = native_table;
	syscalls_32bit = compat_table;
	max_nr_64bit_syscalls = NR + 1;
	max_nr_32bit_syscalls = NR + 2;

	render();
	if (strcmp(fake_output_log, want) != 0) {
		fprintf(stderr, "\n    kcov top-N printed:\n%s", fake_output_log);
		BUG("kcov top-N: a row missed its syscall or took its twin's edges");
	}

	/* The first dump's growth snapshot took in every row, so the next
	 * has no growth to report. */
	render();
	if (strstr(fake_output_log, "recent edge growth") != NULL) {
		fprintf(stderr, "\n    kcov top-N printed:\n%s", fake_output_log);
		BUG("kcov top-N: the growth snapshot left a syscall out");
	}

	/* The noisy-attribution top-N, sampling one call in four: a row
	 * per table's syscall, from its own ABI's samples, edges and spare
	 * lane (both rings hold an edge, so both are spared as windowed).
	 * The native syscall's own traces found 24 edges, 20 of them local,
	 * against 30 summed over three sampled windows, 120 over every
	 * call; its twin's 35 and 28 against 10 over five, 40 over every
	 * call. */
	frontier_noise_sample = 4;
	ps->per_syscall_noisy_samples[NR][0] = 3;
	ps->per_syscall_edges_noisy[NR][0] = 30;
	kcov_shm->pc_ctx.local_pc_edge_count[NR][0] = 20;
	kcov_shm->pc_ctx.remote_pc_edge_count[NR][0] = 4;
	ps->per_syscall_noisy_samples[NR][1] = 5;
	ps->per_syscall_edges_noisy[NR][1] = 10;
	kcov_shm->pc_ctx.local_pc_edge_count[NR][1] = 28;
	kcov_shm->pc_ctx.remote_pc_edge_count[NR][1] = 7;
	shm->frontier_recent_count_cached[NR][PICKER_CTX_INIT][0] = 1;
	shm->frontier_recent_count_cached[NR][PICKER_CTX_INIT][1] = 1;
	render();
	if (strstr(fake_output_log, want_noisy) == NULL) {
		fprintf(stderr, "\n    kcov top-N printed:\n%s", fake_output_log);
		BUG("kcov top-N: a noisy row missed its syscall or took its twin's counts");
	}
	frontier_noise_sample = 0;
	shm->frontier_recent_count_cached[NR][PICKER_CTX_INIT][0] = 0;
	shm->frontier_recent_count_cached[NR][PICKER_CTX_INIT][1] = 0;

	/* The native syscall's edges came from its remote samples alone,
	 * its twin's from local ones: each row is its own ABI's, and only
	 * the native syscall is a remote-only winner. */
	set_pc(false, 10, 0, 0, 4, 3, 6);
	set_pc(true, 20, 5, 9, 1, 0, 0);
	fake_output_log[0] = '\0';
	dump_stats_render_kcov_per_syscall_dedup_topn();
	dump_stats_render_kcov_remote_only_winners();
	if (strstr(fake_output_log, want_local_remote) == NULL ||
	    strstr(fake_output_log, want_remote_only) == NULL) {
		fprintf(stderr, "\n    kcov top-N printed:\n%s", fake_output_log);
		BUG("kcov top-N: a local or remote row took its twin's samples");
	}

	/* The compat syscall asked for remote coverage past the waste
	 * floor and found no remote edge; the native one asked less and
	 * found some.  Each health row is its own ABI's, only the compat
	 * syscall is wasted, and only the native one produced remote
	 * edges. */
	set_remote_enable(false, 100, 90, 10);
	set_remote_enable(true, 600, 400, 200);
	fake_output_log[0] = '\0';
	dump_stats_render_kcov_remote_enable_health();
	dump_stats_render_kcov_remote_wasted();
	dump_stats_render_kcov_remote_edge_producers();
	if (strstr(fake_output_log, want_remote_enable) == NULL ||
	    strstr(fake_output_log, want_wasted) == NULL ||
	    strstr(fake_output_log, want_producers) == NULL) {
		fprintf(stderr, "\n    kcov top-N printed:\n%s", fake_output_log);
		BUG("kcov top-N: a remote-enable row took its twin's counts");
	}

	/* Back to the empty uniarch tables fake_parent.c provides. */
	biarch = false;
	syscalls_64bit = NULL;
	syscalls_32bit = NULL;
	max_nr_64bit_syscalls = 0;
	max_nr_32bit_syscalls = 0;
	fake_output_log[0] = '\0';
	free(kcov_shm);
	kcov_shm = NULL;
}
