/*
 * KCOV JSON emitters for --stats-json.  Includes the two helpers
 * that also snapshot previous-window state (transition top-N and
 * per-syscall edges); they intentionally live with the rest of
 * the KCOV JSON so the side effect stays local to a KCOV read of
 * this file.
 */

#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include "cmp_hints.h"
#include "kcov.h"
#include "stats-internal.h"
#include "stats/json/internal.h"
#include "stats_ring.h"
#include "syscall.h"
#include "tables.h"

static void json_emit_kcov_counters(void)
{
	unsigned long kc_edges, kc_pcs, kc_calls, kc_remote;
	unsigned long kc_cmp_records, kc_cmp_trunc, kc_cmp_bloom_skipped, kc_cmp_unique;
	unsigned long kc_cmp_strip_skipped;
	unsigned long kc_cmp_save_reject_nonconst;
	unsigned long kc_cmp_save_reject_uninteresting;
	unsigned long kc_cmp_save_reject_sentinel;
	unsigned long kc_cmp_save_reject_dup;
	unsigned long kc_cmp_save_reject_cap;
	/* PC-win conversion split by source-path.  cmp_hint_wins is
	 * per-DISPATCH; the split numerators (cmp_hint_pc_wins_by_pool[]
	 * summed for the flat-replay arm, cmp_hyp_pc_wins[/_by_kind] for
	 * the typed-hyp LIVE arm) are per-STASH-ENTRY.  The per-entry
	 * basis is the correct attribution granularity; flat_wins +
	 * typed_wins is NOT expected to equal cmp_hint_wins. */
	unsigned long kc_cmp_hint_wins;
	unsigned long kc_cmp_hints_injected;
	unsigned long kc_cmp_hyp_pc_wins;
	unsigned long kc_cmp_hyp_live_injected;
	unsigned long kc_cmp_hint_pc_wins_by_pool[CMP_HINT_POOL_KIND_NR];
	unsigned long kc_cmp_hyp_pc_wins_by_kind[CMP_HYP_KIND_NR];
	unsigned long kc_cmp_hyp_live_injected_by_kind[CMP_HYP_KIND_NR];
	unsigned int i;

	kc_edges  = __atomic_load_n(&kcov_shm->coverage.edges_found,  __ATOMIC_RELAXED);
	/* Dump path reads total_pcs / total_calls / remote_calls from
	 * parent_stats (per-child stats_ring feeds it). kcov_shm->coverage.total_calls
	 * is retained solely as the stamp source for last_edge_at[]; the
	 * kcov_shm total_pcs and remote_calls slots have no stamp-role
	 * consumer and are not bumped. */
	kc_pcs    = parent_stats.total_pcs;
	kc_calls  = parent_stats.total_calls;
	kc_remote = parent_stats.remote_calls;
	kc_cmp_records = __atomic_load_n(&kcov_shm->cmp_records.cmp_records_collected,
		__ATOMIC_RELAXED);
	kc_cmp_trunc = __atomic_load_n(&kcov_shm->cmp_records.cmp_trace_truncated,
		__ATOMIC_RELAXED);
	kc_cmp_bloom_skipped = __atomic_load_n(&kcov_shm->hints_flat.cmp_hints_bloom_skipped,
		__ATOMIC_RELAXED);
	kc_cmp_strip_skipped = __atomic_load_n(&kcov_shm->hints_flat.cmp_hints_strip_skipped,
		__ATOMIC_RELAXED);
	kc_cmp_unique = __atomic_load_n(&kcov_shm->hints_flat.cmp_hints_unique_inserts,
		__ATOMIC_RELAXED);
	kc_cmp_save_reject_nonconst = __atomic_load_n(
		&kcov_shm->hint_reject.cmp_hints_save_reject_nonconst, __ATOMIC_RELAXED);
	kc_cmp_save_reject_uninteresting = __atomic_load_n(
		&kcov_shm->hint_reject.cmp_hints_save_reject_uninteresting, __ATOMIC_RELAXED);
	kc_cmp_save_reject_sentinel = __atomic_load_n(
		&kcov_shm->hint_reject.cmp_hints_save_reject_sentinel, __ATOMIC_RELAXED);
	kc_cmp_save_reject_dup = __atomic_load_n(
		&kcov_shm->hint_reject.cmp_hints_save_reject_dup, __ATOMIC_RELAXED);
	kc_cmp_save_reject_cap = __atomic_load_n(
		&kcov_shm->hint_reject.cmp_hints_save_reject_cap, __ATOMIC_RELAXED);
	kc_cmp_hint_wins = __atomic_load_n(&kcov_shm->hint_flat.cmp_hint_wins,
					   __ATOMIC_RELAXED);
	kc_cmp_hints_injected = __atomic_load_n(&kcov_shm->hints_flat.cmp_hints_injected,
						__ATOMIC_RELAXED);
	kc_cmp_hyp_pc_wins = __atomic_load_n(&kcov_shm->hyp_flat.cmp_hyp_pc_wins,
					     __ATOMIC_RELAXED);
	kc_cmp_hyp_live_injected = __atomic_load_n(
		&kcov_shm->cmp_hyp_lifecycle.cmp_hyp_live_injected, __ATOMIC_RELAXED);
	for (i = 0; i < CMP_HINT_POOL_KIND_NR; i++)
		kc_cmp_hint_pc_wins_by_pool[i] = __atomic_load_n(
			&kcov_shm->cmp_hint_pool.cmp_hint_pc_wins_by_pool[i],
			__ATOMIC_RELAXED);
	for (i = 0; i < CMP_HYP_KIND_NR; i++) {
		kc_cmp_hyp_pc_wins_by_kind[i] = __atomic_load_n(
			&kcov_shm->cmp_hyp_results.cmp_hyp_pc_wins_by_kind[i],
			__ATOMIC_RELAXED);
		kc_cmp_hyp_live_injected_by_kind[i] = __atomic_load_n(
			&kcov_shm->cmp_hyp_lifecycle.cmp_hyp_live_injected_by_kind[i],
			__ATOMIC_RELAXED);
	}

	printf(",\"kcov\":{\"unique_edges\":%lu,\"total_pcs\":%lu,"
		"\"total_calls\":%lu,\"remote_calls\":%lu,"
		"\"cmp_records_collected\":%lu,\"cmp_trace_truncated\":%lu,"
		"\"cmp_hints_bloom_skipped\":%lu,\"cmp_hints_strip_skipped\":%lu,"
		"\"cmp_hints_unique_inserts\":%lu,"
		"\"cmp_hints_save_reject_nonconst\":%lu,"
		"\"cmp_hints_save_reject_uninteresting\":%lu,"
		"\"cmp_hints_save_reject_sentinel\":%lu,"
		"\"cmp_hints_save_reject_dup\":%lu,"
		"\"cmp_hints_save_reject_cap\":%lu,"
		"\"cmp_hint_wins\":%lu,\"cmp_hints_injected\":%lu,"
		"\"cmp_hyp_pc_wins\":%lu,\"cmp_hyp_live_injected\":%lu",
		kc_edges, kc_pcs, kc_calls, kc_remote,
		kc_cmp_records, kc_cmp_trunc, kc_cmp_bloom_skipped,
		kc_cmp_strip_skipped, kc_cmp_unique,
		kc_cmp_save_reject_nonconst, kc_cmp_save_reject_uninteresting,
		kc_cmp_save_reject_sentinel, kc_cmp_save_reject_dup,
		kc_cmp_save_reject_cap,
		kc_cmp_hint_wins, kc_cmp_hints_injected,
		kc_cmp_hyp_pc_wins, kc_cmp_hyp_live_injected);
	fputs(",\"cmp_hint_pc_wins_by_pool\":[", stdout);
	for (i = 0; i < CMP_HINT_POOL_KIND_NR; i++)
		printf("%s%lu", i ? "," : "", kc_cmp_hint_pc_wins_by_pool[i]);
	fputs("],\"cmp_hyp_pc_wins_by_kind\":[", stdout);
	for (i = 0; i < CMP_HYP_KIND_NR; i++)
		printf("%s%lu", i ? "," : "", kc_cmp_hyp_pc_wins_by_kind[i]);
	fputs("],\"cmp_hyp_live_injected_by_kind\":[", stdout);
	for (i = 0; i < CMP_HYP_KIND_NR; i++)
		printf("%s%lu", i ? "," : "", kc_cmp_hyp_live_injected_by_kind[i]);
	fputc(']', stdout);
}

/* Shadow transition-coverage globals.  Emitted unconditionally
 * so consumers can rely on a stable schema; both fields are 0
 * when the mode is OFF (the per-PC hash never runs and the
 * shared counters stay at their post-memset zero). */
static void json_emit_kcov_transition_globals(void)
{
	unsigned long kc_tedges = __atomic_load_n(
		&kcov_shm->transitions.transition_edges_found,
		__ATOMIC_RELAXED);
	unsigned long kc_tdistinct = __atomic_load_n(
		&kcov_shm->transitions.transition_distinct_edges,
		__ATOMIC_RELAXED);

	printf(",\"transition_edges_found\":%lu,"
		"\"transition_distinct_edges\":%lu",
		kc_tedges, kc_tdistinct);
}

/* The head of a row naming one table's syscall: its name, number and
 * ABI.  A biarch build's two tables give one name to a syscall's 32- and
 * 64-bit twins and one number to different syscalls, so a row says which
 * it is, as the syscalls array's rows do.  @id is the (number, ABI) pair
 * the top-Ns rank, arch * MAX_NR_SYSCALL + nr. */
static void json_emit_kcov_syscall_head(unsigned int id)
{
	bool do32 = id >= MAX_NR_SYSCALL;
	unsigned int nr = id % MAX_NR_SYSCALL;
	const struct syscalltable *table;
	struct syscallentry *entry;

	if (!biarch)
		table = syscalls;
	else
		table = do32 ? syscalls_32bit : syscalls_64bit;
	entry = table[nr].entry;
	fputs("{\"name\":", stdout);
	json_emit_string(entry ? entry->name : "???");
	printf(",\"nr\":%u,\"arch\":\"%s\"", nr, do32 ? "32" : "64");
}

static void json_emit_kcov_topn(const unsigned int nr_per_arch[2])
{
	unsigned int arch, i, j;
	unsigned int top_id[10];
	unsigned long top_edges[10];
	unsigned int top_count = 0;
	unsigned int delta_id[10];
	unsigned long delta_edges[10];
	unsigned int delta_count = 0;

	memset(top_edges, 0, sizeof(top_edges));
	memset(delta_edges, 0, sizeof(delta_edges));

	/* Rows are (number, ABI) pairs: the compat table gives the same
	 * numbers to other syscalls, so each counts its own ABI's slot. */
	for (arch = 0; arch < 2; arch++) {
		for (i = 0; i < nr_per_arch[arch]; i++) {
			unsigned long edges = per_syscall_edges_abi(i, arch);
			unsigned long prev  =
				kcov_shm->per_syscall.per_syscall_edges_previous[i][arch];
			unsigned long delta = sat_sub_ul(edges, prev);

			if (edges > 0)
				topn_push(top_edges, top_id, &top_count, 10,
					  edges, arch * MAX_NR_SYSCALL + i);

			if (delta > 0)
				topn_push(delta_edges, delta_id, &delta_count,
					  10, delta, arch * MAX_NR_SYSCALL + i);
		}
	}

	fputs(",\"top_syscalls\":[", stdout);
	for (j = 0; j < top_count; j++) {
		if (j > 0)
			putchar(',');
		json_emit_kcov_syscall_head(top_id[j]);
		printf(",\"edges\":%lu}", top_edges[j]);
	}
	putchar(']');

	fputs(",\"top_recent_growth\":[", stdout);
	for (j = 0; j < delta_count; j++) {
		if (j > 0)
			putchar(',');
		json_emit_kcov_syscall_head(delta_id[j]);
		printf(",\"delta\":%lu}", delta_edges[j]);
	}
	putchar(']');
}

/* Shadow transition-coverage top-N: cumulative by real
 * transition-slot count, and per-interval growth by call-count
 * delta.  Mirrors the PC top_syscalls / top_recent_growth blocks
 * directly above so the two signals share the JSON shape.  Both
 * arrays come out empty when the mode is OFF since the per-
 * syscall counters never get bumped. */
static void json_emit_kcov_transition_topn(const unsigned int nr_per_arch[2])
{
	unsigned int arch, i, j;
	unsigned int tr_top_id[10];
	unsigned long tr_top_edges[10];
	unsigned int tr_top_count = 0;
	unsigned int tr_delta_id[10];
	unsigned long tr_delta_edges[10];
	unsigned int tr_delta_count = 0;

	memset(tr_top_edges, 0, sizeof(tr_top_edges));
	memset(tr_delta_edges, 0, sizeof(tr_delta_edges));
	/* Rows are (number, ABI) pairs, as top_syscalls has them. */
	for (arch = 0; arch < 2; arch++) {
		for (i = 0; i < nr_per_arch[arch]; i++) {
			unsigned long real = __atomic_load_n(
				&kcov_shm->transitions.per_syscall_transition_edges_real[i][arch],
				__ATOMIC_RELAXED);
			unsigned long curr = __atomic_load_n(
				&kcov_shm->transitions.per_syscall_transition_edges[i][arch],
				__ATOMIC_RELAXED);
			unsigned long prev = kcov_shm->transitions.per_syscall_transition_edges_previous[i][arch];
			unsigned long delta = sat_sub_ul(curr, prev);

			if (real > 0)
				topn_push(tr_top_edges, tr_top_id,
					  &tr_top_count, 10, real,
					  arch * MAX_NR_SYSCALL + i);
			if (delta > 0)
				topn_push(tr_delta_edges, tr_delta_id,
					  &tr_delta_count, 10, delta,
					  arch * MAX_NR_SYSCALL + i);
		}
	}

	fputs(",\"top_transition_syscalls\":[", stdout);
	for (j = 0; j < tr_top_count; j++) {
		if (j > 0)
			putchar(',');
		json_emit_kcov_syscall_head(tr_top_id[j]);
		printf(",\"transitions\":%lu}", tr_top_edges[j]);
	}
	putchar(']');

	fputs(",\"top_transition_recent_growth\":[", stdout);
	for (j = 0; j < tr_delta_count; j++) {
		if (j > 0)
			putchar(',');
		json_emit_kcov_syscall_head(tr_delta_id[j]);
		printf(",\"delta\":%lu}", tr_delta_edges[j]);
	}
	putchar(']');

	for (arch = 0; arch < 2; arch++)
		for (i = 0; i < nr_per_arch[arch]; i++)
			kcov_shm->transitions.per_syscall_transition_edges_previous[i][arch] =
				__atomic_load_n(
					&kcov_shm->transitions.per_syscall_transition_edges[i][arch],
					__ATOMIC_RELAXED);
}

static void json_emit_kcov_cold_syscalls(const unsigned int nr_per_arch[2])
{
	unsigned int arch, i;
	bool first_cold = true;

	/* Rows are (number, ABI) pairs, each judged by its own ABI's
	 * counters: the compat table gives the same numbers to other
	 * syscalls. */
	fputs(",\"cold_syscalls\":[", stdout);
	for (arch = 0; arch < 2; arch++) {
		for (i = 0; i < nr_per_arch[arch]; i++) {
			unsigned long slot_edges = per_syscall_edges_abi(i, arch);

			if (slot_edges == 0)
				continue;
			if (!kcov_syscall_is_cold(i, arch))
				continue;

			if (!first_cold)
				putchar(',');
			json_emit_kcov_syscall_head(arch * MAX_NR_SYSCALL + i);
			printf(",\"edges\":%lu,\"last_edge_at\":%lu}",
				slot_edges,
				kcov_shm->per_syscall.last_edge_at[i][arch]);
			first_cold = false;
		}
	}
	putchar(']');
}

/* Snapshot current counts for the next interval, matching text path.
 * Each ABI's slots go to its own table's length: a compat syscall
 * numbered past the native table's end would otherwise keep a zero
 * snapshot, and its whole count would read as growth at every dump.
 * per_syscall_edges_abi() folds every picker-context slice into the
 * per-arch snapshot -- previous is a per-nr per-arch total. */
static void json_emit_kcov_snapshot_previous(const unsigned int nr_per_arch[2])
{
	unsigned int arch, i;

	for (arch = 0; arch < 2; arch++)
		for (i = 0; i < nr_per_arch[arch]; i++)
			kcov_shm->per_syscall.per_syscall_edges_previous[i][arch] =
				per_syscall_edges_abi(i, arch);
}

void json_emit_kcov_section(void)
{
	unsigned int nr_per_arch[2];

	if (kcov_shm == NULL) {
		fputs(",\"kcov\":null", stdout);
		return;
	}

	syscall_scan_bounds(nr_per_arch);

	json_emit_kcov_counters();
	json_emit_kcov_transition_globals();
	json_emit_kcov_topn(nr_per_arch);
	json_emit_kcov_transition_topn(nr_per_arch);
	json_emit_kcov_cold_syscalls(nr_per_arch);
	json_emit_kcov_snapshot_previous(nr_per_arch);

	putchar('}');
}
