#include <string.h>
#include "kcov.h"
#include "params.h"
#include "shm.h"
#include "stats.h"
#include "stats-internal.h"
#include "strategy.h"		/* frontier_spare_lane_decide, enum frontier_spare_reason */
#include "syscall.h"
#include "tables.h"		/* print_syscall_name, syscall_scan_bounds */
#include "trinity.h"
#include "utils.h"
#include "utils-proc.h"

#include "dump-internal.h"

static void dump_stats_render_kcov_per_syscall_edges_topn(unsigned int nr_syscalls_to_scan, const struct syscalltable *table)
{
	unsigned int i, j;

		unsigned int delta_nr[10];
		unsigned long delta_edges[10];
		unsigned int delta_count = 0;
		bool any_delta = false;

		/* The rows name native syscalls, so they count the native
		 * slots: the compat table gives the same numbers to other
		 * syscalls. */
		memset(delta_edges, 0, sizeof(delta_edges));
		for (i = 0; i < nr_syscalls_to_scan; i++) {
			unsigned long prev =
				kcov_shm->per_syscall.per_syscall_edges_previous[i][0];
			unsigned long curr = per_syscall_edges_abi(i, false);
			unsigned long delta = sat_sub_ul(curr, prev);

			if (delta > 0)
				any_delta = true;

			if (delta == 0)
				continue;

			topn_push(delta_edges, delta_nr, &delta_count, 10, delta, i);
		}

		if (any_delta && delta_count > 0) {
			output(0, "Top syscalls by recent edge growth:\n");
			for (j = 0; j < delta_count; j++) {
				struct syscallentry *entry = table[delta_nr[j]].entry;
				const char *name = entry ? entry->name : "???";

				output(0, "  %-24s +%lu\n", name, delta_edges[j]);
			}
		}

		/* Snapshot current counts for the next interval.  Both arch
		 * slots are snapshotted so the [nr][arch] delta stays a pure
		 * subtraction on the next window.  The picker-context dim on
		 * per_syscall_edges is folded here -- previous is a per-nr
		 * per-arch total that predates the context axis. */
		for (i = 0; i < nr_syscalls_to_scan; i++) {
			unsigned int ctx;
			unsigned long e0 = 0, e1 = 0;

			for (ctx = 0; ctx < PICKER_NCTX; ctx++) {
				e0 += __atomic_load_n(
					&kcov_shm->per_syscall.per_syscall_edges[i][ctx][0],
					__ATOMIC_RELAXED);
				e1 += __atomic_load_n(
					&kcov_shm->per_syscall.per_syscall_edges[i][ctx][1],
					__ATOMIC_RELAXED);
			}
			kcov_shm->per_syscall.per_syscall_edges_previous[i][0] = e0;
			kcov_shm->per_syscall.per_syscall_edges_previous[i][1] = e1;
		}
}
/*
 * SHADOW-only Phase-1 per-syscall attribution-confidence diagnostic
 * dump.  Silent when frontier_noise_sample == 0 (feature off => no
 * samples collected => no rows to render) or when kcov_shm is
 * unavailable.  Prints a top-N by sampled noisy-window count of the
 * per-syscall clean numerator, the sampled global-delta denominator
 * (scaled back up by N so the reported figure estimates the full-
 * population delta), the resulting attribution-confidence ratio
 * (clean_frac = clean / est_noisy, clamped denominator), the local-
 * only clean subset (clean - clean_remote), and the spare-cascade
 * lane the frontier picker would use for this syscall.  Purely
 * observational -- no counter reset, no back-pressure on selection.
 * The spare-lane column consumes frontier_spare_lane_decide from
 * include/strategy.h so this dump and the cooldown helpers stay in
 * lockstep on how a syscall is classified.
 */
static void dump_stats_render_kcov_per_syscall_noisy_topn(unsigned int nr_syscalls_to_scan, const struct syscalltable *table)
{
	unsigned int i, j;
	unsigned int noisy_sample_n;
	unsigned int top_nr[10];
	unsigned long top_samples[10];
	unsigned int top_count = 0;
	bool any_samples = false;

	noisy_sample_n = __atomic_load_n(&frontier_noise_sample,
					 __ATOMIC_RELAXED);
	if (noisy_sample_n == 0 || kcov_shm == NULL)
		return;

	memset(top_samples, 0, sizeof(top_samples));
	for (i = 0; i < nr_syscalls_to_scan; i++) {
		unsigned long samples = __atomic_load_n(
			&kcov_shm->per_syscall.per_syscall_noisy_samples[i],
			__ATOMIC_RELAXED);

		if (samples == 0)
			continue;
		any_samples = true;
		topn_push(top_samples, top_nr, &top_count, 10, samples, i);
	}

	if (!any_samples || top_count == 0)
		return;

	output(0, "Top syscalls by sampled noisy attribution (N=%u, SHADOW):\n",
	       noisy_sample_n);
	output(0, "  %-24s %10s %10s %14s %14s %14s %10s\n",
	       "name", "samples", "clean", "est_noisy",
	       "clean/est_noisy", "clean_local", "spare_lane");
	for (j = 0; j < top_count; j++) {
		struct syscallentry *entry = table[top_nr[j]].entry;
		const char *name = entry ? entry->name : "???";
		unsigned int nr = top_nr[j];
		unsigned long samples = top_samples[j];
		unsigned long clean = per_syscall_edges_total(nr);
		unsigned long clean_remote = __atomic_load_n(
			&kcov_shm->per_syscall.per_syscall_edges_clean_remote[nr],
			__ATOMIC_RELAXED);
		unsigned long noisy_raw = __atomic_load_n(
			&kcov_shm->per_syscall.per_syscall_edges_noisy[nr],
			__ATOMIC_RELAXED);
		unsigned long est_noisy;
		unsigned long clean_local;
		unsigned long frac_permille;
		enum frontier_spare_reason reason;
		const char *lane;

		/* Scale the sampled delta sum back up by N to estimate the
		 * full-population noisy denominator.  samples is guaranteed
		 * non-zero on the topn path. */
		est_noisy = (noisy_raw * (unsigned long) noisy_sample_n) / samples;
		clean_local = (clean >= clean_remote) ? (clean - clean_remote) : 0UL;
		/* Report clean / max(1, est_noisy) as permille (three-digit
		 * fraction so a 12.3% confidence renders as "123"), matching
		 * the tt_call_str shape used in the truncation top-N dump. */
		{
			unsigned long denom = est_noisy > 0 ? est_noisy : 1UL;

			frac_permille = (clean * 1000UL) / denom;
		}
		/* Read the spare-cascade lane for the 64-bit slot (do32=false)
		 * -- the diagnostic dump does not split by arch elsewhere and
		 * the 64-bit slot is the dominant caller for every non-IA32-
		 * only syscall.  Callers reading a biarch nr's IA32 side can
		 * still cross-reference the arch split via per_syscall_edges
		 * total. */
		reason = frontier_spare_lane_decide(nr, false);
		switch (reason) {
		case FRONTIER_SPARE_WINDOWED_EDGES: lane = "windowed"; break;
		case FRONTIER_SPARE_ARGGEN:         lane = "arggen"; break;
		case FRONTIER_SPARE_OBJPRODUCER:    lane = "objprod"; break;
		default:                            lane = "none"; break;
		}

		output(0, "  %-24s %10lu %10lu %14lu %11lu.%1lu%% %14lu %10s\n",
		       name, samples, clean, est_noisy,
		       frac_permille / 10, frac_permille % 10,
		       clean_local, lane);
	}
}
static void dump_stats_render_kcov_per_syscall_calls_topn(void)
{
	unsigned int nr_per_arch[2];
	unsigned int arch, i, j;

		/* Rows are (number, ABI) pairs, as in the CMP-insert
		 * top-N below. */
		unsigned int tr_top_id[10];
		unsigned long tr_top_edges[10];
		unsigned int tr_top_count = 0;
		bool any_tr = false;

		memset(tr_top_edges, 0, sizeof(tr_top_edges));
		syscall_scan_bounds(nr_per_arch);
		for (arch = 0; arch < 2; arch++) {
			for (i = 0; i < nr_per_arch[arch]; i++) {
				unsigned long tedges = __atomic_load_n(
					&kcov_shm->transitions.per_syscall_transition_edges_real[i][arch],
					__ATOMIC_RELAXED);

				if (tedges == 0)
					continue;
				any_tr = true;
				topn_push(tr_top_edges, tr_top_id, &tr_top_count,
					  10, tedges, arch * MAX_NR_SYSCALL + i);
			}
		}

		if (any_tr && tr_top_count > 0) {
			output(0, "Top transition-producing syscalls (shadow):\n");
			for (j = 0; j < tr_top_count; j++) {
				bool do32 = tr_top_id[j] >= MAX_NR_SYSCALL;

				output(0, "  %-24s [arch=%s] %lu\n",
				       print_syscall_name(tr_top_id[j] % MAX_NR_SYSCALL, do32),
				       do32 ? "32" : "64", tr_top_edges[j]);
			}
		}
}
static void dump_stats_render_kcov_per_syscall_edge_calls_topn(void)
{
	unsigned int nr_per_arch[2];
	unsigned int arch, i, j;

		/* Rows are (number, ABI) pairs, as in the CMP-insert
		 * top-N below. */
		unsigned int tr_delta_id[10];
		unsigned long tr_delta_edges[10];
		unsigned int tr_delta_count = 0;
		bool any_tr_delta = false;

		memset(tr_delta_edges, 0, sizeof(tr_delta_edges));
		syscall_scan_bounds(nr_per_arch);
		for (arch = 0; arch < 2; arch++) {
			for (i = 0; i < nr_per_arch[arch]; i++) {
				unsigned long prev = kcov_shm->transitions.per_syscall_transition_edges_previous[i][arch];
				unsigned long curr = __atomic_load_n(
					&kcov_shm->transitions.per_syscall_transition_edges[i][arch],
					__ATOMIC_RELAXED);
				unsigned long delta = sat_sub_ul(curr, prev);

				if (delta > 0)
					any_tr_delta = true;
				if (delta == 0)
					continue;

				topn_push(tr_delta_edges, tr_delta_id,
					  &tr_delta_count, 10, delta,
					  arch * MAX_NR_SYSCALL + i);
			}
		}

		if (any_tr_delta && tr_delta_count > 0) {
			output(0, "Top syscalls by recent transition growth (shadow):\n");
			for (j = 0; j < tr_delta_count; j++) {
				bool do32 = tr_delta_id[j] >= MAX_NR_SYSCALL;

				output(0, "  %-24s [arch=%s] +%lu\n",
				       print_syscall_name(tr_delta_id[j] % MAX_NR_SYSCALL, do32),
				       do32 ? "32" : "64", tr_delta_edges[j]);
			}
		}

		for (arch = 0; arch < 2; arch++)
			for (i = 0; i < nr_per_arch[arch]; i++)
				kcov_shm->transitions.per_syscall_transition_edges_previous[i][arch] =
					__atomic_load_n(
						&kcov_shm->transitions.per_syscall_transition_edges[i][arch],
						__ATOMIC_RELAXED);
}
static void dump_stats_render_kcov_per_syscall_cold_topn(void)
{
	unsigned int nr_per_arch[2];
	unsigned int arch, i, j;

		/* A biarch build's two tables give one number to different
		 * syscalls, so a row is a (number, ABI) pair, its id
		 * arch * MAX_NR_SYSCALL + nr, named from its own table. */
		unsigned int cmp_delta_id[10];
		unsigned long cmp_delta_inserts[10];
		unsigned int cmp_delta_count = 0;
		bool any_cmp_delta = false;

		memset(cmp_delta_inserts, 0, sizeof(cmp_delta_inserts));
		syscall_scan_bounds(nr_per_arch);
		for (arch = 0; arch < 2; arch++) {
			for (i = 0; i < nr_per_arch[arch]; i++) {
				unsigned long prev = kcov_shm->per_syscall_cmp.per_syscall_cmp_inserts_previous[i][arch];
				unsigned long curr = __atomic_load_n(&kcov_shm->per_syscall_cmp.per_syscall_cmp_inserts[i][arch], __ATOMIC_RELAXED);
				unsigned long delta = sat_sub_ul(curr, prev);

				if (delta > 0)
					any_cmp_delta = true;

				if (delta == 0)
					continue;

				topn_push(cmp_delta_inserts, cmp_delta_id, &cmp_delta_count, 10,
					  delta, arch * MAX_NR_SYSCALL + i);
			}
		}

		if (any_cmp_delta && cmp_delta_count > 0) {
			output(0, "Top syscalls by CMP unique inserts (since last dump):\n");
			for (j = 0; j < cmp_delta_count; j++) {
				bool do32 = cmp_delta_id[j] >= MAX_NR_SYSCALL;

				output(0, "  %-24s [arch=%s] +%lu\n",
				       print_syscall_name(cmp_delta_id[j] % MAX_NR_SYSCALL, do32),
				       do32 ? "32" : "64", cmp_delta_inserts[j]);
			}
		}

		for (arch = 0; arch < 2; arch++)
			for (i = 0; i < nr_per_arch[arch]; i++)
				kcov_shm->per_syscall_cmp.per_syscall_cmp_inserts_previous[i][arch] =
					__atomic_load_n(&kcov_shm->per_syscall_cmp.per_syscall_cmp_inserts[i][arch], __ATOMIC_RELAXED);
}
void dump_stats_render_kcov_per_syscall_yield_topn(void)
{
	unsigned int nr_per_arch[2];
	unsigned int arch, i, j;

		/* Rows are (number, ABI) pairs, as in the CMP-insert
		 * top-N above. */
		unsigned int errno_top_id[10];
		unsigned long errno_top_total[10];
		unsigned long errno_top_buckets[10][ERRNO_BUCKET_NR];
		unsigned int errno_top_count = 0;

		memset(errno_top_total, 0, sizeof(errno_top_total));
		memset(errno_top_buckets, 0, sizeof(errno_top_buckets));

		syscall_scan_bounds(nr_per_arch);
		for (arch = 0; arch < 2; arch++) {
			for (i = 0; i < nr_per_arch[arch]; i++) {
				unsigned long buckets[ERRNO_BUCKET_NR];
				unsigned long total = 0;
				unsigned int b;

				for (b = 0; b < ERRNO_BUCKET_NR; b++) {
					unsigned int ctx;
					unsigned long sum = 0;

					/* Sum every picker-context slice: the
					 * top-N errno report is a per-syscall
					 * run-wide histogram, not a per-context
					 * breakdown. */
					for (ctx = 0; ctx < PICKER_NCTX; ctx++)
						sum += __atomic_load_n(
							&kcov_shm->errno_state.per_syscall_errno[i][ctx][arch][b],
							__ATOMIC_RELAXED);
					buckets[b] = sum;
					total += buckets[b];
				}

				/* Skip rows where all eight buckets are zero --
				 * mirrors the top-edges block's `edges == 0`
				 * skip.  A syscall that was never attempted (or
				 * was attempted but never reached AFTER) contributes
				 * nothing and would just be table noise. */
				if (total == 0)
					continue;

				/* Insertion sort, same shape as the top-edges block. */
				for (j = errno_top_count;
				     j > 0 && total > errno_top_total[j - 1]; j--) {
					if (j < 10) {
						errno_top_total[j] = errno_top_total[j - 1];
						errno_top_id[j] = errno_top_id[j - 1];
						memcpy(errno_top_buckets[j],
						       errno_top_buckets[j - 1],
						       sizeof(errno_top_buckets[j]));
					}
				}
				if (j < 10) {
					errno_top_total[j] = total;
					errno_top_id[j] = arch * MAX_NR_SYSCALL + i;
					memcpy(errno_top_buckets[j], buckets,
					       sizeof(errno_top_buckets[j]));
					if (errno_top_count < 10)
						errno_top_count++;
				}
			}
		}

		if (errno_top_count > 0) {
			output(0, "Top syscalls by errno-histogram activity:\n");
			output(0, "  %-24s %-4s %10s %8s %8s %8s %8s %8s %8s %8s\n",
			       "syscall", "arch", "ok", "EFAULT", "EINVAL",
			       "ENOSYS", "EPERM", "EBADF", "EAGAIN", "other");
			for (j = 0; j < errno_top_count; j++) {
				bool do32 = errno_top_id[j] >= MAX_NR_SYSCALL;

				output(0, "  %-24s %-4s %10lu %8lu %8lu %8lu %8lu %8lu %8lu %8lu\n",
				       print_syscall_name(errno_top_id[j] % MAX_NR_SYSCALL, do32),
				       do32 ? "32" : "64",
				       errno_top_buckets[j][ERRNO_BUCKET_SUCCESS],
				       errno_top_buckets[j][ERRNO_BUCKET_EFAULT],
				       errno_top_buckets[j][ERRNO_BUCKET_EINVAL],
				       errno_top_buckets[j][ERRNO_BUCKET_ENOSYS],
				       errno_top_buckets[j][ERRNO_BUCKET_EPERM],
				       errno_top_buckets[j][ERRNO_BUCKET_EBADF],
				       errno_top_buckets[j][ERRNO_BUCKET_EAGAIN],
				       errno_top_buckets[j][ERRNO_BUCKET_OTHER]);
			}
		}
}
void dump_stats_render_kcov_per_syscall_dedup_topn(unsigned int nr_syscalls_to_scan, const struct syscalltable *table)
{
	unsigned int i, j;

		unsigned int lr_top_nr[10];
		unsigned long lr_top_total[10];
		unsigned int lr_top_count = 0;

		memset(lr_top_total, 0, sizeof(lr_top_total));
		/* Both ABIs' counts under the native name, as the remote
		 * views in dump-remote.c add them. */
		for (i = 0; i < nr_syscalls_to_scan; i++) {
			unsigned long lc =
				__atomic_load_n(&kcov_shm->pc_ctx.local_pc_calls[i][0], __ATOMIC_RELAXED) +
				__atomic_load_n(&kcov_shm->pc_ctx.local_pc_calls[i][1], __ATOMIC_RELAXED);
			unsigned long rc =
				__atomic_load_n(&kcov_shm->pc_ctx.remote_pc_calls[i][0], __ATOMIC_RELAXED) +
				__atomic_load_n(&kcov_shm->pc_ctx.remote_pc_calls[i][1], __ATOMIC_RELAXED);
			unsigned long tot = lc + rc;

			if (tot == 0)
				continue;
			topn_push(lr_top_total, lr_top_nr,
				  &lr_top_count, 10, tot, i);
		}
		if (lr_top_count > 0) {
			output(0, "Local vs remote PC yield per syscall (top by combined calls):\n");
			output(0, "  %-24s %10s %10s %10s %10s %10s %10s\n",
			       "syscall",
			       "loc_calls", "loc_eCalls", "loc_eCount",
			       "rem_calls", "rem_eCalls", "rem_eCount");
			for (j = 0; j < lr_top_count; j++) {
				struct syscallentry *entry =
					table[lr_top_nr[j]].entry;
				const char *name = entry ? entry->name : "???";
				unsigned int nr = lr_top_nr[j];
				unsigned long lc =
					__atomic_load_n(&kcov_shm->pc_ctx.local_pc_calls[nr][0], __ATOMIC_RELAXED) +
					__atomic_load_n(&kcov_shm->pc_ctx.local_pc_calls[nr][1], __ATOMIC_RELAXED);
				unsigned long lec =
					__atomic_load_n(&kcov_shm->pc_ctx.local_pc_edge_calls[nr][0], __ATOMIC_RELAXED) +
					__atomic_load_n(&kcov_shm->pc_ctx.local_pc_edge_calls[nr][1], __ATOMIC_RELAXED);
				unsigned long len_ =
					__atomic_load_n(&kcov_shm->pc_ctx.local_pc_edge_count[nr][0], __ATOMIC_RELAXED) +
					__atomic_load_n(&kcov_shm->pc_ctx.local_pc_edge_count[nr][1], __ATOMIC_RELAXED);
				unsigned long rc =
					__atomic_load_n(&kcov_shm->pc_ctx.remote_pc_calls[nr][0], __ATOMIC_RELAXED) +
					__atomic_load_n(&kcov_shm->pc_ctx.remote_pc_calls[nr][1], __ATOMIC_RELAXED);
				unsigned long rec =
					__atomic_load_n(&kcov_shm->pc_ctx.remote_pc_edge_calls[nr][0], __ATOMIC_RELAXED) +
					__atomic_load_n(&kcov_shm->pc_ctx.remote_pc_edge_calls[nr][1], __ATOMIC_RELAXED);
				unsigned long ren =
					__atomic_load_n(&kcov_shm->pc_ctx.remote_pc_edge_count[nr][0], __ATOMIC_RELAXED) +
					__atomic_load_n(&kcov_shm->pc_ctx.remote_pc_edge_count[nr][1], __ATOMIC_RELAXED);

				output(0, "  %-24s %10lu %10lu %10lu %10lu %10lu %10lu\n",
				       name, lc, lec, len_, rc, rec, ren);
			}
		}
}
/* Find top 10 edge-producing syscalls via insertion sort, then a
 * skip-zero walk over the same table for the "Cold syscalls" tail --
 * both scans share the top_nr / top_edges / top_count / cold_count
 * locals declared here so the cold pass reads the running cold count
 * the top pass tallied without re-scanning. */
void dump_stats_render_kcov_top_edges_and_cold(unsigned int nr_syscalls_to_scan, const struct syscalltable *table)
{
	unsigned int top_nr[10];
	unsigned long top_edges[10];
	unsigned int top_count = 0;
	unsigned int cold_count = 0;
	unsigned int nr_per_arch[2];
	unsigned int i, j, arch;

	/* Native rows, native slots, as in the recent-growth top-N. */
	memset(top_edges, 0, sizeof(top_edges));
	for (i = 0; i < nr_syscalls_to_scan; i++) {
		unsigned long edges = per_syscall_edges_abi(i, false);

		if (edges == 0)
			continue;

		topn_push(top_edges, top_nr, &top_count, 10, edges, i);
	}

	if (top_count > 0) {
		output(0, "Top edge-producing syscalls:\n");
		for (j = 0; j < top_count; j++) {
			struct syscallentry *entry = table[top_nr[j]].entry;
			const char *name = entry ? entry->name : "???";

			output(0, "  %-24s %lu\n", name, top_edges[j]);
		}
	}

	/* Top-N by per-interval edge growth (delta since last dump_stats). */
	dump_stats_render_kcov_per_syscall_edges_topn(nr_syscalls_to_scan, table);

	/* SHADOW-only Phase-1 per-syscall attribution-confidence dump.
	 * Silent by default (frontier_noise_sample==0); on any run with
	 * --frontier-noise-sample=N > 0 this renders a top-N with the
	 * clean numerator, the sampled-then-scaled global-delta noisy
	 * denominator, the resulting clean/est_noisy fraction, the
	 * local-only clean subset (clean - clean_remote), and the spare-
	 * cascade lane the frontier picker would consume. */
	dump_stats_render_kcov_per_syscall_noisy_topn(nr_syscalls_to_scan, table);

	/* Shadow transition coverage: top-N by real transition-slot
	 * count (cumulative since process start, not since the last
	 * dump) and top-N by per-interval call-count delta.  Printed
	 * directly beside the PC top-N blocks above so the two
	 * signals can be compared at a glance — a syscall that
	 * appears in the transition top-N but not in the PC top-N is
	 * a candidate for the "new control-flow path through warm
	 * code" pattern that the PC bitmap misses by design.  Both
	 * blocks are silent when transition coverage is OFF: the per-
	 * syscall arrays stay zero, so the any_* gates skip the
	 * headers. */
	dump_stats_render_kcov_per_syscall_calls_topn();

	dump_stats_render_kcov_per_syscall_edge_calls_topn();

	/* Sibling of "Top syscalls by recent edge growth": top-N by
	 * delta of per_syscall_cmp_inserts since the last dump_stats().
	 * A syscall whose CMP-insert rate is high while its edge-growth
	 * rate is flat is producing CMP signal that is not turning into
	 * coverage -- the CMP-rising-PC-flat plateau pattern. */
	dump_stats_render_kcov_per_syscall_cold_topn();

	/* A biarch build's two tables give one number to different
	 * syscalls, so each row is judged by its own ABI's counters, as
	 * the picker's cold-skip judges it, and named from its own table.
	 * A slot that never produced an edge is left out. */
	syscall_scan_bounds(nr_per_arch);
	for (arch = 0; arch < 2; arch++)
		for (i = 0; i < nr_per_arch[arch]; i++)
			if (per_syscall_edges_abi(i, arch) != 0 &&
			    kcov_syscall_is_cold(i, arch))
				cold_count++;

	if (cold_count > 0) {
		output(0, "Cold syscalls (need better sanitise): %u\n", cold_count);
		for (arch = 0; arch < 2; arch++) {
			bool do32 = (arch == 1);

			for (i = 0; i < nr_per_arch[arch]; i++) {
				unsigned long slot_edges =
					per_syscall_edges_abi(i, do32);

				if (slot_edges == 0 ||
				    !kcov_syscall_is_cold(i, do32))
					continue;

				output(0, "  %-24s [arch=%s] (edges:%lu, last new @ call %lu)\n",
					print_syscall_name(i, do32),
					do32 ? "32" : "64",
					slot_edges,
					kcov_shm->per_syscall.last_edge_at[i][do32]);
			}
		}
	}
}

