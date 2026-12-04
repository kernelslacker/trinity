/*
 * Spare-lane classifier shared by the coverage-frontier cooldown helpers.
 */

#include <stdbool.h>

#include "kcov.h"
#include "shm.h"
#include "stats.h"
#include "strategy.h"
#include "syscall.h"		/* MAX_NR_SYSCALL */

#include "strategy-frontier-internal.h"

/*
 * Spare-lane decision shared by the silent-regime satcool helper
 * (frontier_satcool_spare) and the LIVE-regime cooldown helper
 * (frontier_live_cool_spare), both in strategy-frontier-cool.c, the
 * regular_suppressed shadow in strategy-frontier.c and the noisy-window
 * top-N dump.  Returns the FIRST matching spare reason, or
 * FRONTIER_SPARE_NONE when no lane fires -- each caller applies its own
 * outer mode gate, magnitude floor, and counter-bump cascade, so this
 * routine is the bare predicate body they share.  Extracting it keeps
 * the lane logic from drifting between the call sites (one predicate
 * body, zero duplication).
 *
 * Lane order encodes precedence -- the bpf-backstop windowed-edges
 * spare wins over arggen, and arggen wins over the ret_objtype
 * producer spare (the more specific signal beats the broader catch).
 * Windowed-edges first: a syscall whose K-window ring is nonzero is
 * recently productive regardless of every other signal, so the
 * predicate stops there and the caller never reads cmp / errno
 * baselines on the windowed-nonzero path -- the recent-count check
 * returns FRONTIER_SPARE_WINDOWED_EDGES directly, skipping the four
 * RELAXED atomic loads that follow.
 *
 * All loads RELAXED: a mixed snapshot taken across non-atomic
 * instants at most causes one rotation of mis-classification, the
 * same one-window attribution lag the rotation loop already documents.
 * The cmp_now / cmp_base / errno_now / errno_base comparisons are
 * equality / ordering tests, never arithmetic, so a stale or torn
 * read cannot drive an unsigned subtraction or latch permanent state.
 * The producer-observer lookup is a single bit-test against the
 * immutable-after-init bitmap ensure_producer_observer_built() makes;
 * the rotation-hot caller (frontier_live_cool_spare on every LIVE-regime
 * miss) pays one lookup per call, no get_syscall_entry indirection.
 */
/* enum frontier_spare_reason lives in include/strategy.h so the shadow
 * attribution-confidence dump in stats/kcov/dump-topn.c can bucket
 * per-syscall clean/noisy readings by the same spare-cascade
 * classification the cooldown helpers consume. */

enum frontier_spare_reason
frontier_spare_lane_decide(unsigned int syscallnr, bool do32)
{
	unsigned long cmp_now, cmp_base;
	unsigned long errno_now, errno_base;

	if (frontier_recent_count(syscallnr, do32) != 0)
		return FRONTIER_SPARE_WINDOWED_EDGES;

	/* Both ABIs' inserts, as the baseline holds them. */
	cmp_now = __atomic_load_n(
		&kcov_shm->per_syscall_cmp.per_syscall_cmp_inserts[syscallnr][0],
		__ATOMIC_RELAXED) +
		  __atomic_load_n(
		&kcov_shm->per_syscall_cmp.per_syscall_cmp_inserts[syscallnr][1],
		__ATOMIC_RELAXED);
	cmp_base = __atomic_load_n(
		&shm->stats.frontier.per_syscall.silent_cmp_baseline[syscallnr],
		__ATOMIC_RELAXED);
	{
		/* Sum SUCCESS across every picker-context slice and both
		 * ABIs so this compare uses matching "run-wide SUCCESS"
		 * semantics as the summed capture in the baseline snapshot
		 * sites in strategy-frontier.c. */
		unsigned int cix;

		errno_now = 0;
		for (cix = 0; cix < PICKER_NCTX; cix++)
			errno_now += __atomic_load_n(
				&kcov_shm->errno_state.per_syscall_errno[syscallnr][cix][0][ERRNO_BUCKET_SUCCESS],
				__ATOMIC_RELAXED) +
				     __atomic_load_n(
				&kcov_shm->errno_state.per_syscall_errno[syscallnr][cix][1][ERRNO_BUCKET_SUCCESS],
				__ATOMIC_RELAXED);
	}
	errno_base = __atomic_load_n(
		&shm->stats.frontier.per_syscall.silent_errno_success_baseline[syscallnr],
		__ATOMIC_RELAXED);

	/*
	 * CRITICAL: first-success TRANSITION, NOT raw success-count delta.
	 * A syscall that succeeds on every call (syncfs) has errno_base > 0
	 * at every baseline snapshot and so CANNOT spare itself by raw
	 * success accumulation; the spare fires only when the syscall
	 * transitions from never-having-succeeded (errno_base == 0) to
	 * producing its first success in the current window.  Distinct
	 * CMP-inserts use the existing baseline machinery (refreshed at
	 * every productive-event reset in frontier_record_new_edge() /
	 * frontier_record_transition_edge()), which already counts only
	 * first-inserts / evict-replaces in per_syscall_cmp_inserts -- the
	 * "distinct hint additions" the design names.
	 */
	if ((cmp_now != cmp_base) || (errno_base == 0 && errno_now > 0))
		return FRONTIER_SPARE_ARGGEN;

	/*
	 * Object-producer spare: ret_objtype != OBJ_NONE exempts the
	 * producers whose payoff is delayed and credited downstream to the
	 * consumer of the produced object.  Lookup is against the
	 * precomputed producer-observer bitmap above -- the per-pick
	 * get_syscall_entry() table indirection (and the biarch branch
	 * inside it) the original inline shape paid for is collapsed to a
	 * single bit-test, on a bitmap built once per process on first use.
	 */
	ensure_producer_observer_built();
	if (producer_observer_lookup(syscallnr, do32))
		return FRONTIER_SPARE_OBJPRODUCER;

	return FRONTIER_SPARE_NONE;
}
