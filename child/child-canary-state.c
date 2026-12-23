/*
 * State machine of the dormant-childop canary promotion queue:
 * enter_canarying(), the leave_canarying_*() exits,
 * close_window_and_decide() and the shadow recommended-state helpers
 * (design: Documentation/childop-canary-queue.md).  Invariant: state lives
 * entirely in parent-private static memory; runtime flips are parent-only.
 */
#include <sched.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "child.h"
#include "child-canary-internal.h"
#include "kcov.h"
#include "shm.h"
#include "stats_ring.h"
#include "trinity.h"

/* --------------------------------------------------------------------
 * Concrete thresholds.  Kept as #defines rather than CLI flags so the
 * operator-facing surface stays small.
 * The two operator-tunable knobs (slot count, window iters) come in
 * through --canary-slots / --canary-window in main/params/.
 * -------------------------------------------------------------------- */

/* New edges per window required to call a canary "productive".  Tight
 * enough to filter sibling-mediated KCOV noise and loose enough to
 * admit any op that actually exercises a non-trivial code path. */
#define CANARY_EDGE_THRESHOLD		50UL

/* The counter judge, cross-multiplied at the close so no subtraction
 * of separately loaded counters can wrap.  No setup fraction of the
 * window: five host-refused customers of six leave one perfect
 * customer about 43 setups in 256 judged runs, so 16 absolute stops
 * a few lucky runs without making that host unpromotable.  Two thirds
 * of accepted setups must move causal counters, allowing overlap
 * missed under load.  Bad exits -- prologue failures included, and
 * pre-ready signals in the judged denominator too -- are capped at
 * one in sixteen judged runs: one systematically broken customer of
 * six is about 43 against a ceiling of 16, however good the rest. */
#define CANARY_COUNTER_SETUP_MIN	16UL
#define CANARY_COUNTER_DATA_NUMERATOR	2UL
#define CANARY_COUNTER_DATA_DIVISOR	3UL
#define CANARY_COUNTER_BAD_DIVISOR	16UL

/* CANARY_BACKOFF_TIME lives in child-canary-internal.h -- shared with
 * the picker's DEMOTED-state backoff check. */

/* CANARY_SETUP_BROKEN_BACKOFF_TIME lives in child-canary-internal.h --
 * shared with the picker's DEMOTED-state backoff check. */

/* Consecutive 100%-setup-failure windows before an op is auto-transitioned
 * out of the retry-with-backoff loop and into terminal CONFIG_BLOCKED.
 * Three windows means ~12 h of retry (three CANARY_SETUP_BROKEN_BACKOFF_
 * TIME waits) before the queue gives up: generous enough that a transient
 * module load / mount race does not eat the slot, short enough that a
 * genuinely absent host prereq stops burning canary budget within a
 * working day.  Consecutive count is reset by any non-setup-broken window
 * outcome (promote, crash_threshold, zero_edges, ineligible), so an op
 * that transiently misbehaves but later recovers never reaches the cap. */
#define CANARY_SETUP_BROKEN_AUTOBLOCK_N	3U

/* Cap on the number of no-PC-bracket retries close_window_and_decide()
 * will spend on a single op before allowing the demote-for-productivity
 * path to fire.  A "no-PC-bracket window" is one whose attempts_delta
 * > 0 but bracketed_delta == 0 -- every dispatch hit an outer-bracket
 * reject arm, dominantly KCOV_MODE_CMP.  Each retry re-enters
 * enter_canarying(), which kills the slot children so their respawn
 * re-draws kcov mode and a subsequent window has another chance to
 * land on a PC-mode child.  With KCOV_CMP_CHILD_RECIPROCAL=4 and one
 * canary slot P(all-CMP window) ~= 25%; a cap of 3 retries requires
 * four consecutive bad windows to trigger a demote (~0.4% false-
 * negative rate) and terminates on a truly PC-hostile config. */
#define CANARY_PC_TRIAL_RETRIES_MAX	3U

/* CANARY_PROMOTION_RING_SIZE lives in child-canary-internal.h -- the
 * promotion ring itself is owned by the report TU. */

/* Per-window deltas at or above which a promotion is tagged as
 * "state-corrupting" in the promotion log line.  Inputs are fleet-
 * wide cumulative counters (parent_stats.{post_handler_corrupt_ptr,
 * deferred_free_reject}), so the delta is a coincidence signal, not
 * a per-op attribution: every running child contributes.  Thresholds
 * are intentionally loose to start; the tag is observability-only
 * and re-tuning is cheap once a baseline distribution exists in the
 * field.  Treat a tagged promotion as "look at this one", not
 * "block this one". */
#define CANARY_HEALTH_CORRUPT_PTR_THRESHOLD	50UL
#define CANARY_HEALTH_DEFERRED_FREE_THRESHOLD	50UL

/* --------------------------------------------------------------------
 * Per-op queue state.  Parent-private; indexed by child_op_type enum.
 * -------------------------------------------------------------------- */

struct canary_op_state canary_ops[NR_CHILD_OP_TYPES];

/* Active op the canary slot(s) should be running right now.  Two-stage
 * commit: enter_canarying() writes canary_pending_op and stamps the
 * window-start counters, but canary_active_op_cell is only flipped
 * when canary_queue_on_child_respawn() fires -- the slot's previous
 * child has actually exited and a fresh one has been forked with the
 * new op.  Straggler iterations of the old op therefore do not
 * pollute the new op's window edges/crashes counters. */
enum child_op_type canary_active_op_cell = CHILD_OP_SYSCALL;
enum child_op_type canary_pending_op = CHILD_OP_SYSCALL;
bool canary_active_op_set = false;
bool canary_pending_op_set = false;

/* Parked state: when canary_queue_tick() finds the picker exhausted
 * (no eligible candidate after the active window closes), the queue
 * has no op to run on the canary slot(s) but the slot children are
 * still alive with the just-demoted/finished op stamped from a prior
 * spawn.  Dedicated alt-op children keep child->op_type for life, so
 * without intervention the demoted op keeps executing on the slot --
 * and crashes from it are dropped because canary_active_op_set is
 * false.  Parking the slot stamps it with CHILD_OP_SYSCALL on the
 * next respawn (the canary path still wins in assign_dedicated_alt_op
 * because canary_slot_active() returns true while parked), so the
 * slot drops back to the default syscall picker until the next canary
 * cycle stages a new pending op via enter_canarying(). */
bool canary_slots_parked = false;

/* True once the queue is fully initialised AND not gated off by
 * --no-canary-queue / canary_slots=0.  When false, every public entry
 * point returns immediately and the dormant gate is consulted as a
 * historical static vector. */
bool canary_queue_live = false;

/* Per-op latch set by leave_canarying_demote_setup_broken() to mark an op
 * whose last demotion was for 100%-setup-failure shape.  Read by the
 * picker's DEMOTED-state backoff check, which then uses
 * CANARY_SETUP_BROKEN_BACKOFF_TIME instead of CANARY_BACKOFF_TIME.
 * Cleared in enter_canarying() so a re-canary that survives (or hits a
 * different demote reason) drops back to the normal backoff schedule. */
bool canary_op_setup_broken[NR_CHILD_OP_TYPES];

/* --------------------------------------------------------------------
 * Helpers.
 * -------------------------------------------------------------------- */

/* A window delta of a shm counter a wild store can scribble, clamped
 * so the judge's cross-multiplications and the refusal sum below
 * cannot wrap. */
static unsigned long counter_delta(unsigned long now, unsigned long start)
{
	unsigned long delta = now > start ? now - start : 0;

	return delta > 100000000UL ? 100000000UL : delta;
}

/* How far the op's outer-bracket counters (kcov_shm->childop_kcov.
 * childop_kcov_op_*[op]) moved over the window.  eligible is the
 * attempts the 1-of-N sampler let through to kcov_bracket_begin(). */
struct bracket_window {
	unsigned long attempts;
	unsigned long skipped_inactive;
	unsigned long skipped_cmp;
	unsigned long skipped_nested;
	unsigned long skipped_sample;
	unsigned long eligible;
};

static void bracket_window_deltas(enum child_op_type op,
				  struct bracket_window *b)
{
	const struct canary_op_state *s = &canary_ops[op];
	const struct kcov_childop_kcov *k;

	memset(b, 0, sizeof(*b));
	if (kcov_shm == NULL || (unsigned int)op >= KCOV_CHILDOP_NR_MAX)
		return;
	k = &kcov_shm->childop_kcov;
	b->attempts = counter_delta(
		__atomic_load_n(&k->childop_kcov_op_attempts[op], __ATOMIC_RELAXED),
		s->window_start_kcov_op_attempts);
	b->skipped_inactive = counter_delta(
		__atomic_load_n(&k->childop_kcov_op_skipped_inactive[op], __ATOMIC_RELAXED),
		s->window_start_kcov_op_skipped_inactive);
	b->skipped_cmp = counter_delta(
		__atomic_load_n(&k->childop_kcov_op_skipped_cmp[op], __ATOMIC_RELAXED),
		s->window_start_kcov_op_skipped_cmp);
	b->skipped_nested = counter_delta(
		__atomic_load_n(&k->childop_kcov_op_skipped_nested[op], __ATOMIC_RELAXED),
		s->window_start_kcov_op_skipped_nested);
	b->skipped_sample = counter_delta(
		__atomic_load_n(&k->childop_kcov_op_skipped_sample[op], __ATOMIC_RELAXED),
		s->window_start_kcov_op_skipped_sample);
	b->eligible = (b->attempts > b->skipped_sample)
		? (b->attempts - b->skipped_sample) : 0;
}

/* Returns a short static string naming the kcov_bracket_begin() reject
 * arm that refused the window's sampler-eligible attempts, or NULL if
 * one of them opened a bracket or none was made.
 *
 * Priority order mirrors the decision tree in kcov_bracket_begin()
 * (kcov/enable.c): inactive > cmp-mode > nested.  The confound the
 * caller is guarding against is "the outer bracket could not see this
 * window's clean edges at all", which holds only when every eligible
 * attempt was refused: a bracket that opened could have seen them,
 * and a refusal counted before the window opened -- one CMP-mode child
 * ever running the op -- says nothing about this one.  The refusals
 * are loaded after the attempts, so a sibling's attempt landing
 * between the loads can only make them read as more, never fewer.
 * Consumers gate on this AFTER already confirming clean==0. */
static const char *op_kcov_skip_reason(const struct bracket_window *b)
{
	if (b->eligible == 0 ||
	    b->skipped_inactive + b->skipped_cmp + b->skipped_nested <
	    b->eligible)
		return NULL;
	if (b->skipped_inactive > 0)
		return "kcov_bracket_inactive";
	if (b->skipped_cmp > 0)
		return "kcov_mode_cmp";
	return "kcov_bracket_nested";
}

/* --------------------------------------------------------------------
 * State transitions.
 * -------------------------------------------------------------------- */

/* A counter window on one CPU can never prove two roles overlapped,
 * so it would demote at every retry saying nothing about why.  The
 * parent's mask is the one its children capture before any pin; say
 * so once a run, not once a window.  An unreadable mask says nothing:
 * the window itself is still the evidence. */
static void note_counter_affinity(const char *name)
{
	static bool noted;
	cpu_set_t mask;
	int cpus;

	if (noted || sched_getaffinity(0, sizeof(mask), &mask) != 0)
		return;
	cpus = CPU_COUNT(&mask);
	if (cpus >= 2)
		return;
	noted = true;
	output(0, "canary: %s cannot prove overlap: parent affinity has %d CPU(s), counter windows will demote\n",
	       name, cpus);
}

void enter_canarying(enum child_op_type op)
{
	struct canary_op_state *s;
	time_t now = monotonic_seconds();

	if (op == CHILD_OP_SYSCALL || op >= NR_CHILD_OP_TYPES)
		return;

	/* Re-canary: drop any prior setup-broken latch so this window is
	 * scored on its own outcome.  If setup is still broken the flag
	 * gets re-set by leave_canarying_demote_setup_broken(); if not,
	 * any later demote falls back to the normal CANARY_BACKOFF_TIME. */
	canary_op_setup_broken[op] = false;

	s = &canary_ops[op];
	s->state = CANARY_STATE_CANARYING;
	s->window_crashes = 0;
	/* Reset the per-signature breakdown table alongside the scalar
	 * total so a fresh window scores its own {signo, sig_code,
	 * fault_ip} distribution rather than carrying prior-window shapes
	 * into the demote/promote log line. */
	memset(s->window_crash_sigs, 0, sizeof(s->window_crash_sigs));
	s->window_crash_sigs_count = 0;
	s->window_crash_sigs_overflow = 0;
	s->window_start_invocations = invocations_for_op(op);
	s->window_start_edges = edges_for_op(op);
	s->window_start_post_handler_corrupt_ptr =
		parent_stats.post_handler_corrupt_ptr;
	s->window_start_deferred_free_reject =
		parent_stats.deferred_free_reject;
	s->window_start_kcov_first_ebadf_op_nr = kcov_shm
		? __atomic_load_n(&kcov_shm->pc_diag.first_ebadf_op_nr,
				  __ATOMIC_RELAXED)
		: 0;

	/* SHADOW per-window baselines for the score-driven recommended-
	 * state computation in close_window_and_decide().  Read the same
	 * shm counters the foundation childop_outcome_snapshot() consumes,
	 * so the per-window deltas line up with the cumulative outcome
	 * record's field semantics.  Telemetry-only; no live decision
	 * reads these. */
	{
		unsigned long discovered = __atomic_load_n(
			&shm->stats.childop.edges_discovered[op],
			__ATOMIC_RELAXED);
		unsigned long clean = __atomic_load_n(
			&shm->stats.childop.edges_clean[op],
			__ATOMIC_RELAXED);
		unsigned long setup_accepted = __atomic_load_n(
			&shm->stats.childop.setup_accepted[op],
			__ATOMIC_RELAXED);
		unsigned long invocations_now = __atomic_load_n(
			&shm->stats.childop.invocations[op],
			__ATOMIC_RELAXED);

		s->window_start_noisy_edges = (discovered > clean)
			? (discovered - clean) : 0;
		s->window_start_wedges = __atomic_load_n(
			&shm->stats.childop.wedge_count[op],
			__ATOMIC_RELAXED);
		s->window_start_setup_accepted = setup_accepted;
		s->window_start_setup_failures = (invocations_now > setup_accepted)
			? (invocations_now - setup_accepted) : 0;
		s->window_start_wall_ns = __atomic_load_n(
			&shm->stats.childop.wall_ns[op],
			__ATOMIC_RELAXED);
		s->window_start_judged_runs = judged_runs_for_op(op);
		s->window_start_data_path = __atomic_load_n(
			&shm->stats.childop.data_path[op],
			__ATOMIC_RELAXED);
		s->window_start_bad_exits = __atomic_load_n(
			&shm->stats.childop.bad_exits[op],
			__ATOMIC_RELAXED);
	}

	/* Snapshots for the PC-trial retry gate in close_window_and_decide().
	 * The delta at window close tells whether ANY canary-slot dispatch of
	 * this op opened an outer PC bracket during the window; if not, the
	 * clean-edges signal was uninformative and the demote decision is
	 * deferred for up to CANARY_PC_TRIAL_RETRIES_MAX retries. */
	s->window_start_kcov_op_attempts = kcov_shm
		? __atomic_load_n(
			&kcov_shm->childop_kcov.childop_kcov_op_attempts[op],
			__ATOMIC_RELAXED)
		: 0;
	/* Per-reason snapshots.  Close-time deltas let the retry gate
	 * label the window by rejection reason: the CMP arm is retry-
	 * eligible (re-drawing the kcov mode can land a PC-mode child
	 * next window), the nested arm is a lifecycle-invariant violation
	 * (caller-side bug -- retry cannot help; reported instead), the
	 * inactive arm (run-wide kcov off) makes skipped_cmp_delta <
	 * eligible_delta, and the sample arm is the 1-of-N outer-bracket
	 * sampler (uniform across all ops; not a mode artifact).  Only
	 * windows where skipped_cmp_delta == eligible_delta (attempts
	 * minus sampled-out) are eligible for the pre-demote PC-trial
	 * retry, and only a window whose refusals took every eligible
	 * attempt is demoted under one. */
	s->window_start_kcov_op_skipped_cmp = kcov_shm
		? __atomic_load_n(
			&kcov_shm->childop_kcov.childop_kcov_op_skipped_cmp[op],
			__ATOMIC_RELAXED)
		: 0;
	s->window_start_kcov_op_skipped_nested = kcov_shm
		? __atomic_load_n(
			&kcov_shm->childop_kcov.childop_kcov_op_skipped_nested[op],
			__ATOMIC_RELAXED)
		: 0;
	s->window_start_kcov_op_skipped_inactive = kcov_shm
		? __atomic_load_n(
			&kcov_shm->childop_kcov.childop_kcov_op_skipped_inactive[op],
			__ATOMIC_RELAXED)
		: 0;
	s->window_start_kcov_op_skipped_sample = kcov_shm
		? __atomic_load_n(
			&kcov_shm->childop_kcov.childop_kcov_op_skipped_sample[op],
			__ATOMIC_RELAXED)
		: 0;

	s->last_canary_window_start = now;
	s->last_state_transition = now;
	s->progress_invocations = s->window_start_invocations;
	s->progress_time = now;
	s->canary_iterations++;

	/* Flip the gate so the random alt-op picker (and the dedicated-
	 * canary-slot stamping path) starts including this op.  Not for
	 * a counter-judged op: dedicated stamping bypasses the gate, so
	 * the flip would only admit it to newly forked random children,
	 * whose judged runs would contend for its cap and whose fuzzed
	 * state is not what the window measures.  Promotion sets the
	 * gate active. */
	if (op_canary_judge(op) == CHILDOP_JUDGE_EDGES)
		dormant_op_set(op, false);
	else
		note_counter_affinity(s->name);

	/* Per-window entry announcement.  s->canary_iterations is the
	 * lifetime count of canary windows opened for this op (just
	 * bumped above), so #1 is the very first canary, #2 a re-canary
	 * after a demoted backoff, etc.  The 1/<budget> reflects in-
	 * window progress, which is 1 at entry. */
	output(0, "canary: %s entering window 1/%u %s (canary iteration #%u)\n",
		s->name, window_iters_for_op(op),
		op_canary_judge(op) == CHILDOP_JUDGE_COUNTERS
			? "judged runs" : "iters",
		s->canary_iterations);

	/* Stage the new op as the pending canary; the next respawn of a
	 * canary slot commits it as the active op.  Force a respawn now
	 * by killing any current canary-slot child so the new op picks up
	 * quickly. */
	canary_pending_op = op;
	canary_pending_op_set = true;
	/* Leaving the parked state -- a new pending op is staged. */
	canary_slots_parked = false;
	kill_canary_slot_children();
}

/* Classify a just-finished canary window into a coarse health
 * verdict, computed from per-window deltas of the three fleet-wide
 * defence counters captured at window open in enter_canarying().
 *
 * Verdict precedence (most severe wins):
 *   "KCOV-damaging"    -- kcov_shm->pc_diag.first_ebadf_op_nr was 0
 *                         at window open and is non-zero at window
 *                         close.  Means the first kcov_enable_trace
 *                         EBADF observed in this run was first seen
 *                         during this op's canary window; the
 *                         first-failure-wins gate latches once, so a
 *                         later non-zero observation does not retag.
 *   "state-corrupting" -- corrupt_ptr_delta or deferred_free_delta
 *                         crossed its threshold during the window.
 *                         Inputs are fleet-wide so this is a
 *                         coincidence tag (any sibling can have
 *                         driven the delta), not attribution.
 *   "clean"            -- otherwise.
 *
 * The "leak-associated" class from the spec is unimplemented: there
 * is no per-canary-window kmemleak growth counter in the tree today.
 * The deltas themselves are returned through the *_out pointers so
 * the caller can include the raw numbers in the promotion log line
 * for forensic value. */
static const char *canary_health_verdict(const struct canary_op_state *s,
					 unsigned long *corrupt_ptr_delta_out,
					 unsigned long *deferred_free_delta_out,
					 bool *kcov_ebadf_in_window_out)
{
	unsigned long now_corrupt = parent_stats.post_handler_corrupt_ptr;
	unsigned long now_deferred = parent_stats.deferred_free_reject;
	unsigned long now_ebadf = kcov_shm
		? __atomic_load_n(&kcov_shm->pc_diag.first_ebadf_op_nr,
				  __ATOMIC_RELAXED)
		: 0;
	unsigned long corrupt_delta = (now_corrupt >= s->window_start_post_handler_corrupt_ptr)
		? (now_corrupt - s->window_start_post_handler_corrupt_ptr) : 0;
	unsigned long deferred_delta = (now_deferred >= s->window_start_deferred_free_reject)
		? (now_deferred - s->window_start_deferred_free_reject) : 0;
	bool ebadf_in_window =
		(s->window_start_kcov_first_ebadf_op_nr == 0) && (now_ebadf != 0);

	*corrupt_ptr_delta_out = corrupt_delta;
	*deferred_free_delta_out = deferred_delta;
	*kcov_ebadf_in_window_out = ebadf_in_window;

	if (ebadf_in_window)
		return "KCOV-damaging";
	if (corrupt_delta >= CANARY_HEALTH_CORRUPT_PTR_THRESHOLD ||
	    deferred_delta >= CANARY_HEALTH_DEFERRED_FREE_THRESHOLD)
		return "state-corrupting";
	return "clean";
}

/* The edge demote signal.  Noisy edges are the window's accrual of
 * sibling-attributed edges, so a reader can tell a "ran and produced
 * nothing" close from a "ran and only saw sibling interference" one;
 * reason-agnostic, so crash_threshold surfaces the value too. */
static void format_edge_demote_signal(char *buf, size_t buflen,
				      enum child_op_type op,
				      unsigned long iters,
				      unsigned long edges,
				      unsigned long noisy_delta)
{
	snprintf(buf, buflen,
		 "edges=%lu noisy_edges_seen=%lu crashes=%u in %lu iters",
		 edges, noisy_delta, canary_ops[op].window_crashes, iters);
}

/* @signal is the judge's own account of the window, formatted by the
 * caller so the transition is shared and the log names what was
 * actually judged. */
static void leave_canarying_promote(enum child_op_type op,
				    const char *signal)
{
	struct canary_op_state *s = &canary_ops[op];
	unsigned long corrupt_delta = 0;
	unsigned long deferred_delta = 0;
	bool ebadf_in_window = false;
	const char *verdict;

	s->state = CANARY_STATE_PROMOTED;
	s->last_state_transition = monotonic_seconds();
	s->total_promotions++;
	/* Non-setup-broken outcome resets the consecutive counter so a
	 * recovered op does not carry old setup-failure credit into a
	 * later re-canary. */
	s->consecutive_setup_broken = 0;
	/* Terminal outcome: clear the PC-trial retry streak so a later
	 * re-canary (after backoff / re-queue) starts fresh. */
	s->consecutive_no_pc_bracket = 0;
	push_promotion(op);

	/* The gate goes active: for an edge op it already was, for a
	 * counter-judged one this is where the random picker gets it. */
	dormant_op_set(op, false);

	verdict = canary_health_verdict(s, &corrupt_delta, &deferred_delta,
					&ebadf_in_window);

	/* Observability-only: the verdict is appended to the existing
	 * promotion log so operators can correlate the latest promotion
	 * with a coincident defence-counter spike.  The deltas are
	 * fleet-wide (see comment on canary_op_state snapshot fields and
	 * canary_health_verdict above), so the tag flags a window for
	 * inspection -- it does not gate scheduling. */
	output(0, "canary: %s promoted (%s; health=%s corrupt_ptr_delta=%lu deferred_free_delta=%lu kcov_first_ebadf_in_window=%d; deltas are fleet-wide, not per-op attributed; effective for new children at next respawn)\n",
		s->name, signal,
		verdict, corrupt_delta, deferred_delta,
		ebadf_in_window ? 1 : 0);

	/* Crash-signature breakdown, keyed on {signo, sig_code, enclosing-
	 * function fault_ip}.  Emitted only when at least one crash was
	 * observed so a clean window stays quiet.  A promotion with N>0
	 * crashes is legitimate (edges >= threshold outweighs crashes <
	 * threshold), and knowing which shape those crashes had is
	 * exactly what turns a "17 code-2 + 13 code-1 + 3 code-128" mix
	 * back into three actionable signatures. */
	if (s->window_crash_sigs_count > 0 || s->window_crash_sigs_overflow > 0) {
		char sigbuf[512];
		canary_crash_sig_render(op, sigbuf, sizeof(sigbuf));
		output(0, "canary: %s crash-signatures: %s\n", s->name, sigbuf);
	}
}

static void leave_canarying_demote(enum child_op_type op,
				   const char *reason,
				   const char *signal)
{
	struct canary_op_state *s = &canary_ops[op];

	s->state = CANARY_STATE_DEMOTED;
	s->last_state_transition = monotonic_seconds();
	s->total_demotions++;
	/* Non-setup-broken outcome: reset the consecutive setup-broken
	 * counter.  An op that hit crash_threshold or zero_edges is not
	 * on the auto-block track. */
	s->consecutive_setup_broken = 0;
	/* Terminal outcome: clear the PC-trial retry streak. */
	s->consecutive_no_pc_bracket = 0;

	/* Flip the gate back to dormant so the random picker stops
	 * including this op. */
	dormant_op_set(op, true);

	output(0, "canary: %s demoted (reason: %s; %s; backoff=%us; effective for new children at next respawn)\n",
		s->name, reason, signal,
		(unsigned int)CANARY_BACKOFF_TIME);

	/* Same crash-signature breakdown attached to leave_canarying_promote:
	 * a demote for reason=crash_threshold is the exact case where
	 * "17 code-2 + 13 code-1 + 3 code-128" being reported as a single
	 * "crashes=33" number misleads triage.  Print the per-{signo,
	 * sig_code, fault_ip} breakdown so distinct death classes stay
	 * distinct in the log.  Skipped when the window closed with zero
	 * crashes (reason=zero_edges / kcov_mode_cmp etc.) so a clean
	 * window stays quiet. */
	if (s->window_crash_sigs_count > 0 || s->window_crash_sigs_overflow > 0) {
		char sigbuf[512];
		canary_crash_sig_render(op, sigbuf, sizeof(sigbuf));
		output(0, "canary: %s crash-signatures: %s\n", s->name, sigbuf);
	}
}

/* Early-bail demote: the op has burned CANARY_SETUP_BROKEN_FAILS setup
 * failures inside the current window without a single setup success, so
 * its setup path is structurally broken (a code-fix problem, not a
 * coverage one).  Demote with a louder log and the longer
 * CANARY_SETUP_BROKEN_BACKOFF_TIME so the picker stops re-spending
 * window budget on it every 30 minutes.  The op stays in DEMOTED state
 * (the picker honours the longer backoff via canary_op_setup_broken[]),
 * so a re-canary path still exists -- a fix that lands while the run
 * continues will be re-evaluated at the longer cadence.
 *
 * Distinction from "zero_edges": zero_edges means the op RAN to
 * completion and produced no new clean edges (low-value, may self-heal);
 * SETUP_BROKEN means the op NEVER ran a successful setup (broken, needs
 * code fix).  Keeping the reasons separate lets the operator triage them
 * differently. */
void leave_canarying_demote_setup_broken(enum child_op_type op,
					 unsigned long window_iters,
					 unsigned long setup_failures)
{
	struct canary_op_state *s = &canary_ops[op];
	enum canary_setup_fail_reason reason = canary_setup_fail_reason_for_op(op);
	const char *reason_str;
	char latch_buf[48];

	/* When the static hints table has no entry for this op
	 * (SETUP_FAIL_REASON_UNKNOWN), fall back to the latch_reason the
	 * childop itself wrote into shm when it disabled itself.  This
	 * surfaces the real cause (e.g. "latch:unsupported") in the
	 * BROKEN-SETUP and AUTO-BLOCKED lines instead of the uninformative
	 * "unknown" the table-miss would otherwise produce. */
	if (reason == SETUP_FAIL_REASON_UNKNOWN) {
		enum childop_latch_reason lr = (enum childop_latch_reason)
			__atomic_load_n(&shm->stats.childop.latch_reason[op],
					__ATOMIC_RELAXED);
		if (lr != CHILDOP_LATCH_NONE) {
			snprintf(latch_buf, sizeof(latch_buf), "latch:%s",
				 childop_latch_reason_name(lr));
			reason_str = latch_buf;
		} else {
			reason_str = canary_setup_fail_reason_name(reason);
		}
	} else {
		reason_str = canary_setup_fail_reason_name(reason);
	}

	s->consecutive_setup_broken++;
	s->setup_fail_reason = reason;
	s->last_state_transition = monotonic_seconds();
	s->total_demotions++;
	/* Terminal outcome for the PC-trial streak: a broken setup path
	 * will never open a PC bracket regardless of kcov mode, so any
	 * accumulated no-PC-bracket count is not the reason we bailed. */
	s->consecutive_no_pc_bracket = 0;

	/* Flip the gate back to dormant so the random picker stops
	 * including this op. */
	dormant_op_set(op, true);

	/* Auto-block: after N consecutive 100%-setup-failure windows the
	 * op is treated as structurally unrunnable on this host and
	 * transitioned into the existing CONFIG_BLOCKED state.  The picker
	 * skips CONFIG_BLOCKED ops (see pick_next_canary), so this ends
	 * the retry loop -- no more slot budget is spent on the op for
	 * the remainder of the run.  The setup_broken latch is dropped
	 * here because the DEMOTED-backoff path is no longer used. */
	if (s->consecutive_setup_broken >= CANARY_SETUP_BROKEN_AUTOBLOCK_N) {
		s->state = CANARY_STATE_CONFIG_BLOCKED;
		s->blocked_reason = CANARY_BLOCKED_REASON_SETUP_BROKEN;
		canary_op_setup_broken[op] = false;
		output(0, "canary: %s AUTO-BLOCKED after %u consecutive 100%% setup-failure windows (reason: %s, last setup_failures=%lu in %lu iters); terminal, no further re-canary; effective for new children at next respawn\n",
			s->name, s->consecutive_setup_broken,
			reason_str,
			setup_failures, window_iters);
		return;
	}

	s->state = CANARY_STATE_DEMOTED;
	canary_op_setup_broken[op] = true;

	/* Loud log: operator-facing call to action, distinct from the
	 * routine "demoted (reason: zero_edges ...)" line so a grep for
	 * BROKEN-SETUP surfaces only the structural-failure cases. */
	output(0, "canary: %s BROKEN-SETUP: 100%% setup failure (reason: %s, setup_failures=%lu, setup_ok=0 in %lu iters; consecutive_setup_broken=%u/%u) -- fix this op; backoff=%us before re-test; effective for new children at next respawn\n",
		s->name, reason_str,
		setup_failures, window_iters,
		s->consecutive_setup_broken,
		CANARY_SETUP_BROKEN_AUTOBLOCK_N,
		(unsigned int)CANARY_SETUP_BROKEN_BACKOFF_TIME);
}

/* Wedge-stall demote: the canary window has gone CANARY_WEDGE_STALL_SEC
 * without an op_fn return, @stall_sec since its open or since the last
 * of the @returns it did see, so every dispatched child is hanging
 * inside the op's kernel path long enough that the parent watchdog
 * kills it before the invocation-count bump at op_fn's return.
 * Distinct from setup_broken (which needs CANARY_SETUP_BROKEN_FAILS
 * returns to observe its setup_fail_delta) and from zero_edges (which
 * requires the window to have completed budget iters).  Re-use the
 * setup_broken latch so the demote inherits the longer
 * CANARY_SETUP_BROKEN_BACKOFF_TIME -- a childop whose op_fn stops
 * returning needs a code fix (to the op or to the kernel), not a
 * 30-minute wait. */
void leave_canarying_demote_wedged(enum child_op_type op, time_t stall_sec,
				   unsigned long returns)
{
	struct canary_op_state *s = &canary_ops[op];
	char stalled[192];

	s->state = CANARY_STATE_DEMOTED;
	s->last_state_transition = monotonic_seconds();
	s->total_demotions++;
	canary_op_setup_broken[op] = true;
	/* Wedge is a distinct failure mode from setup-broken, so a
	 * wedged close breaks any "consecutive setup-broken" streak. */
	s->consecutive_setup_broken = 0;
	/* Wedged op_fn calls never reach the outer PC-bracket close either,
	 * so the PC-trial retry streak is irrelevant here -- clear it. */
	s->consecutive_no_pc_bracket = 0;

	/* Flip the gate back to dormant so the random picker stops
	 * including this op. */
	dormant_op_set(op, true);

	if (returns == 0)
		snprintf(stalled, sizeof(stalled),
			 "no op_fn return in %llds (every child killed by parent watchdog before op_fn could bump invocations)",
			 (long long)stall_sec);
	else
		snprintf(stalled, sizeof(stalled),
			 "no op_fn return in the last %llds after %lu earlier in the window (every child since killed by parent watchdog before op_fn could bump invocations)",
			 (long long)stall_sec, returns);
	output(0, "canary: %s WEDGED: %s -- fix this op; backoff=%us before re-test; effective for new children at next respawn\n",
		s->name, stalled,
		(unsigned int)CANARY_SETUP_BROKEN_BACKOFF_TIME);
}

/* Terminal exit for structurally canary-ineligible ops: those for
 * which op_uses_outer_bracket(op) is false and therefore whose
 * childop_edges_clean[op] slot is permanently zero (the outer KCOV
 * bracket cannot wrap their dispatch shape).  Reading the clean
 * counter at window close yields no signal -- not "zero yield" --
 * so this path is distinct from leave_canarying_demote("zero_edges"):
 * it is NOT a verdict on the op's usefulness, just an acknowledgement
 * that the canary mechanism's signal source is unavailable for it.
 *
 * Transition to CONFIG_BLOCKED (terminal, never re-picked) so the
 * queue does not loop the op back through the same false-signal
 * window every CANARY_BACKOFF_TIME seconds.  total_demotions is NOT
 * bumped (no penalty).  The dormant gate is restored to off, undoing
 * enter_canarying()'s turn-on -- without a yield signal we have no
 * justification to leave the op active by default. */
static void leave_canarying_ineligible(enum child_op_type op,
				       unsigned long window_iters,
				       unsigned long window_edges)
{
	struct canary_op_state *s = &canary_ops[op];

	s->state = CANARY_STATE_CONFIG_BLOCKED;
	s->blocked_reason = CANARY_BLOCKED_REASON_NO_OUTER_BRACKET;
	s->last_state_transition = monotonic_seconds();
	s->consecutive_setup_broken = 0;
	/* Terminal outcome: no further re-canary, so any accumulated
	 * PC-trial retry streak is moot -- clear it. */
	s->consecutive_no_pc_bracket = 0;

	dormant_op_set(op, true);

	output(0, "canary: %s canary-ineligible (reason: no outer bracket; edges=%lu crashes=%u in %lu iters; terminal, no backoff retry; effective for new children at next respawn)\n",
		s->name, window_edges, s->window_crashes, window_iters);
}

/* --------------------------------------------------------------------
 * Shadow recommendation: telemetry-only score-driven verdict on the
 * just-closed canary window.  Computed alongside the live decision
 * below; never replaces it.  Bumps shm->stats.childop.would_demote /
 * childop_would_promote and emits one canary_shadow log line so the
 * operator (and the 75.2.B enforcement work) can see how often the
 * score-driven verdict would diverge from the live one before the
 * picker is rewired.
 *
 * Recommendation precedence:
 *   NO_OUTER_BRACKET dispatch shape has no outer KCOV bracket.
 *                    NOT a host-config failure: the op still runs, it
 *                    just cannot populate clean-edge attribution.
 *   QUARANTINED      crash threshold tripped AND the op has been
 *                    demoted at least once already (repeated bad
 *                    windows).
 *   THROTTLED        crash threshold tripped on the first bad window,
 *                    OR clean / noisy both zero with a wedge in the
 *                    window.
 *   PROMOTED_CLEAN   clean edges crossed CANARY_EDGE_THRESHOLD.
 *   PROMOTED_INTERFERENCE
 *                    clean signal weak (below threshold) but noisy
 *                    edges accrued during the window.  This is the new
 *                    state the rewrite adds; the live decision demotes
 *                    on "zero_edges" instead.
 *   CANARY_CLEAN     otherwise (keep canarying; benign zero window).
 */
static enum childop_recommended_state
canary_recommend_state(enum child_op_type op,
		       unsigned long clean_edges_delta,
		       unsigned long noisy_edges_delta,
		       unsigned long wedges_delta,
		       unsigned int window_crashes,
		       unsigned int prior_demotions,
		       const struct bracket_window *bracket)
{
	if (!op_uses_outer_bracket(op))
		return CHILDOP_REC_NO_OUTER_BRACKET;
	if (window_crashes >= CANARY_CRASH_THRESHOLD) {
		if (prior_demotions > 0)
			return CHILDOP_REC_QUARANTINED;
		return CHILDOP_REC_THROTTLED;
	}
	if (clean_edges_delta >= CANARY_EDGE_THRESHOLD)
		return CHILDOP_REC_PROMOTED_CLEAN;
	if (clean_edges_delta == 0 && noisy_edges_delta > 0) {
		/* Discovered grew without clean growing.  If a
		 * kcov_bracket_begin() reject arm refused every eligible
		 * attempt of THIS window, the clean/noisy split is a MODE
		 * ARTIFACT of the PC-bracket rejection (KCOV_MODE_CMP
		 * children never open an outer PC bracket, so a window
		 * only they ran is confounded) -- not a "sibling
		 * interference only" signal the operator can promote on.
		 * Route to the explicit unattributed_edges state so
		 * neither would_promote nor would_demote is bumped for
		 * this window.  Without such a refusal the original
		 * PROMOTED_INTERFERENCE recommendation still stands. */
		if (op_kcov_skip_reason(bracket) != NULL)
			return CHILDOP_REC_UNATTRIBUTED_EDGES;
		return CHILDOP_REC_PROMOTED_INTERFERENCE;
	}
	if (clean_edges_delta == 0 && noisy_edges_delta == 0 &&
	    wedges_delta > 0)
		return CHILDOP_REC_THROTTLED;
	return CHILDOP_REC_CANARY_CLEAN;
}

const char *childop_recommended_state_name(enum childop_recommended_state s)
{
	switch (s) {
	case CHILDOP_REC_DORMANT:		return "DORMANT";
	case CHILDOP_REC_CANARY_CLEAN:		return "CANARY_CLEAN";
	case CHILDOP_REC_PROMOTED_CLEAN:	return "PROMOTED_CLEAN";
	case CHILDOP_REC_PROMOTED_INTERFERENCE:	return "PROMOTED_INTERFERENCE";
	case CHILDOP_REC_THROTTLED:		return "THROTTLED";
	case CHILDOP_REC_QUARANTINED:		return "QUARANTINED";
	case CHILDOP_REC_NO_OUTER_BRACKET:	return "NO_OUTER_BRACKET";
	case CHILDOP_REC_UNATTRIBUTED_EDGES:	return "UNATTRIBUTED_EDGES";
	}
	return "UNKNOWN";
}

static bool recommended_state_is_promote(enum childop_recommended_state s)
{
	/* CHILDOP_REC_UNATTRIBUTED_EDGES is intentionally NOT in this
	 * set: the clean/noisy split it keys off is a MODE ARTIFACT of
	 * the outer PC bracket getting rejected (see canary_recommend_
	 * state()), so promoting on that signal would be promoting on
	 * confounded data.  Left explicit to make the exclusion visible. */
	return s == CHILDOP_REC_PROMOTED_CLEAN ||
	       s == CHILDOP_REC_PROMOTED_INTERFERENCE;
}

static bool recommended_state_is_demote(enum childop_recommended_state s)
{
	/* CHILDOP_REC_UNATTRIBUTED_EDGES is intentionally NOT in this
	 * set either: without a bracketed clean signal we cannot tell
	 * whether the op is productive or not, so we neither reward nor
	 * penalise it in the shadow tallies.  The live path still
	 * demotes for backoff (leave_canarying_demote with the specific
	 * skip-reason string), which is a separate decision made in
	 * close_window_and_decide(). */
	return s == CHILDOP_REC_THROTTLED ||
	       s == CHILDOP_REC_QUARANTINED ||
	       s == CHILDOP_REC_NO_OUTER_BRACKET;
}

/* --------------------------------------------------------------------
 * Window close: called from the tick once enough iterations have
 * elapsed against the active canary op.
 * -------------------------------------------------------------------- */

/* A window that did not promote, of an op the outer bracket wraps: open
 * it again or demote it. */
static void retry_or_demote_dry_window(enum child_op_type op,
				       unsigned long iters, unsigned long edges,
				       unsigned long noisy_delta,
				       const struct bracket_window *bracket)
{
	struct canary_op_state *s = &canary_ops[op];

	/* Nested-rejection breadcrumb: a nested reject means an outer
	 * bracket was already owned when the childop dispatch tried to
	 * open its own -- a lifecycle-invariant violation on the
	 * caller side (a stray bracket outlived its scope, or an inner
	 * childop nested a call that itself opens a bracket).  Retry
	 * cannot fix it; the counter (childop_kcov_op_skipped_nested
	 * [op]) already logs the raw count run-wide, so we just report
	 * the per-window observation so operators can correlate with
	 * the op that surfaced it. */
	if (bracket->skipped_nested > 0) {
		output(0, "canary: %s nested-rejection observed: skipped_nested_delta=%lu attempts_delta=%lu (lifecycle-invariant violation in kcov_bracket_begin; not retry-eligible) in %lu iters\n",
			s->name, bracket->skipped_nested,
			bracket->attempts, iters);
	}

	/* PC-trial retry gate: the window failed to accrue clean edges
	 * AND every canary-slot dispatch of this op landed in the CMP-
	 * mode reject arm of kcov_bracket_begin() (childop_edges_
	 * clean[op] could not have grown regardless of the op's actual
	 * productivity).  Re-canary instead, up to CANARY_PC_TRIAL_
	 * RETRIES_MAX times; each re-entry kills the slot children and
	 * forces a fresh kcov-mode draw at respawn, giving a subsequent
	 * window another chance to land on a PC-mode child.
	 *
	 * Per-reason deltas are what makes the "CMP-only" label sound:
	 * bracketed_delta == 0 alone conflates the CMP arm (retry can
	 * help) with the nested arm (lifecycle-invariant violation --
	 * a caller-side bug; retry cannot help) and the inactive arm
	 * (kcov attribution off run-wide; retry cannot turn it on).
	 * The invariant
	 *   attempts == bracketed + skipped_cmp + skipped_nested
	 *             + skipped_inactive + skipped_sample
	 * means skipped_cmp_delta == eligible_delta (where
	 * eligible_delta = attempts_delta - skipped_sample_delta)
	 * is exactly the shape "sampler-eligible attempts > 0 AND
	 * every non-sampled reject was CMP-mode" -- the only shape a
	 * mode-redraw retry can improve.  skipped_sample is excluded
	 * from the denominator because sampling is uniform across ops
	 * and is not a mode artifact a retry can fix.  Any other mix
	 * falls through to the standard demote path so a productive
	 * op is not demoted on a false zero-bracket signal from a
	 * window whose rejects were dominated by a caller-side or
	 * config-side confound.
	 *
	 * Guards:
	 *   eligible_delta > 0          sampler-eligible attempts were
	 *                               made this window; with 0
	 *                               eligible attempts childop-kcov
	 *                               attribution is off run-wide.
	 *   skipped_cmp_delta ==        ALL eligible rejects were
	 *     eligible_delta            CMP-mode; no nested / inactive
	 *                               noise.
	 *   retries < MAX               bounded so a pathological
	 *                               all-CMP config terminates. */
	if (bracket->eligible > 0 &&
	    bracket->skipped_cmp == bracket->eligible &&
	    s->consecutive_no_pc_bracket < CANARY_PC_TRIAL_RETRIES_MAX) {
		s->consecutive_no_pc_bracket++;
		output(0, "canary: %s pre-demote PC-trial retry %u/%u: %lu eligible attempts opened 0 (kcov_mode_cmp children only; skipped_sample=%lu edges=%lu noisy_edges_seen=%lu in %lu iters); re-canarying to re-draw slot kcov mode\n",
			s->name, s->consecutive_no_pc_bracket,
			(unsigned int)CANARY_PC_TRIAL_RETRIES_MAX,
			bracket->eligible, bracket->skipped_sample, edges,
			noisy_delta, iters);
		enter_canarying(op);
		return;
	}

	/* Route the "zero clean edges" demote through the specific
	 * kcov_bracket_begin() skip reason when one refused every
	 * eligible attempt of the window.  Same confound the shadow's
	 * CHILDOP_REC_UNATTRIBUTED_EDGES recommendation guards against:
	 * a window in which no PC bracket opened (e.g. only
	 * KCOV_MODE_CMP children ran the op) cannot possibly accrue
	 * childop_edges_clean[], so the generic "zero_edges" label
	 * mis-attributes the confound to the op itself.  The
	 * noisy_delta > 0 gate mirrors canary_recommend_state();
	 * with clean_delta == 0 && noisy_delta == 0 the window is
	 * genuinely dry and the legacy label is correct. */
	const char *demote_reason = "zero_edges";
	if (noisy_delta > 0) {
		const char *skip = op_kcov_skip_reason(bracket);
		if (skip != NULL)
			demote_reason = skip;
	}
	{
		char signal[160];

		format_edge_demote_signal(signal, sizeof(signal), op, iters,
					  edges, noisy_delta);
		leave_canarying_demote(op, demote_reason, signal);
	}
}

/*
 * A counter-judged window: data path against accepted setups, under
 * a bad-exit ceiling, on the actual deltas rather than the budget,
 * since the tick closes at the first pass past it or at its wall
 * bound.  The wall bound may salvage half a window, never less: 128
 * judged runs still separates one perfect customer of six from a few
 * lucky runs, where 20 perfect runs and then a debit stall does not.
 * No shadow tally: the bracketless recommendation would bump
 * would_demote every window for a signal this op never claimed.  The
 * op bumps the counters itself and the judge trusts it; causal
 * movement clamped on read is the whole of the enforcement.
 */
static void close_counter_window(enum child_op_type op)
{
	struct canary_op_state *s = &canary_ops[op];
	unsigned long claimed = counter_delta(judged_runs_for_op(op),
					      s->window_start_judged_runs);
	unsigned long setup = counter_delta(__atomic_load_n(
		&shm->stats.childop.setup_accepted[op], __ATOMIC_RELAXED),
		s->window_start_setup_accepted);
	unsigned long data = counter_delta(__atomic_load_n(
		&shm->stats.childop.data_path[op], __ATOMIC_RELAXED),
		s->window_start_data_path);
	unsigned long bad = counter_delta(__atomic_load_n(
		&shm->stats.childop.bad_exits[op], __ATOMIC_RELAXED),
		s->window_start_bad_exits);
	char signal[160];

	snprintf(signal, sizeof(signal),
		 "window data_path=%lu setup_ok=%lu bad_exits=%lu crashes=%u in %lu judged runs",
		 data, setup, bad, s->window_crashes, claimed);

	if (s->window_crashes >= CANARY_CRASH_THRESHOLD) {
		leave_canarying_demote(op, "crash_threshold", signal);
		return;
	}
	if (claimed < window_iters_for_op(op) / 2) {
		leave_canarying_demote(op, "counter_stalled", signal);
		return;
	}
	if (setup < CANARY_COUNTER_SETUP_MIN) {
		leave_canarying_demote(op, "counter_setup", signal);
		return;
	}
	if (bad * CANARY_COUNTER_BAD_DIVISOR > claimed) {
		leave_canarying_demote(op, "bad_exits", signal);
		return;
	}
	if (data * CANARY_COUNTER_DATA_DIVISOR <
	    setup * CANARY_COUNTER_DATA_NUMERATOR) {
		leave_canarying_demote(op, "counter_yield", signal);
		return;
	}
	leave_canarying_promote(op, signal);
}

void close_window_and_decide(enum child_op_type op)
{
	struct canary_op_state *s = &canary_ops[op];
	unsigned long now_invocations, now_edges, iters, edges;
	struct bracket_window bracket;

	if (op_canary_judge(op) == CHILDOP_JUDGE_COUNTERS) {
		close_counter_window(op);
		return;
	}

	now_invocations = invocations_for_op(op);
	now_edges = edges_for_op(op);
	iters = (now_invocations >= s->window_start_invocations)
		? (now_invocations - s->window_start_invocations) : 0;
	edges = (now_edges >= s->window_start_edges)
		? (now_edges - s->window_start_edges) : 0;

	/* SHADOW per-window deltas for the score-driven recommended-state
	 * computation.  Read AFTER the live deltas above so a relaxed-load
	 * race between the two paths only ever advances the shadow view
	 * past the live view, never the other way round.  Computed and
	 * logged ALONGSIDE the live decision below; the live branches stay
	 * byte-identical to the pre-shadow baseline. */
	unsigned long now_discovered = __atomic_load_n(
		&shm->stats.childop.edges_discovered[op], __ATOMIC_RELAXED);
	unsigned long now_clean = now_edges;
	unsigned long now_noisy = (now_discovered > now_clean)
		? (now_discovered - now_clean) : 0;
	unsigned long noisy_delta = (now_noisy > s->window_start_noisy_edges)
		? (now_noisy - s->window_start_noisy_edges) : 0;
	unsigned long now_wedges = __atomic_load_n(
		&shm->stats.childop.wedge_count[op], __ATOMIC_RELAXED);
	unsigned long wedges_delta = (now_wedges > s->window_start_wedges)
		? (now_wedges - s->window_start_wedges) : 0;
	unsigned long now_setup_accepted = __atomic_load_n(
		&shm->stats.childop.setup_accepted[op], __ATOMIC_RELAXED);
	unsigned long setup_ok_delta =
		(now_setup_accepted > s->window_start_setup_accepted)
		? (now_setup_accepted - s->window_start_setup_accepted) : 0;
	unsigned long now_setup_failures =
		(now_invocations > now_setup_accepted)
		? (now_invocations - now_setup_accepted) : 0;
	unsigned long setup_fail_delta =
		(now_setup_failures > s->window_start_setup_failures)
		? (now_setup_failures - s->window_start_setup_failures) : 0;
	unsigned long now_wall_ns = __atomic_load_n(
		&shm->stats.childop.wall_ns[op], __ATOMIC_RELAXED);
	unsigned long wall_ns_delta = (now_wall_ns > s->window_start_wall_ns)
		? (now_wall_ns - s->window_start_wall_ns) : 0;
	enum childop_recommended_state rec;

	/* The outer-bracket deltas, once for the classifier and the dry-
	 * window retry or demote alike. */
	bracket_window_deltas(op, &bracket);
	rec = canary_recommend_state(op, edges, noisy_delta, wedges_delta,
				     s->window_crashes, s->total_demotions,
				     &bracket);

	if (op > CHILD_OP_SYSCALL && op < NR_CHILD_OP_TYPES) {
		if (recommended_state_is_promote(rec))
			__atomic_add_fetch(
				&shm->stats.childop.would_promote[op],
				1, __ATOMIC_RELAXED);
		else if (recommended_state_is_demote(rec))
			__atomic_add_fetch(
				&shm->stats.childop.would_demote[op],
				1, __ATOMIC_RELAXED);
	}

	/* SHADOW telemetry: extended per-window summary.  wall_ns is the
	 * (close - open) delta of shm->stats.childop.wall_ns[op] for this
	 * window; producer is the child measured-syscall path that bumps
	 * the cumulative slot. */
	output(0, "canary_shadow: %s window-close clean_edges=%lu noisy_edges_seen=%lu wall_ns=%lu wedges=%lu setup_ok=%lu setup_failures=%lu crashes=%u recommended_state=%s\n",
		s->name, edges, noisy_delta, wall_ns_delta, wedges_delta,
		setup_ok_delta, setup_fail_delta, s->window_crashes,
		childop_recommended_state_name(rec));

	if (s->window_crashes >= CANARY_CRASH_THRESHOLD) {
		char signal[160];

		format_edge_demote_signal(signal, sizeof(signal), op, iters,
					  edges, noisy_delta);
		leave_canarying_demote(op, "crash_threshold", signal);
		return;
	}

	if (edges >= CANARY_EDGE_THRESHOLD) {
		char signal[160];

		snprintf(signal, sizeof(signal),
			 "window edges=%lu crashes=%u in %lu iters",
			 edges, s->window_crashes, iters);
		leave_canarying_promote(op, signal);
		return;
	}

	/* Invariant: an op cannot be demoted on childop_edges_clean[]
	 * unless it is eligible to populate it.  Ops whose dispatch
	 * shape carries no outer KCOV bracket (CHILD_OP_SYSCALL is
	 * filtered upstream by the picker, and a counter-judged op
	 * closed above) have a permanently zero clean-edge slot, so the
	 * zero_edges comparison above would unconditionally false-demote
	 * them regardless of their actual usefulness.  Route them through
	 * the canary-ineligible exit instead. */
	if (!op_uses_outer_bracket(op)) {
		leave_canarying_ineligible(op, iters, edges);
		return;
	}

	retry_or_demote_dry_window(op, iters, edges, noisy_delta, &bracket);
}
