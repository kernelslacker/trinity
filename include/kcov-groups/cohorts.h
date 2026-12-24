#pragma once

/* Sub-struct of struct kcov_shared, embedded as .cohorts.
 * Layout is offset-sensitive; do not reorder fields.
 *
 * The per-arm fire counters of the A/B rows.  The CMP dump's cohort rows
 * count the arm stamps of the live children for each split
 * (cmp_count_live_arms()). */

struct kcov_ab_cohorts {
/* Per-arm baseline-injection fire counts + per-call divergence counter
 * for the cmp-hint baseline inject denom A/B (Arm A = 1-in-16, Arm B =
 * 1-in-12).  cmp_inject_arm_b_baseline_fires counts the
 * baseline-callsite ONE_IN that fired on an Arm B child; the matching
 * Arm A count is the existing cmp_hint_callsite_injected[] baseline
 * buckets minus this delta, but a flat sibling counter is provided here
 * too for read-ergonomics.  cmp_inject_denom_diverged is bumped once per
 * baseline-callsite call on an Arm B child when the same uniform sample
 * would have produced a different fire/skip decision for Arm A than for
 * Arm B (the helper rolls one sample in [0, lcm(16,12)) and tests both
 * denoms).  Bumping only on Arm B children leaves Arm A's per-call RNG
 * sequence byte-identical to before this row -- the divergence counter
 * is a lower bound on the per-call decision delta but preserves the
 * A-arm-purity invariant the A/B row demands. */
unsigned long cmp_inject_arm_a_baseline_fires;
unsigned long cmp_inject_arm_b_baseline_fires;
unsigned long cmp_inject_denom_diverged;
/* Arm B fire count for the prop_ring injection at handle_arg_op's ARG_OP
 * callsite: the Arm B pulls that returned a recent kernel-handed-back
 * scalar and committed it as the ARG_OP command code; Arm A never pulls
 * so the symmetric arm_a counter does not exist by design.  Fires are
 * also reflected in the existing flat propagation_injected counter so
 * the operator can read the combined prop_ring contribution across both
 * consumer sites (gen_undefined_arg + handle_arg_op) without
 * re-summing. */
unsigned long prop_ring_argop_arm_b_fires;
/* Per-kind consume counters for the typed prop_ring consumer rows at
 * the gen_arg_* callsites (prop_ring_typed_arm_b).  Arm A never pulls at
 * these callsites so the symmetric arm_a fire counter does not exist by
 * design.
 *
 * prop_ring_kind_consumed[K] counts Arm B same-kind pulls that
 * returned a recent kernel-handed-back scalar tagged K from the
 * ring; slot 0 (SCALAR_UNTYPED) stays at zero by construction
 * since the typed entry point rejects it on the caller side.
 * prop_ring_kind_escape_fires counts the chaos-escape lane
 * (a typed callsite that took an any-kind slot via the 1-in-N
 * escape hatch), kept out of the per-kind buckets so the kind-
 * discipline signal is not polluted by escape-hatch traffic.
 * Sum across non-zero buckets + escape_fires is the total Arm B
 * typed-pull commit count; it is NOT mirrored into
 * propagation_injected because that counter is the
 * gen_undefined_arg / handle_arg_op (untyped consumer) total
 * and the typed sites are a separate channel by design. */
unsigned long prop_ring_kind_consumed[SCALAR_NR_KINDS];
unsigned long prop_ring_kind_escape_fires;
};
