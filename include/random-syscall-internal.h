#ifndef _TRINITY_RANDOM_SYSCALL_INTERNAL_H
#define _TRINITY_RANDOM_SYSCALL_INTERNAL_H

/*
 * Internal interface shared by the random-syscall cluster files under
 * random_syscall/ (pick-common.c, pickers.c, chain-subst.c,
 * dispatch-step.c, dispatch-wrappers.c and the strategy-accounting
 * files).
 *
 * Public entry points (random_syscall_step,
 * random_syscall_step_biased, replay_syscall_step,
 * set_syscall_nr_random, compute_numeric_substitute_mask,
 * choose_syscall_table) live in include/child.h and include/syscall.h.
 * Everything declared here is cross-cluster private glue.  Not a public
 * header: only files under random_syscall/ and the tests that drive
 * them are expected to include it.
 */

#include <stdbool.h>
#include <stdint.h>

struct childdata;
struct syscallrecord;
struct syscallentry;
struct kcov_pc_result;
struct reexec_pending;

/* pick-common.c -- table selection and validation helpers, shared by
 * the three picker arms (pick-heuristic.c, pick-random.c and
 * pick-frontier.c).  choose_syscall_table is public via
 * include/syscall.h; the rest are cluster-private.
 *
 * load_active_syscall_count centralises the RELAXED load + validate +
 * log for the shm active-syscall counts.  Callers detect corruption
 * via the returned value being > MAX_NR_SYSCALL and route into their
 * existing FAIL / skip path; the raw observed value is returned so
 * forensics from the log line and the caller's decision are
 * consistent. */
unsigned int load_active_syscall_count(const unsigned int *shm_count,
				       const char *arch_label);
void note_validation_success(unsigned int syscallnr, bool do32);
void note_validation_failure(unsigned int syscallnr, bool do32);
bool expensive_accept(unsigned int nr, bool do32);
void cost_pool_selector_shadow_note(bool do32);
void cost_pool_selector_live_note(unsigned int nr, bool do32);
void cost_pool_selector_predraw_note(unsigned int nr, bool do32);
bool syscall_in_group(unsigned int nr, bool do32, unsigned int target_group);

/*
 * Acceptance-weight scale for the cold/untried-syscall fallback path in
 * set_syscall_nr_coverage_frontier().  Engaged when the frontier ring
 * is silent (max_weight <= 2) so the picker has a per-syscall signal
 * to steer on instead of degenerating to plain uniform draw -- see the
 * fallback gate for the full rationale.
 *
 * Sized at 256 so the integer-divide inverse-productivity transform
 * (SCALE - floor(SCALE * edges / calls)) resolves at ~0.4%/step: even
 * a syscall with a handful of productive calls in the high-thousands
 * range stays distinguishable from a never-tried slot instead of
 * flooring the divide to 0 and collapsing to MAX.  256 is also the
 * Q8.8 unit used by adapt_budget's mult table -- staying on a
 * power-of-two keeps the rnd_modulo_u32(SCALE + 1) draw in the same
 * Lemire fast-path the soft-max path already uses.
 *
 * Shared between the frontier-picker cluster (frontier_cold_weight,
 * cmp_frontier_weight, set_syscall_nr_coverage_frontier): both weight
 * helpers cap their return at FRONTIER_COLD_SCALE and the coverage-
 * frontier accept gate consumes the same scale when mixing that
 * weight into its acceptance probability.
 */
#define FRONTIER_COLD_SCALE 256

/*
 * static inline so each translation unit that includes this header
 * gets its own copy without ODR headaches.  Used by the frontier
 * weight helpers and by the coverage-frontier accept gate.
 */
static inline unsigned ilog2_ul(unsigned long x)
{
	return x ? (unsigned)(63 - __builtin_clzl(x)) : 0;
}

/* pick-heuristic.c -- STRATEGY_HEURISTIC arm dispatched from
 * set_syscall_nr in pickers.c.  Uniform draw + layered biases (group
 * affinity, kcov cold-skip); trinity's pre-rotation default. */
bool set_syscall_nr_heuristic(struct syscallrecord *rec,
			      struct childdata *child);

/* pick-frontier-weight.c -- per-syscall weight helpers consumed by
 * the silent-regime accept gate in set_syscall_nr_coverage_frontier.
 * frontier_cold_weight is the plateau-fallback weight when the
 * frontier ring goes silent; cmp_frontier_weight is the CMP-weighted
 * alternate weight consulted under cmp_frontier_mode != OFF.  Both
 * cap output at FRONTIER_COLD_SCALE. */
unsigned long frontier_cold_weight(unsigned int nr, bool do32,
				   struct childdata *child);
unsigned long cmp_frontier_weight(unsigned int nr, bool do32);

/* pick-frontier.c -- STRATEGY_COVERAGE_FRONTIER arm dispatched from
 * set_syscall_nr in pickers.c.  Uniform draw with rejection sampling
 * against the per-syscall frontier-edge weight; silent-regime
 * fallback consults the weight helpers above. */
bool set_syscall_nr_coverage_frontier(struct syscallrecord *rec,
				      struct childdata *child);

/* pickers.c -- top-level picker dispatch, called from the step entry
 * points in dispatch-wrappers.c.  set_syscall_nr_random is public via
 * include/syscall.h; the per-strategy picker arms and the frontier
 * weight helpers live in their own sibling files (declared above). */
bool set_syscall_nr(struct syscallrecord *rec, struct childdata *child);

/* chain-subst.c -- rewrite rec->aN in place for chain-substituted
 * arguments before dispatch-step.c publishes the record.
 * compute_numeric_substitute_mask is public via include/syscall.h;
 * argtype_accepts_numeric_substitute is file-scope static inside
 * chain-subst.c. */
void apply_chain_substitution(struct syscallrecord *rec,
			      struct syscallentry *entry,
			      bool have_substitute,
			      unsigned long substitute_retval);

/* The slots of an entry that a rewrite after the sanitiser must not set to
 * a value: protected fds in fd slots, the parent's pid in pid slots.  Bit k
 * is slot k + 1.  Shared by chain substitution and the RedQueen pin. */
uint8_t rewrite_refused_slots(const struct syscallentry *entry,
			      unsigned long value);

/* strategy-rotate.c, per-syscall-edges.c, warm-reserve.c,
 * remote-adaptive.c, fd-group.c -- strategy-window rotation and
 * per-call reward / cohort attribution.  Called from dispatch-step.c on
 * every parent syscall; remote_adaptive_decide is queried from
 * dispatch_step before the raw call to decide whether to publish the
 * remote-adaptive path.  Public API is declared in the cluster-local
 * header random_syscall/strategy-accounting-internal.h. */

/*
 * dispatch-step.c -- the dispatch_step coordinator and the greedy
 * CMP RedQueen re-exec helpers (redqueen_reexec_step, pin helpers).
 * dispatch_step is cluster-internal: its only callers are the four
 * public wrappers in dispatch-wrappers.c and redqueen_reexec_step's
 * recursive inner call, both within the random_syscall/ cluster.
 * Not declared in include/child.h; not accessible outside the cluster.
 *
 * Recursion contract: redqueen_reexec_step() calls dispatch_step()
 * with child->in_reexec set, gated by the !in_reexec check at the
 * dispatch_step tail.  Both functions live in dispatch-step.c so the
 * mutual call does not cross TU boundaries; the declaration here
 * exists solely for dispatch-wrappers.c. */
bool dispatch_step(struct childdata *child, struct syscallentry *entry,
		   bool *found_new, unsigned long *new_cmp_out,
		   unsigned long *new_transition_out);

/*
 * The field-scoped RedQueen pin.  redqueen_reexec_step() is its only
 * caller; it is declared here so tests/redqueen_pin_test.c can reach
 * its pointer guard without driving the whole of dispatch_step().
 */
void redqueen_pin_field(struct syscallrecord *rec,
			const struct reexec_pending *p);

/*
 * The scalar RedQueen pin.  redqueen_reexec_step() is its only caller; it
 * is declared here so tests/redqueen_pin_test.c can check what it leaves
 * of the record.
 */
void redqueen_pin_slot(struct syscallrecord *rec,
		       const struct syscallentry *entry, unsigned int slot,
		       unsigned long value, unsigned int size);

/*
 * Whether redqueen_reexec_step() refuses the scalar pin @p for @entry;
 * declared here so tests/redqueen_pin_test.c can reach the judgement
 * without the re-exec.
 */
bool redqueen_pin_refused(const struct syscallentry *entry,
			  const struct reexec_pending *p);

#endif /* _TRINITY_RANDOM_SYSCALL_INTERNAL_H */
