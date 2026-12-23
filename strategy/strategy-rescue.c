/*
 * Random-rescue classifier.  A "rescue" is a call the RANDOM arm picked in
 * a SR_PLATEAU_FORCE window that lands new edges; the caller leaves out the
 * frontier and heuristic arms an intervention can force, and chain steps.
 * This module attributes each rescue to a class so the orchestrator can
 * amplify the most productive intervention shape.
 */

#include "child.h"		/* struct childdata */
#include "strategy.h"
#include "syscall.h"		/* MAX_NR_SYSCALL */

/*
 * RRC_COLD_SKIP threshold.  STRATEGY_HEURISTIC's kcov_syscall_cold_skip_pct
 * returns the per-syscall probability the heuristic picker rejects the
 * candidate on the cold-skip retry; 50 is the baseline the heuristic uses
 * for a freshly-cold syscall (see kcov/cold-skip.c).  A SR_PLATEAU_FORCE
 * rescue whose rec->nr scores at or above the baseline would have been
 * skipped by the heuristic at least half the time -- enough that the
 * RANDOM intervention is plausibly the only path that exercised it.
 */
#define RRC_COLD_SKIP_PCT 50U

const char *random_rescue_class_name(enum random_rescue_class c)
{
	switch (c) {
	case RRC_COLD_SKIP:		return "COLD_SKIP";
	case RRC_UNUSUAL_FD_PRODUCER:	return "UNUSUAL_FD_PRODUCER";
	case RRC_WRONG_TYPE_FD:		return "WRONG_TYPE_FD";
	case RRC_CMP_DERIVED:		return "CMP_DERIVED";
	case RRC_PERSONA_GATED:		return "PERSONA_GATED";
	case RRC_UNKNOWN:		return "UNKNOWN";
	case RRC_NR_CLASSES:		break;	/* sentinel */
	}
	return "?";
}

enum random_rescue_class classify_random_rescue(struct syscallrecord *rec,
						struct childdata *child,
						unsigned int cold_skip_pct_before)
{
	if (rec == NULL || child == NULL)
		return RRC_UNKNOWN;
	if (rec->nr >= MAX_NR_SYSCALL)
		return RRC_UNKNOWN;

	/* RRC_COLD_SKIP.  Heuristic picker would have rejected this nr at
	 * least half the time on the cold-skip retry path, so a RANDOM
	 * rescue that lands new edges on it is most plausibly recovering
	 * coverage the heuristic was filtering out.  The check runs against
	 * the same kcov_syscall_cold_skip_pct() the heuristic consults --
	 * but uses the caller's pre-kcov_collect snapshot, not a fresh
	 * read.  kcov_collect bumps last_edge_at[nr] on a new edge, which
	 * is exactly the case the rescue classifier fires on; a live read
	 * here would always see gap=0 and never return RRC_COLD_SKIP for
	 * the cold-syscall rescues this class exists to surface. */
	if (cold_skip_pct_before >= RRC_COLD_SKIP_PCT)
		return RRC_COLD_SKIP;

	/* RRC_CMP_DERIVED.  A learned cmp_hints constant went into one of
	 * this call's args -- credit_cmp_hint_injection() latches
	 * cmp_hint_injected_this_call, and generate_syscall_args() clears
	 * it for every call -- so it may have carried this RANDOM call past
	 * a kernel validation check the structured pickers were not aware
	 * of.  Hints in the syscall's pool say nothing about a call that
	 * drew none, and a blob CMPDICT splat does not set the latch. */
	if (child->cmp_hint_injected_this_call)
		return RRC_CMP_DERIVED;

	/* RRC_UNUSUAL_FD_PRODUCER / RRC_WRONG_TYPE_FD / RRC_PERSONA_GATED
	 * detection requires per-call fd-source tracking and persona
	 * attribution infrastructure that does not yet exist.  Rescues that
	 * land here fall through to UNKNOWN; the orchestrator's bias
	 * dispatch handles those classes for the future infrastructure to
	 * wire in without an enum reorder. */

	return RRC_UNKNOWN;
}
