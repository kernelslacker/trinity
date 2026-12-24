#pragma once

/* Shared by lib/grandchild*.c alone: the fork state and the
 * constants both sides of the fork answer to.  No bookkeeping
 * header, since its threads run contained. */

#include <stdbool.h>
#include <stdint.h>
#include <sys/resource.h>
#include <sys/types.h>

#include "grandchild.h"

/* Exit codes the child reads back; anything else is a bad exit.
 * Timed out is the grandchild's own hard deadline ending a join a
 * wedged thread would otherwise hang, classified with the kill. */
#define GC_EXIT_SETUP_FAILED	3
#define GC_EXIT_PROLOGUE_FAILED	4
#define GC_EXIT_TIMED_OUT	5

/* The report page's budget_ms before the child stamps it after the
 * fork, and the teardown the stamp already takes out of the time to
 * the kill.  A join may run half of that past the hard deadline. */
#define GC_BUDGET_UNSTAMPED	UINT32_MAX
#define GC_TEARDOWN_MS		100U
#define GC_JOIN_GRACE_MS	50ULL
#define GC_BUDGET_WAIT_MS	500ULL

/* The kernel's default timer slack (init_task's), which the op runs
 * at on both sides of the fork. */
#define GC_TIMER_SLACK_NS	50000UL

/* Report clamps, against the quotas: the largest counter a customer
 * can draw under its quota is the mm touchers' 2 x 1536 x 256 rounds,
 * under 800k, and direct calls add a monitor spinning on a
 * level-triggered fd for the burst to the quotas.  The touchers also
 * touch before the round's first drop, with no quota: that loop runs
 * until the drop, the mutator's finish or the burst deadline, so a
 * mutator that never drops could draw past the clamp, which then only
 * saturates the total.  A scribbled page can still lie inside them
 * (see clamp_report()); it cannot move a stats total by itself. */
#define GC_COUNTER_MAX		((uint64_t)1 << 21)
#define GC_DIRECT_MAX		((uint64_t)1 << 22)
#define GC_CAUSAL_BEFORE_MAX	((uint64_t)1024)	/* a prologue's causal events */

struct gc_fork_state {
	const struct race_customer_ops *customer;
	struct grandchild_report *report;
	struct grandchild_options opts;
	uint64_t seed;
	unsigned int cpu_offset;
	pid_t parent_pid;
	int parent_pidfd;
	bool close_range_excluded;
};

struct gc_saved_rlimits {
	struct rlimit saved[4];
	bool ok[4];
};

/* grandchild-containment.c */
int gc_body(struct gc_fork_state *st);
void gc_set_disposition(int signo, void (*handler)(int));
void gc_lift_for_fork(struct gc_saved_rlimits *saved);
void gc_restore_rlimits(const struct gc_saved_rlimits *saved);
