/*
 * The race_grandchild op: pick a customer, fork it contained, and
 * fold its clamped report into shm.  This is the shm side of the
 * fork; the customers under childops/race/ never see it.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "child.h"
#include "childop-outcome.h"
#include "grandchild.h"
#include "net.h"
#include "params.h"
#include "rnd.h"
#include "shm.h"
#include "stats.h"
#include "syscall-gate.h"
#include "utils.h"
#include "utils-macros.h"

/* 200 ms of bursts inside a 700 ms kill, inside the dispatcher's
 * alarm(1), with the reap grace the unreapable case needs.  One
 * total: the fork and the abandoned wait come out of the kill, and
 * the reap gets only what the total leaves it. */
#define RACE_BURST_MS	200U
#define RACE_KILL_MS	700U
#define RACE_REAP_MS	100U

/* Every report counter, to its stats scalar.  No counter maps to
 * the first field, so a zero offset is a counter left out. */
static const size_t counter_offsets[RC_NR_COUNTERS] = {
	[RC_MM_FAULTS] = offsetof(struct race_grandchild_stats, mm_faults),
	[RC_MM_COPY_EFAULT] = offsetof(struct race_grandchild_stats, mm_copy_efault),
	[RC_MM_MUTATIONS] = offsetof(struct race_grandchild_stats, mm_mutations),
	[RC_MM_TOUCHES] = offsetof(struct race_grandchild_stats, mm_touches),
	[RC_MM_COPIES] = offsetof(struct race_grandchild_stats, mm_copies),
	[RC_UFFD_FAULTS_SERVED] = offsetof(struct race_grandchild_stats, userfaultfd_faults_served),
	[RC_UFFD_EVENT_REMOVE] = offsetof(struct race_grandchild_stats, userfaultfd_event_remove),
	[RC_UFFD_EVENT_UNMAP] = offsetof(struct race_grandchild_stats, userfaultfd_event_unmap),
	[RC_UFFD_EVENT_REMAP] = offsetof(struct race_grandchild_stats, userfaultfd_event_remap),
	[RC_UFFD_MUTATIONS] = offsetof(struct race_grandchild_stats, userfaultfd_mutations),
	[RC_UFFD_TOUCHES] = offsetof(struct race_grandchild_stats, userfaultfd_touches),
	[RC_SECCOMP_NOTIFS] = offsetof(struct race_grandchild_stats, seccomp_notifs),
	[RC_SECCOMP_REWRITTEN] = offsetof(struct race_grandchild_stats, seccomp_rewritten),
	[RC_SECCOMP_ADDFD] = offsetof(struct race_grandchild_stats, seccomp_addfd),
	[RC_SECCOMP_CONTINUES] = offsetof(struct race_grandchild_stats, seccomp_continues),
	[RC_SECCOMP_INTERRUPTS] = offsetof(struct race_grandchild_stats, seccomp_interrupts),
	[RC_EPOLL_EVENTS] = offsetof(struct race_grandchild_stats, epoll_events),
	[RC_EPOLL_READ_WAKES] = offsetof(struct race_grandchild_stats, epoll_read_wakes),
	[RC_EPOLL_CTL] = offsetof(struct race_grandchild_stats, epoll_ctl),
	[RC_EPOLL_REUSED] = offsetof(struct race_grandchild_stats, epoll_reused),
	[RC_FUTEX_PI_CONTENDED] = offsetof(struct race_grandchild_stats, futex_pi_contended),
	[RC_FUTEX_EDEADLK] = offsetof(struct race_grandchild_stats, futex_edeadlk),
	[RC_FUTEX_OWNER_DIED] = offsetof(struct race_grandchild_stats, futex_owner_died),
	[RC_FUTEX_REQUEUED] = offsetof(struct race_grandchild_stats, futex_requeued),
	[RC_FUTEX_WAITV_WOKEN] = offsetof(struct race_grandchild_stats, futex_waitv_woken),
	[RC_FUTEX_OPS] = offsetof(struct race_grandchild_stats, futex_ops),
	[RC_LIFE_STOPS] = offsetof(struct race_grandchild_stats, lifecycle_stops),
	[RC_LIFE_KILLS_MID_STOP] = offsetof(struct race_grandchild_stats, lifecycle_kills_mid_stop),
	[RC_LIFE_PIDFD_GETFD] = offsetof(struct race_grandchild_stats, lifecycle_pidfd_getfd),
	[RC_LIFE_EXECS] = offsetof(struct race_grandchild_stats, lifecycle_execs),
	[RC_LIFE_CLONES] = offsetof(struct race_grandchild_stats, lifecycle_clones),
	[RC_LIFE_SEIZES] = offsetof(struct race_grandchild_stats, lifecycle_seizes),
	[RC_LIFE_EXEC_SKIPPED] = offsetof(struct race_grandchild_stats, lifecycle_exec_skipped),
};

static unsigned long *customer_runs(enum race_customer_id id)
{
	struct race_grandchild_stats *s = &shm->stats.race_grandchild;

	switch (id) {
	case RACE_CUSTOMER_MM:		return &s->mm_runs;
	case RACE_CUSTOMER_USERFAULTFD:	return &s->userfaultfd_runs;
	case RACE_CUSTOMER_SECCOMP:	return &s->seccomp_runs;
	case RACE_CUSTOMER_EPOLL:	return &s->epoll_runs;
	case RACE_CUSTOMER_FUTEX:	return &s->futex_runs;
	case RACE_CUSTOMER_LIFECYCLE:	return &s->lifecycle_runs;
	default:			return &s->runs;
	}
}

static void fold_result(struct grandchild_result *result)
{
	struct race_grandchild_stats *s = &shm->stats.race_grandchild;
	unsigned long *counter = &s->bad_exit;
	const struct {
		size_t offset;
		uint64_t n;
	} scalars[] = {
		{ offsetof(struct race_grandchild_stats, setup_ns),
		  result->fork_ns + result->report.containment_ns },
		{ offsetof(struct race_grandchild_stats, customer_ns),
		  result->report.customer_ns },
		{ offsetof(struct race_grandchild_stats, wall_ns),
		  result->wall_ns },
		{ offsetof(struct race_grandchild_stats, cpu_ns),
		  result->cpu_ns },
		{ offsetof(struct race_grandchild_stats, threads),
		  result->report.threads },
		{ offsetof(struct race_grandchild_stats, rounds),
		  result->report.rounds },
		{ offsetof(struct race_grandchild_stats, rounds_proved),
		  result->report.rounds_proved },
		{ offsetof(struct race_grandchild_stats, regions_unmapped),
		  result->report.regions_unmapped },
		{ offsetof(struct race_grandchild_stats, affinity_failed),
		  result->report.affinity_failed },
		{ offsetof(struct race_grandchild_stats, tracees_unreapable),
		  result->report.unreapable_tracees },
	};
	unsigned int i;

	switch (result->outcome) {
	case GRANDCHILD_CLEAN:		counter = &s->clean; break;
	case GRANDCHILD_SETUP_FAILED:	counter = &s->setup_failed; break;
	case GRANDCHILD_PROLOGUE_FAILED: counter = &s->prologue_failed; break;
	case GRANDCHILD_SIGNALLED:	counter = &s->signalled; break;
	case GRANDCHILD_BAD_EXIT:	counter = &s->bad_exit; break;
	case GRANDCHILD_TIMED_OUT:	counter = &s->timed_out; break;
	case GRANDCHILD_UNREAPABLE:	counter = &s->unreapable; break;
	case GRANDCHILD_FORK_FAILED:	counter = &s->fork_failed; break;
	case GRANDCHILD_CAP_DENIED:	counter = &s->cap_denied; break;
	case GRANDCHILD_DEBIT_DENIED:	counter = &s->debit_denied; break;
	case GRANDCHILD_ABANDONED:	counter = &s->abandoned_skipped; break;
	}
	__atomic_add_fetch(counter, 1, __ATOMIC_RELAXED);
	__atomic_store_n(&s->unreapable_debit, result->unreapable_debit,
			 __ATOMIC_RELAXED);
	for (i = 0; i < ARRAY_SIZE(scalars); i++) {
		if (scalars[i].n != 0)
			__atomic_add_fetch((unsigned long *)
					   ((char *)s + scalars[i].offset),
					   scalars[i].n, __ATOMIC_RELAXED);
	}
	for (i = 0; i < RC_NR_COUNTERS; i++) {
		if (counter_offsets[i] != 0 &&
		    result->report.counters[i] != 0)
			__atomic_add_fetch((unsigned long *)
					   ((char *)s + counter_offsets[i]),
					   result->report.counters[i],
					   __ATOMIC_RELAXED);
	}
}

/*
 * The share, chosen rather than measured: the picker stays uniform
 * among the enabled alt-ops and the in-flight cap is the regulator.
 * Post-promotion demand from a fleet of random children far exceeds
 * cap per 200 ms of runs, so most picks are denials -- counted,
 * cooled down without a slot scan, and still paying the dispatcher's
 * fd probe and taint read.  A weighted share would need the coverage
 * number no counter here can show; the cap at least bounds what runs.
 * That bound is tasks (four threads and a tracee per grandchild, one
 * per eight CPUs and a quarter of the fleet) and the debit, not
 * memory: simultaneous forks of a ~2 GB child take their page-table
 * peak before any unmap, toward the cgroup's memory.high, and
 * setup_ns is all that records it.  That residual is accepted until
 * a run measures it.
 */
bool race_grandchild(struct childdata *child)
{
	struct race_grandchild_stats *s = &shm->stats.race_grandchild;
	const struct race_customer_ops *customer;
	struct grandchild_result result;
	const enum child_op_type op = child->op_type;
	const bool valid_op = (int)op >= 0 && op < NR_CHILD_OP_TYPES;
	/* A dedicated alt-op slot, its number validated against the
	 * fleet before it is believed: only one of those may sleep a
	 * refusal out, a random child never may. */
	const bool dedicated = child->num < alt_op_children &&
		child->num < max_children;
	struct grandchild_options opts = {
		.burst_ms = RACE_BURST_MS,
		.kill_ms = RACE_KILL_MS,
		.reap_ms = RACE_REAP_MS,
		.claim_cap = true,
		.pace_denial = dedicated,
	};
	enum race_customer_id forced =
		__atomic_load_n(&race_customer, __ATOMIC_RELAXED);
	unsigned int i;

	__atomic_add_fetch(&s->runs, 1, __ATOMIC_RELAXED);
	customer = forced > RACE_CUSTOMER_RANDOM && forced < NR_RACE_CUSTOMERS
		? race_customers[forced - 1]
		: race_customers[rnd_modulo_u32(nr_race_customers)];

	/* A filter of the child's own is inherited across fork and
	 * cannot be removed, so its grandchild would be measuring the
	 * filter.  An incomplete image table could unmap a libc .bss.
	 * Raw numbers are checked against -x here, since inside the
	 * tables that answer are unmapped.  Each is an instant
	 * refusal: no judged run, and a dedicated slot sleeps it out
	 * rather than spinning a window of them. */
	if (seccomp_own_filter || !image_segments_complete()) {
		__atomic_add_fetch(seccomp_own_filter ? &s->seccomp_skipped
						      : &s->image_incomplete,
				   1, __ATOMIC_RELAXED);
		if (dedicated)
			race_sleep_ms(GRANDCHILD_DENIAL_PACE_MS);
		return true;
	}
	for (i = 0; i < customer->nr_raw_syscalls; i++) {
		if (syscall_nr_is_excluded(customer->raw_syscalls[i])) {
			__atomic_add_fetch(&s->excluded_skipped, 1,
					   __ATOMIC_RELAXED);
			if (dedicated)
				race_sleep_ms(GRANDCHILD_DENIAL_PACE_MS);
			return true;
		}
	}

	(void)grandchild_run(child, customer, rnd_u64(), &opts, &result);
	/* A report page that would not map is instant and unjudged,
	 * the one refusal the harness does not pace itself. */
	if (dedicated && result.pid <= 0 &&
	    result.outcome == GRANDCHILD_SETUP_FAILED)
		race_sleep_ms(GRANDCHILD_DENIAL_PACE_MS);
	fold_result(&result);
	if (result.pid > 0)
		__atomic_add_fetch(customer_runs(customer->id), 1,
				   __ATOMIC_RELAXED);

	if (valid_op) {
		/* The counter judge's clock is a fork attempted past
		 * every instant refusal: a pid, or the fork failure
		 * itself.  The cap, the debit, an abandoned slot and
		 * the refusals above judge nothing, and neither does
		 * a report page that would not map.  The data path is
		 * causal counters that moved in a round proved at
		 * both edges, never the prologue's.  A prologue that
		 * fails and a fork that fails are bad exits with the
		 * signals and the kills, so a customer broken every
		 * run cannot promote on the others. */
		if (result.pid > 0 ||
		    result.outcome == GRANDCHILD_FORK_FAILED)
			__atomic_add_fetch(&shm->stats.childop.judged_runs[op],
					   1, __ATOMIC_RELAXED);
		if (result.report.ready)
			__atomic_add_fetch(
				&shm->stats.childop.setup_accepted[op], 1,
				__ATOMIC_RELAXED);
		if (result.causal_moved)
			__atomic_add_fetch(&shm->stats.childop.data_path[op],
					   1, __ATOMIC_RELAXED);
		if (result.outcome == GRANDCHILD_FORK_FAILED ||
		    result.outcome == GRANDCHILD_PROLOGUE_FAILED ||
		    result.outcome == GRANDCHILD_SIGNALLED ||
		    result.outcome == GRANDCHILD_BAD_EXIT ||
		    result.outcome == GRANDCHILD_TIMED_OUT ||
		    result.outcome == GRANDCHILD_UNREAPABLE)
			__atomic_add_fetch(&shm->stats.childop.bad_exits[op],
					   1, __ATOMIC_RELAXED);
		childop_direct_syscalls_add(op, result.report.direct_calls);
	}
	/* Every outcome is the op working, including a grandchild the
	 * kernel wedged: false would exit the child loop. */
	return true;
}
