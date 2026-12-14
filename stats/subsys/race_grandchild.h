#ifndef _TRINITY_STATS_SUBSYS_RACE_GRANDCHILD_H
#define _TRINITY_STATS_SUBSYS_RACE_GRANDCHILD_H

/*
 * race_grandchild accounting.  Terminal outcomes are mutually
 * exclusive, so a timeout kill is timed_out and never signalled.
 * setup_ns is the fork plus containment, customer_ns the customer's
 * setup and prologue, and the per-customer scalars are the report
 * page's counters clamped by the child before they are believed:
 * causal events another thread had to produce, then activity.
 * unreapable_debit is a gauge, the shm debit as the last run left
 * it, and tracees_unreapable the tracee half of what incurred it.
 */
struct race_grandchild_stats {
	unsigned long runs;
	unsigned long cap_denied;
	unsigned long debit_denied;
	unsigned long seccomp_skipped;
	unsigned long abandoned_skipped;
	unsigned long excluded_skipped;
	unsigned long image_incomplete;
	unsigned long fork_failed;
	unsigned long setup_failed;
	unsigned long prologue_failed;
	unsigned long clean;
	unsigned long signalled;
	unsigned long bad_exit;
	unsigned long timed_out;
	unsigned long unreapable;
	unsigned long tracees_unreapable;
	unsigned long unreapable_debit;
	unsigned long affinity_failed;
	unsigned long setup_ns;
	unsigned long customer_ns;
	unsigned long wall_ns;
	unsigned long cpu_ns;
	unsigned long threads;
	unsigned long rounds;
	unsigned long rounds_proved;
	unsigned long regions_unmapped;
	unsigned long mm_runs;
	unsigned long mm_faults;
	unsigned long mm_copy_efault;
	unsigned long mm_mutations;
	unsigned long mm_touches;
	unsigned long mm_copies;
	unsigned long userfaultfd_runs;
	unsigned long userfaultfd_faults_served;
	unsigned long userfaultfd_event_remove;
	unsigned long userfaultfd_event_unmap;
	unsigned long userfaultfd_event_remap;
	unsigned long userfaultfd_mutations;
	unsigned long userfaultfd_touches;
	unsigned long seccomp_runs;
	unsigned long seccomp_notifs;
	unsigned long seccomp_rewritten;
	unsigned long seccomp_addfd;
	unsigned long seccomp_continues;
	unsigned long seccomp_interrupts;
	unsigned long epoll_runs;
	unsigned long epoll_events;
	unsigned long epoll_read_wakes;
	unsigned long epoll_ctl;
	unsigned long epoll_reused;
	unsigned long futex_runs;
	unsigned long futex_pi_contended;
	unsigned long futex_edeadlk;
	unsigned long futex_owner_died;
	unsigned long futex_requeued;
	unsigned long futex_waitv_woken;
	unsigned long futex_ops;
	unsigned long lifecycle_runs;
	unsigned long lifecycle_stops;
	unsigned long lifecycle_kills_mid_stop;
	unsigned long lifecycle_execs;
	unsigned long lifecycle_clones;
	unsigned long lifecycle_seizes;
	unsigned long lifecycle_pidfd_getfd;
	unsigned long lifecycle_exec_skipped;
};

#endif /* _TRINITY_STATS_SUBSYS_RACE_GRANDCHILD_H */
