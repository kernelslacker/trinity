#ifndef _TRINITY_STATS_SUBSYS_IO_URING_CHURN_H
#define _TRINITY_STATS_SUBSYS_IO_URING_CHURN_H

#include "io-uring-churn-policy.h"

/* io_uring_churn childop counters.  The op is judged by these and
 * wall_ns, not edges: a warm bitmap and a local bracket that misses
 * io-wq and SQPOLL price its coverage far below its work.  Published
 * is the SQ tail moving, submitted the kernel's head passing the
 * entry; the WAITID helper's private ring is in neither. */
struct io_uring_churn_stats {
	unsigned long runs;
	unsigned long setup_failed;	/* no ring, or no objects to drive */
	unsigned long latched;		/* runs a child's -ENOSYS/-EPERM or -x latch refused */
	unsigned long shape_rejected;	/* curated shape refused, vanilla taken */
	unsigned long rings;
	unsigned long batches;		/* batches published or entered */
	unsigned long sqes_published;	/* SQ entries offered, a 128-byte SQE two */
	unsigned long sqes_submitted;	/* entries the kernel consumed */
	unsigned long sqes_dropped;	/* SQ_REWIND tails it never took */
	unsigned long cqes;
	unsigned long cqe_negative;	/* main CQEs below zero, -ETIME and
					 * cancellations included */
	unsigned long cancels;		/* consumed ASYNC_CANCELs, sync cancels */
	unsigned long cancels_live;	/* cancels that found live work */
	unsigned long live_at_close;	/* ledger-live requests: in flight,
					 * unreaped, listed or unconsumed */
	unsigned long unreaped_at_close; /* CQEs walked in the rings at close */
	unsigned long sq_unconsumed_at_close; /* published entries still in an SQ */
	unsigned long overflow;		/* rings that listed a CQ overflow */
	unsigned long cq_dropped;	/* CQEs the kernel dropped outright */
	unsigned long anomalies;	/* unknown/duplicate cookie, buffer, payload */
	unsigned long buffers_returned;
	unsigned long fds_adopted;
	unsigned long fds_uncontained;	/* adopted fds past the cap */
	unsigned long installers_unresolved;
	unsigned long closers_unresolved;
	unsigned long children_recycled; /* containment by exit, see the op */
	unsigned long register_calls;	/* io_uring_register, unregisters,
					 * probe, enable and sync-cancel too */
	unsigned long register_calls_failed;
	unsigned long teardown_skipped;	/* the arm could not be built or seen */
	unsigned long msg_ring_ok;
	unsigned long patterns_checked;
	unsigned long cqe_oracles_checked; /* NOP inject-result, CQE32 extras */
	unsigned long helpers_forked;
	unsigned long helpers_reaped;
	unsigned long helpers_unreaped;	/* SIGKILL did not reap in the grace */
	/* Indexed by enum iou_scenario / iou_shape / iou_teardown and by
	 * opcode, in include/io-uring-churn-policy.h order.  A teardown
	 * counts only an arm that was built and, for overflow, seen. */
	unsigned long runs_by_scenario[IOU_NR_SCENARIOS];
	unsigned long rings_by_shape[IOU_NR_SHAPES];
	unsigned long teardowns[IOU_NR_TEARDOWNS];
	unsigned long opcode_submitted[TRINITY_IORING_OP_NR];
	unsigned long opcode_negative[TRINITY_IORING_OP_NR];
};

#endif /* _TRINITY_STATS_SUBSYS_IO_URING_CHURN_H */
