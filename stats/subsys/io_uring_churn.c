#include <stddef.h>
#include "stats-internal.h"

static const struct stat_field io_uring_churn_fields[] = {
	STAT_FIELD_SUB(io_uring_churn, runs),
	STAT_FIELD_SUB(io_uring_churn, setup_failed),
	STAT_FIELD_SUB(io_uring_churn, latched),
	STAT_FIELD_SUB(io_uring_churn, shape_rejected),
	STAT_FIELD_SUB(io_uring_churn, rings),
	STAT_FIELD_SUB(io_uring_churn, batches),
	STAT_FIELD_SUB(io_uring_churn, sqes_published),
	STAT_FIELD_SUB(io_uring_churn, sqes_submitted),
	STAT_FIELD_SUB(io_uring_churn, sqes_dropped),
	STAT_FIELD_SUB(io_uring_churn, cqes),
	STAT_FIELD_SUB(io_uring_churn, cqe_negative),
	STAT_FIELD_SUB(io_uring_churn, cancels),
	STAT_FIELD_SUB(io_uring_churn, cancels_live),
	STAT_FIELD_SUB(io_uring_churn, live_at_close),
	STAT_FIELD_SUB(io_uring_churn, unreaped_at_close),
	STAT_FIELD_SUB(io_uring_churn, sq_unconsumed_at_close),
	STAT_FIELD_SUB(io_uring_churn, overflow),
	STAT_FIELD_SUB(io_uring_churn, cq_dropped),
	STAT_FIELD_SUB(io_uring_churn, anomalies),
	STAT_FIELD_SUB(io_uring_churn, buffers_returned),
	STAT_FIELD_SUB(io_uring_churn, fds_adopted),
	STAT_FIELD_SUB(io_uring_churn, fds_uncontained),
	STAT_FIELD_SUB(io_uring_churn, installers_unresolved),
	STAT_FIELD_SUB(io_uring_churn, closers_unresolved),
	STAT_FIELD_SUB(io_uring_churn, children_recycled),
	STAT_FIELD_SUB(io_uring_churn, register_calls),
	STAT_FIELD_SUB(io_uring_churn, register_calls_failed),
	STAT_FIELD_SUB(io_uring_churn, teardown_skipped),
	STAT_FIELD_SUB(io_uring_churn, msg_ring_ok),
	STAT_FIELD_SUB(io_uring_churn, patterns_checked),
	STAT_FIELD_SUB(io_uring_churn, cqe_oracles_checked),
	STAT_FIELD_SUB(io_uring_churn, helpers_forked),
	STAT_FIELD_SUB(io_uring_churn, helpers_reaped),
	STAT_FIELD_SUB(io_uring_churn, helpers_unreaped),
};

const struct stat_category io_uring_churn_category =
	STAT_CATEGORY("io_uring_churn", io_uring_churn_fields);

/* JSON only: the text renderer shows an array's first element alone,
 * which for an opcode table reads as a total it is not. */
static const struct stat_field io_uring_churn_array_fields[] = {
	{ .name = "runs_by_scenario", .n_elems = IOU_NR_SCENARIOS,
	  .offset = offsetof(struct stats_s, io_uring_churn.runs_by_scenario) },
	{ .name = "rings_by_shape", .n_elems = IOU_NR_SHAPES,
	  .offset = offsetof(struct stats_s, io_uring_churn.rings_by_shape) },
	{ .name = "teardowns", .n_elems = IOU_NR_TEARDOWNS,
	  .offset = offsetof(struct stats_s, io_uring_churn.teardowns) },
	{ .name = "opcode_submitted", .n_elems = TRINITY_IORING_OP_NR,
	  .offset = offsetof(struct stats_s, io_uring_churn.opcode_submitted) },
	{ .name = "opcode_negative", .n_elems = TRINITY_IORING_OP_NR,
	  .offset = offsetof(struct stats_s, io_uring_churn.opcode_negative) },
};

const struct stat_category io_uring_churn_arrays_category =
	STAT_CATEGORY("io_uring_churn_arrays", io_uring_churn_array_fields);
