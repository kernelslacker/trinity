/*
 * Self-check for io_uring_churn's policy and transport on fabricated
 * rings: shapes, reachability and budgets, mixed strides at a wrap,
 * the fd epochs, the requests that keep the regions mapped at teardown,
 * and a head and CQEs this test moves itself.  No ring is made here and
 * no io_uring syscall is issued.
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "debug.h"
#include "io-uring-churn-internal.h"
#include "shm.h"

static void check_shapes(void)
{
	unsigned int scenario, draw, sqpoll = 0, draws = 0;

	for (scenario = 0; scenario < IOU_NR_SCENARIOS; scenario++)
		for (draw = 0; draw < 512; draw++) {
			struct iou_plan plan;

			iou_plan_make(&plan, scenario, draw * 2654435761U,
				      draw * 40503U + 7, draw);
			if (!iou_setup_sane(plan.setup_flags, plan.entries,
					    plan.cq_entries))
				BUG("io_uring_churn: a curated shape the kernel refuses");
			if (!iou_shape_fits(scenario, plan.shape) ||
			    !iou_teardown_fits(scenario, plan.shape,
					       plan.teardown, plan.entries,
				       plan.cq_entries))
				BUG("io_uring_churn: a plan that does not fit itself");
			if (plan.entries != 8 && plan.entries != 16 &&
			    plan.entries != 32)
				BUG("io_uring_churn: entries past the caps");
			sqpoll += plan.shape == IOU_SHAPE_SQPOLL;
			draws++;
		}
	if (!sqpoll || sqpoll * 20 > draws)
		BUG("io_uring_churn: SQPOLL is absent or no longer rare");

	/* io_uring_sanitise_params(), one refusal at a time. */
	if (iou_setup_sane(IORING_SETUP_SQ_REWIND | IORING_SETUP_NO_SQARRAY |
			   IORING_SETUP_SQPOLL, 16, 0) ||
	    iou_setup_sane(IORING_SETUP_SQ_REWIND, 16, 0) ||
	    iou_setup_sane(IORING_SETUP_DEFER_TASKRUN, 16, 0) ||
	    iou_setup_sane(IORING_SETUP_TASKRUN_FLAG, 16, 0) ||
	    iou_setup_sane(IORING_SETUP_SQPOLL | IORING_SETUP_COOP_TASKRUN,
			   16, 0) ||
	    iou_setup_sane(IORING_SETUP_CQE32 | IORING_SETUP_CQE_MIXED,
			   16, 0) ||
	    iou_setup_sane(IORING_SETUP_SQE128 | IORING_SETUP_SQE_MIXED,
			   16, 0) ||
	    iou_setup_sane(IORING_SETUP_HYBRID_IOPOLL, 16, 0) ||
	    iou_setup_sane(IORING_SETUP_CQSIZE, 32, 16) ||
	    iou_setup_sane(1U << 30, 16, 0) || iou_setup_sane(0, 0, 0))
		BUG("io_uring_churn: sanitise takes what the kernel refuses");
	if (iou_shape_fits(IOU_SCEN_FS, IOU_SHAPE_IOPOLL) ||
	    iou_shape_fits(IOU_SCEN_NET, IOU_SHAPE_R_DISABLED) ||
	    iou_shape_fits(IOU_SCEN_REG, IOU_SHAPE_SQPOLL) ||
	    iou_teardown_fits(IOU_SCEN_CORE, IOU_SHAPE_VANILLA,
			      IOU_TEAR_NEVER_ENABLED, 16, 32) ||
	    iou_teardown_fits(IOU_SCEN_CORE, IOU_SHAPE_VANILLA,
			      IOU_TEAR_SQPOLL_TAIL, 16, 32) ||
	    iou_teardown_fits(IOU_SCEN_ODD, IOU_SHAPE_IOPOLL,
			      IOU_TEAR_CANCEL_ALL, 8, 16) ||
	    iou_teardown_fits(IOU_SCEN_ODD, IOU_SHAPE_IOPOLL,
			      IOU_TEAR_CLOSE_PARKED, 8, 16) ||
	    iou_teardown_fits(IOU_SCEN_FS, IOU_SHAPE_CQSIZE,
			      IOU_TEAR_OVERFLOW, 32, 128))
		BUG("io_uring_churn: a shape fits a scenario it cannot drive");
	if (iou_op_iopoll(IORING_OP_ASYNC_CANCEL) ||
	    iou_op_iopoll(IORING_OP_POLL_ADD) ||
	    !iou_op_iopoll(IORING_OP_READ_FIXED) ||
	    !iou_op_iopoll(IORING_OP_MSG_RING) ||
	    !iou_op_iopoll(IORING_OP_NOP128))
		BUG("io_uring_churn: the iopoll opcode list drifted");
}

static void check_strides(void)
{
	/* A mixed CQ at its wrap: plain, the skip gap a 32-byte CQE
	 * leaves, that CQE, then plain again. */
	static const uint32_t flags[] = {
		IORING_CQE_F_32, 0, 0, 0, 0, 0, 0, IORING_CQE_F_SKIP,
	};
	uint32_t mixed = IORING_SETUP_SQE_MIXED | IORING_SETUP_CQE_MIXED;
	uint32_t head = 6, tail = 12;
	unsigned int cqes = 0;
	bool filler;

	while (head < tail) {
		unsigned int step = iou_cqe_step(mixed, 8, head, tail,
						 flags[head & 7]);

		if (!step)
			BUG("io_uring_churn: a mixed walk the kernel posted refuses");
		cqes += !(flags[head & 7] & IORING_CQE_F_SKIP);
		head += step;
	}
	if (head != tail || cqes != 4)
		BUG("io_uring_churn: mixed walk landed elsewhere");
	if (iou_cqe_step(mixed, 8, 7, 9, IORING_CQE_F_32) ||
	    iou_cqe_step(mixed, 8, 6, 7, IORING_CQE_F_32) ||
	    iou_cqe_step(mixed, 8, 6, 6, 0))
		BUG("io_uring_churn: a CQE past the ring or the tail walks");
	if (iou_cqe_step(IORING_SETUP_CQE32, 8, 7, 8, IORING_CQE_F_32) != 1 ||
	    iou_cqe_bytes(IORING_SETUP_CQE32) != 32 ||
	    iou_cqe_bytes(mixed) != 16 ||
	    iou_sqe_bytes(IORING_SETUP_SQE128) != 128 ||
	    iou_sqe_bytes(mixed) != 64)
		BUG("io_uring_churn: a stride drifted");

	if (iou_sqe_place(mixed, 8, 15, IORING_OP_NOP128, &filler) != 3 ||
	    !filler ||
	    iou_sqe_place(mixed, 8, 14, IORING_OP_URING_CMD128,
			  &filler) != 2 || filler ||
	    iou_sqe_place(mixed, 8, 15, IORING_OP_NOP, &filler) != 1 ||
	    iou_sqe_place(IORING_SETUP_SQE128, 8, 15, IORING_OP_NOP128,
			  &filler) != 1)
		BUG("io_uring_churn: a 128-byte SQE starts in the last entry");
}

static void check_cookies(void)
{
	struct iou_cookie cookie;
	uint64_t data = iou_cookie_make(IOU_COOKIE_NOTIF, 1, 191, 0xbeef);

	if (!iou_cookie_decode(data, &cookie) ||
	    cookie.class != IOU_COOKIE_NOTIF || cookie.ring != 1 ||
	    cookie.slot != 191 || cookie.generation != 0xbeef)
		BUG("io_uring_churn: a cookie does not survive its ring");
	if (iou_cookie_decode(0, &cookie) ||
	    iou_cookie_decode(data ^ (1ULL << 48), &cookie) ||
	    iou_cookie_decode(iou_cookie_make(IOU_COOKIE_REQ, 2, 0, 1),
			      &cookie) ||
	    iou_cookie_decode(iou_cookie_make(IOU_COOKIE_REQ, 0,
					      IOU_MAX_SLOTS, 1), &cookie))
		BUG("io_uring_churn: a foreign cookie decodes");
}

static void check_epochs(void)
{
	struct iou_ledger ledger;
	int accept, close_nr, zc, aux, skip;

	iou_ledger_init(&ledger);
	if (iou_ledger_add(&ledger, IORING_OP_OPENAT, IOU_FD_INSTALLER,
			   true, false) >= 0 ||
	    iou_ledger_add(&ledger, IORING_OP_OPENAT, IOU_FD_INSTALLER,
			   false, true) >= 0)
		BUG("io_uring_churn: an installer joins a lossy batch");
	accept = iou_ledger_add(&ledger, IORING_OP_ACCEPT, IOU_FD_INSTALLER,
				false, false);
	if (accept < 0 ||
	    iou_ledger_add(&ledger, IORING_OP_CLOSE, IOU_FD_CLOSER,
			   false, false) >= 0)
		BUG("io_uring_churn: a closer stands beside an installer");
	/* A multishot accept installing fds is still the installer. */
	if (iou_ledger_cqe(&ledger, accept, IOU_COOKIE_REQ,
			   IORING_CQE_F_MORE) != IOU_CQE_OK_MORE ||
	    ledger.installers != 1 ||
	    iou_ledger_add(&ledger, IORING_OP_CLOSE, IOU_FD_CLOSER,
			   false, false) >= 0)
		BUG("io_uring_churn: a multishot CQE ended the epoch");
	if (iou_ledger_cqe(&ledger, accept, IOU_COOKIE_REQ, 0) !=
	    IOU_CQE_OK_FINAL || ledger.installers ||
	    iou_ledger_cqe(&ledger, accept, IOU_COOKIE_REQ, 0) !=
	    IOU_CQE_DUPLICATE)
		BUG("io_uring_churn: a final CQE is not final once");
	close_nr = iou_ledger_add(&ledger, IORING_OP_CLOSE, IOU_FD_CLOSER,
				  false, false);
	if (close_nr < 0 ||
	    iou_ledger_add(&ledger, IORING_OP_PIPE, IOU_FD_INSTALLER,
			   false, false) >= 0)
		BUG("io_uring_churn: an installer stands beside a closer");
	/* SQ_REWIND never took it, so it posts nothing and holds no epoch. */
	iou_ledger_drop(&ledger, close_nr);
	if (ledger.closers ||
	    iou_ledger_cqe(&ledger, close_nr, IOU_COOKIE_REQ, 0) !=
	    IOU_CQE_DUPLICATE)
		BUG("io_uring_churn: a dropped request still holds its epoch");

	skip = iou_ledger_add(&ledger, IORING_OP_NOP, IOU_FD_NONE, true,
			      true);
	aux = iou_ledger_add_aux(&ledger);
	if (skip < 0 || aux < 0 || iou_ledger_live(&ledger))
		BUG("io_uring_churn: a skip or an aux CQE is waited for");
	if (iou_ledger_cqe(&ledger, aux, IOU_COOKIE_MSG, 0) !=
	    IOU_CQE_OK_FINAL ||
	    iou_ledger_cqe(&ledger, aux, IOU_COOKIE_MSG, 0) !=
	    IOU_CQE_DUPLICATE ||
	    iou_ledger_cqe(&ledger, ledger.nr + 3, IOU_COOKIE_REQ, 0) !=
	    IOU_CQE_UNKNOWN)
		BUG("io_uring_churn: an aux or unknown CQE reads as a request");

	/* SEND_ZC, notification last and first. */
	zc = iou_ledger_add(&ledger, IORING_OP_SEND_ZC, IOU_FD_NONE, false,
			    false);
	if (iou_ledger_cqe(&ledger, zc, IOU_COOKIE_REQ, IORING_CQE_F_MORE) !=
	    IOU_CQE_OK_MORE || !iou_ledger_live(&ledger) ||
	    iou_ledger_cqe(&ledger, zc, IOU_COOKIE_REQ, IORING_CQE_F_MORE) !=
	    IOU_CQE_DUPLICATE ||
	    iou_ledger_cqe(&ledger, zc, IOU_COOKIE_NOTIF,
			   IORING_CQE_F_NOTIF) != IOU_CQE_OK_NOTIF ||
	    iou_ledger_live(&ledger))
		BUG("io_uring_churn: a ZC buffer freed before its notification");
	zc = iou_ledger_add(&ledger, IORING_OP_SENDMSG_ZC, IOU_FD_NONE,
			    false, false);
	if (iou_ledger_cqe(&ledger, zc, IOU_COOKIE_NOTIF,
			   IORING_CQE_F_NOTIF) != IOU_CQE_OK_NOTIF ||
	    !iou_ledger_live(&ledger) ||
	    iou_ledger_cqe(&ledger, zc, IOU_COOKIE_REQ, IORING_CQE_F_MORE) !=
	    IOU_CQE_OK_FINAL)
		BUG("io_uring_churn: a ZC notification cannot land first");
	zc = iou_ledger_add(&ledger, IORING_OP_SEND_ZC, IOU_FD_NONE, false,
			    false);
	if (iou_ledger_cqe(&ledger, zc, IOU_COOKIE_REQ, 0) !=
	    IOU_CQE_OK_FINAL)
		BUG("io_uring_churn: a ZC prep failure waits for a notification");
	zc = iou_ledger_add(&ledger, IORING_OP_NOP, IOU_FD_NONE, false, false);
	if (iou_ledger_cqe(&ledger, zc, IOU_COOKIE_NOTIF, 0) !=
	    IOU_CQE_UNKNOWN)
		BUG("io_uring_churn: a notification for a NOP reads true");
}

/* A request still live after the last reconcile may run after the
 * rings' close, so one that may write user memory keeps the arena and
 * the other regions mapped; the POLL, TIMEOUT and NOP the parking
 * teardown arms leave by design do not, nor LINKED's WRITE, which only
 * reads its buffer, nor an aux slot, nor a writer that completed.  An
 * opcode the policy does not know may write. */
static void check_late_writers(void)
{
	static const unsigned int writers[] = {
		IORING_OP_READ, IORING_OP_READ_FIXED, IORING_OP_RECVMSG,
		IORING_OP_STATX, IORING_OP_MADVISE, IORING_OP_WAITID,
		IORING_OP_FILES_UPDATE, IORING_OP_URING_CMD, 0xfe,
	};
	struct iou_ledger ledger;
	unsigned int i;
	int slot;

	iou_ledger_init(&ledger);
	if (iou_ledger_add(&ledger, IORING_OP_POLL_ADD, IOU_FD_NONE, false,
			   false) < 0 ||
	    iou_ledger_add(&ledger, IORING_OP_TIMEOUT, IOU_FD_NONE, false,
			   false) < 0 ||
	    iou_ledger_add(&ledger, IORING_OP_NOP, IOU_FD_NONE, false,
			   false) < 0 ||
	    iou_ledger_add(&ledger, IORING_OP_WRITE, IOU_FD_NONE, false,
			   false) < 0 ||
	    iou_ledger_add_aux(&ledger) < 0)
		BUG("io_uring_churn: the ledger refused a parked request");
	if (iou_ledger_writer_live(&ledger))
		BUG("io_uring_churn: a parked request that writes no user memory kept the regions");
	for (i = 0; i < sizeof(writers) / sizeof(writers[0]); i++) {
		slot = iou_ledger_add(&ledger, writers[i], IOU_FD_NONE, false,
				      false);
		if (slot < 0 || !iou_ledger_writer_live(&ledger)) {
			fprintf(stderr, "io_uring_churn: opcode %u\n",
				writers[i]);
			BUG("io_uring_churn: a live request that may write user memory let the regions go");
		}
		if (iou_ledger_cqe(&ledger, slot, IOU_COOKIE_REQ, 0) !=
		    IOU_CQE_OK_FINAL || iou_ledger_writer_live(&ledger))
			BUG("io_uring_churn: a writer that completed kept the regions");
	}
}

static void check_buffers(void)
{
	struct iou_buf_group group;

	memset(&group, 0, sizeof(group));
	if (iou_buf_returned(&group, 0) || iou_buf_replenish(&group, 0) ||
	    !iou_buf_provide(&group, 0) || iou_buf_provide(&group, 0) ||
	    iou_buf_provide(&group, IOU_MAX_BIDS))
		BUG("io_uring_churn: a buffer nobody issued moves");
	if (!iou_buf_returned(&group, 0) || iou_buf_returned(&group, 0) ||
	    !iou_buf_replenish(&group, 0) || iou_buf_replenish(&group, 0))
		BUG("io_uring_churn: a buffer returns or replenishes twice");
	group.dead = true;
	if (!iou_buf_returned(&group, 0) || iou_buf_replenish(&group, 0) ||
	    iou_buf_provide(&group, 1))
		BUG("io_uring_churn: a removed group takes buffers back");
}

/* Every shape, teardown and size a draw can reach, and no overflow
 * the caps cannot pay for: compatibility is judged over the picks
 * themselves, not the predicate that made them. */
static void check_plan_budget(const struct iou_plan *plan)
{
	unsigned int batches, sqes, need, need_batches;

	if (plan->cq_entries == 128 &&
	    plan->teardown == IOU_TEAR_OVERFLOW)
		BUG("io_uring_churn: a CQ128 overflow fits");
	if (plan->shape == IOU_SHAPE_IOPOLL &&
	    plan->teardown != IOU_TEAR_DRAIN &&
	    plan->teardown != IOU_TEAR_OVERFLOW)
		BUG("io_uring_churn: IOPOLL parks what it has not got");
	iou_drive_budgets(plan, &batches, &sqes);
	if (plan->teardown == IOU_TEAR_OVERFLOW &&
	    (!iou_overflow_need(plan->entries, plan->cq_entries, &need,
				&need_batches) ||
	     batches + need_batches > IOU_MAX_BATCHES ||
	     sqes + need > IOU_MAX_SQES || batches < 2))
		BUG("io_uring_churn: overflow past its reserve");
}

static void check_reachability(void)
{
	static const uint32_t sizes[] = { 0, 1, 2, 256, 257, 258 };
	bool shapes[IOU_NR_SHAPES] = { 0 };
	bool teardowns[IOU_NR_TEARDOWNS] = { 0 };
	bool entries[33] = { 0 }, cq_same = false, cq_deep = false;
	unsigned int scenario, shape, tear, size, i;

	for (scenario = 0; scenario < IOU_NR_SCENARIOS; scenario++)
		for (shape = 0; shape < 128; shape++)
			for (tear = 0; tear < 96; tear++)
				for (size = 0; size < 6; size++) {
					struct iou_plan plan;

					iou_plan_make(&plan, scenario, shape,
						      tear, sizes[size]);
					shapes[plan.shape] = true;
					teardowns[plan.teardown] = true;
					entries[plan.entries] = true;
					if (plan.shape == IOU_SHAPE_CQSIZE) {
						cq_same |= plan.cq_entries ==
							   plan.entries;
						cq_deep |= plan.cq_entries ==
							   plan.entries * 4;
					}
					check_plan_budget(&plan);
				}
	for (i = 0; i < IOU_NR_SHAPES; i++)
		if (!shapes[i])
			BUG("io_uring_churn: a shape no draw reaches");
	for (i = 0; i < IOU_NR_TEARDOWNS; i++)
		if (!teardowns[i])
			BUG("io_uring_churn: a teardown no draw reaches");
	if (!entries[8] || !entries[16] || !entries[32] || !cq_same ||
	    !cq_deep)
		BUG("io_uring_churn: a size or CQ depth no draw reaches");

	{
		unsigned int sqes, batches;
		static const unsigned int ends[] = { 1, 3, 4 };

		if (!iou_overflow_need(32, 64, &sqes, &batches) ||
		    sqes != 65 || batches != 3 ||
		    !iou_overflow_need(8, 32, &sqes, &batches) ||
		    sqes != 33 || batches != 5 ||
		    !iou_overflow_need(8, 8, &sqes, &batches) ||
		    sqes != 9 || batches != 2 ||
		    iou_overflow_need(32, 128, &sqes, &batches) ||
		    iou_overflow_need(0, 16, &sqes, &batches))
			BUG("io_uring_churn: the overflow arithmetic drifted");
		if (iou_entries_accepted(ends, 3, 0) ||
		    iou_entries_accepted(ends, 3, 2) != 1 ||
		    iou_entries_accepted(ends, 3, 3) != 2 ||
		    iou_entries_accepted(ends, 3, 99) != 3)
			BUG("io_uring_churn: a rewind tail counts as taken");
	}
}

/* A mixed SQ8 batch sized as odd_general() sizes it: a poll, big and
 * plain NOPs, and the cancel whose entry was reserved, at every
 * starting tail. */
static void check_mixed_room(void)
{
	uint32_t mixed = IORING_SETUP_SQE_MIXED | IORING_SETUP_CQE_MIXED;
	unsigned int start;

	for (start = 0; start < 8; start++) {
		uint32_t tail = start + 1;	/* the poll */
		unsigned int used = 1, i, nops = 0;
		bool filler;

		for (i = 0; i < 8; i++) {
			bool big = i % 3 == 0;
			unsigned int op = big ? IORING_OP_NOP128 :
						IORING_OP_NOP;
			unsigned int needed;

			if (!iou_batch_has_room(mixed, 8, tail, used, op, 1))
				break;
			needed = iou_sqe_place(mixed, 8, tail, op, &filler);
			tail += needed;
			used += needed;
			nops++;
		}
		if (nops < 3 || used > 7 ||
		    !iou_batch_has_room(mixed, 8, tail, used,
					IORING_OP_ASYNC_CANCEL, 0))
			BUG("io_uring_churn: a mixed SQ8 drops its cancel");
	}
	/* The ring counters wrap; the strides do not notice. */
	{
		bool filler;

		if (iou_sqe_place(mixed, 8, UINT32_MAX, IORING_OP_NOP128,
				  &filler) != 3 || !filler ||
		    iou_cqe_step(mixed, 8, UINT32_MAX - 1, 1,
				 IORING_CQE_F_32) != 2 ||
		    iou_cqe_step(mixed, 8, UINT32_MAX, 1, IORING_CQE_F_32) ||
		    iou_cqe_step(mixed, 8, UINT32_MAX, 0, 0) != 1 ||
		    iou_cqe_step(mixed, 8, 0, UINT32_MAX, 0))
			BUG("io_uring_churn: a stride breaks at the wrap");
	}
}

/* The transport on a fabricated ring: memory where the kernel's
 * rings would be, a head this test moves, CQEs it posts.  fd 0 is
 * never entered -- batches are published only, and a wait's ring is
 * disabled before it could poke. */
static struct iou_ctx *fake_ctx(uint32_t flags, unsigned int entries,
				unsigned int cq_entries)
{
	struct iou_ctx *ctx = calloc(1, sizeof(*ctx));
	struct iou_ring *ring;
	char *rings = calloc(1, 8192);

	if (!ctx || !rings)
		BUG("io_uring_churn: cannot fabricate a ring");
	ctx->arena = calloc(1, 512 * 1024);
	ctx->arena_sz = 512 * 1024;
	ctx->regbuf = calloc(1, 32768);
	if (!ctx->arena || !ctx->regbuf)
		BUG("io_uring_churn: cannot fabricate a ring");
	clock_gettime(CLOCK_MONOTONIC, &ctx->start);
	ctx->generation = 0x1234;
	ctx->batch_budget = IOU_MAX_BATCHES;
	ctx->sqe_budget = IOU_MAX_SQES;
	ctx->helper = -1;
	ctx->nr_rings = 1;
	iou_ledger_init(&ctx->ledger);
	ring = &ctx->rings[0];
	ring->fd = 0;
	ring->flags = flags;
	ring->entries = entries;
	ring->cq_entries = cq_entries;
	ring->personality = -1;
	ring->registered_index = -1;
	ring->rings = rings;
	ring->sqes = calloc(entries, 128);
	ring->sq_head = (uint32_t *)rings;
	ring->sq_tail = (uint32_t *)(rings + 4);
	ring->sq_flags = (uint32_t *)(rings + 8);
	ring->cq_head = (uint32_t *)(rings + 16);
	ring->cq_tail = (uint32_t *)(rings + 20);
	ring->cq_overflow = (uint32_t *)(rings + 24);
	ring->sq_array = flags & IORING_SETUP_NO_SQARRAY ? NULL :
			 (uint32_t *)(rings + 64);
	ring->cqes = rings + 512;
	return ctx;
}

static void free_fake(struct iou_ctx *ctx)
{
	unsigned int i;

	for (i = 0; i < IOU_NR_BGIDS; i++)
		free(ctx->rings[0].pbufs[i].ring);
	free(ctx->rings[0].rings);
	free(ctx->rings[0].sqes);
	free(ctx->arena);
	free(ctx->regbuf);
	free(ctx);
}

static void post_cqe(struct iou_ctx *ctx, int slot, int32_t res,
		     uint32_t flags, uint64_t extra1, uint64_t extra2,
		     unsigned int taken)
{
	struct iou_ring *ring = &ctx->rings[0];
	char *cqe = ring->cqes + (size_t)(*ring->cq_tail &
					  (ring->cq_entries - 1)) *
					 iou_cqe_bytes(ring->flags);
	uint64_t user_data = slot < 0 ? 0 : iou_cookie_of(ctx, slot);

	memcpy(cqe, &user_data, sizeof(user_data));
	memcpy(cqe + 8, &res, sizeof(res));
	memcpy(cqe + 12, &flags, sizeof(flags));
	memcpy(cqe + 16, &extra1, sizeof(extra1));
	memcpy(cqe + 24, &extra2, sizeof(extra2));
	*ring->cq_tail += taken;
}

static void check_transport(void)
{
	struct io_uring_churn_stats before;
	struct iou_ctx *ctx;
	struct iou_ring *ring;
	int slot, big, recv_slot, pipe_fds[2];

	/* Published is not submitted, and a cancel counts when the
	 * head passes it. */
	ctx = fake_ctx(0, 8, 16);
	ring = &ctx->rings[0];
	before = shm->stats.io_uring_churn;
	if (!iou_batch_begin(ctx, ring, false) ||
	    !iou_add(ctx, ring, IORING_OP_NOP, IOU_FD_NONE, 0, &slot) ||
	    !iou_add(ctx, ring, IORING_OP_NOP, IOU_FD_NONE, 0, &slot) ||
	    !iou_add(ctx, ring, IORING_OP_ASYNC_CANCEL, IOU_FD_NONE, 0,
		     &slot))
		BUG("io_uring_churn: a fabricated batch refuses its SQEs");
	ctx->slots[slot].cancel = true;
	if (!iou_batch_publish_only(ctx, ring) ||
	    shm->stats.io_uring_churn.sqes_published !=
		    before.sqes_published + 3 ||
	    shm->stats.io_uring_churn.sqes_submitted !=
		    before.sqes_submitted ||
	    shm->stats.io_uring_churn.cancels != before.cancels ||
	    iou_sq_unconsumed(ring) != 3)
		BUG("io_uring_churn: an unconsumed tail reads as submitted");
	*ring->sq_head = 2;
	iou_reap(ctx, ring);
	if (shm->stats.io_uring_churn.sqes_submitted !=
		    before.sqes_submitted + 2 ||
	    shm->stats.io_uring_churn.cancels != before.cancels)
		BUG("io_uring_churn: the head is not the submission record");
	*ring->sq_head = 3;
	iou_reap(ctx, ring);
	if (shm->stats.io_uring_churn.sqes_submitted !=
		    before.sqes_submitted + 3 ||
	    shm->stats.io_uring_churn.cancels != before.cancels + 1 ||
	    shm->stats.io_uring_churn.opcode_submitted[IORING_OP_NOP] !=
		    before.opcode_submitted[IORING_OP_NOP] + 2)
		BUG("io_uring_churn: a consumed batch is not counted");
	free_fake(ctx);

	/* A mixed filler, CQE32 extras, a provided buffer replenished
	 * on its returning CQE, and an unreaped count in CQEs. */
	ctx = fake_ctx(IORING_SETUP_SQE_MIXED | IORING_SETUP_CQE_MIXED, 8, 16);
	ring = &ctx->rings[0];
	ring->local_tail = 7;
	*ring->sq_head = 7;
	ring->pbufs[2].ring = calloc(1, 4096);
	iou_buf_provide(&ring->groups[2], 1);
	before = shm->stats.io_uring_churn;
	if (!iou_batch_begin(ctx, ring, false) ||
	    !iou_add(ctx, ring, IORING_OP_NOP128, IOU_FD_NONE, 0, &big))
		BUG("io_uring_churn: a mixed batch refuses a big SQE");
	if (ring->batch_entries != 3 || ring->batch_nr != 2 ||
	    ctx->ledger.slots[ring->batch_slots[0]].opcode != IORING_OP_NOP ||
	    ring->batch_ends[0] != 1 || ring->batch_ends[1] != 3)
		BUG("io_uring_churn: the mixed filler is not tracked");
	ctx->slots[big].expect_extra = true;
	ctx->slots[big].extra1 = 0x1111;
	ctx->slots[big].extra2 = 0x2222;
	if (!iou_add(ctx, ring, IORING_OP_RECV, IOU_FD_NONE,
		     IOSQE_BUFFER_SELECT, &recv_slot))
		BUG("io_uring_churn: a fabricated recv is refused");
	ctx->slots[recv_slot].bgid = 2;
	iou_batch_publish_only(ctx, ring);
	*ring->sq_head = ring->local_tail;
	post_cqe(ctx, ring->batch_slots[0], 0, 0, 0, 0, 1);
	post_cqe(ctx, big, 0, IORING_CQE_F_32, 0x1111, 0x2222, 2);
	post_cqe(ctx, recv_slot, 4,
		 IORING_CQE_F_BUFFER | (1U << IORING_CQE_BUFFER_SHIFT),
		 0, 0, 1);
	post_cqe(ctx, -1, 0, IORING_CQE_F_SKIP, 0, 0, 1);
	if (iou_cq_unreaped(ring) != 3 || iou_reap(ctx, ring) != 3 ||
	    shm->stats.io_uring_churn.buffers_returned !=
		    before.buffers_returned + 1 ||
	    shm->stats.io_uring_churn.cqe_oracles_checked !=
		    before.cqe_oracles_checked + 1 ||
	    shm->stats.io_uring_churn.anomalies != before.anomalies ||
	    !ring->groups[2].in_kernel[1] || ring->pbufs[2].tail != 1)
		BUG("io_uring_churn: a mixed reap loses a buffer or an oracle");
	/* Wrong extras are an anomaly, an injected result is judged. */
	if (!iou_batch_begin(ctx, ring, false) ||
	    !iou_add(ctx, ring, IORING_OP_NOP, IOU_FD_NONE, 0, &slot))
		BUG("io_uring_churn: a second fabricated batch is refused");
	ctx->slots[slot].expect_extra = true;
	ctx->slots[slot].extra1 = 9;
	ctx->slots[slot].expect_res = true;
	ctx->slots[slot].want_res = 17;
	iou_batch_publish_only(ctx, ring);
	*ring->sq_head = ring->local_tail;
	post_cqe(ctx, slot, 17, IORING_CQE_F_32, 8, 0, 2);
	iou_reap(ctx, ring);
	if (shm->stats.io_uring_churn.anomalies != before.anomalies + 1 ||
	    shm->stats.io_uring_churn.cqe_oracles_checked !=
		    before.cqe_oracles_checked + 3)
		BUG("io_uring_churn: a wrong CQE32 extra reads true");
	free_fake(ctx);

	/* Past the adoption cap the child is recycled, not left with
	 * the fd; an IOPOLL ring takes no poll. */
	ctx = fake_ctx(0, 8, 16);
	ring = &ctx->rings[0];
	ctx->nr_adopted = IOU_MAX_ADOPTED;
	before = shm->stats.io_uring_churn;
	if (pipe(pipe_fds) != 0 || !iou_batch_begin(ctx, ring, false) ||
	    !iou_add(ctx, ring, IORING_OP_OPENAT, IOU_FD_INSTALLER, 0, &slot))
		BUG("io_uring_churn: a fabricated installer is refused");
	ctx->slots[slot].adopt = IOU_ADOPT_RES;
	iou_batch_publish_only(ctx, ring);
	*ring->sq_head = ring->local_tail;
	post_cqe(ctx, slot, pipe_fds[0], 0, 0, 0, 1);
	iou_reap(ctx, ring);
	if (!ctx->recycle_child ||
	    shm->stats.io_uring_churn.fds_uncontained !=
		    before.fds_uncontained + 1 ||
	    shm->stats.io_uring_churn.fds_adopted != before.fds_adopted)
		BUG("io_uring_churn: an fd past the cap is left contained");
	close(pipe_fds[0]);
	close(pipe_fds[1]);
	free_fake(ctx);

	/* A CQE32 ring posts the extras without F_32. */
	ctx = fake_ctx(IORING_SETUP_CQE32, 8, 16);
	ring = &ctx->rings[0];
	before = shm->stats.io_uring_churn;
	if (!iou_batch_begin(ctx, ring, false) ||
	    !iou_add(ctx, ring, IORING_OP_NOP, IOU_FD_NONE, 0, &slot))
		BUG("io_uring_churn: a fabricated CQE32 batch is refused");
	ctx->slots[slot].expect_extra = true;
	ctx->slots[slot].extra1 = 5;
	ctx->slots[slot].extra2 = 6;
	iou_batch_publish_only(ctx, ring);
	*ring->sq_head = ring->local_tail;
	post_cqe(ctx, slot, 0, 0, 5, 6, 1);
	if (iou_cq_unreaped(ring) != 1 || iou_reap(ctx, ring) != 1 ||
	    shm->stats.io_uring_churn.anomalies != before.anomalies)
		BUG("io_uring_churn: a CQE32 CQE wants F_32");
	free_fake(ctx);

	ctx = fake_ctx(IORING_SETUP_IOPOLL, 8, 16);
	ring = &ctx->rings[0];
	if (!iou_batch_begin(ctx, ring, false) ||
	    iou_add(ctx, ring, IORING_OP_POLL_ADD, IOU_FD_NONE, 0, &slot) ||
	    !iou_add(ctx, ring, IORING_OP_NOP, IOU_FD_NONE, 0, &slot))
		BUG("io_uring_churn: an IOPOLL ring takes a poll");
	free_fake(ctx);

	/* A named slot returns beside parked work, and the deadline
	 * ends a wait its caller asked far more of. */
	ctx = fake_ctx(0, 8, 16);
	ring = &ctx->rings[0];
	if (!iou_batch_begin(ctx, ring, false) ||
	    !iou_add(ctx, ring, IORING_OP_POLL_ADD, IOU_FD_NONE, 0, &big) ||
	    !iou_add(ctx, ring, IORING_OP_NOP, IOU_FD_NONE, 0, &slot))
		BUG("io_uring_churn: a fabricated wait batch is refused");
	iou_batch_publish_only(ctx, ring);
	*ring->sq_head = ring->local_tail;
	post_cqe(ctx, slot, 0, 0, 0, 0, 1);
	ring->disabled = true;	/* no poke at a fabricated fd */
	{
		struct timespec t0, t1;
		long long ms;

		clock_gettime(CLOCK_MONOTONIC, &t0);
		iou_wait_slots(ctx, &slot, 1, 5000);
		clock_gettime(CLOCK_MONOTONIC, &t1);
		ms = (t1.tv_sec - t0.tv_sec) * 1000 +
		     (t1.tv_nsec - t0.tv_nsec) / 1000000;
		if (ms > 1000 || !ctx->ledger.slots[big].live)
			BUG("io_uring_churn: parked work holds a named wait");
		ctx->start.tv_sec -= 10;
		clock_gettime(CLOCK_MONOTONIC, &t0);
		iou_wait_slots(ctx, &big, 1, 5000);
		clock_gettime(CLOCK_MONOTONIC, &t1);
		ms = (t1.tv_sec - t0.tv_sec) * 1000 +
		     (t1.tv_nsec - t0.tv_nsec) / 1000000;
		if (ms > 1000)
			BUG("io_uring_churn: a wait outlives the deadline");
	}
	free_fake(ctx);
}

void io_uring_churn_self_check(void);
void io_uring_churn_self_check(void)
{
	check_shapes();
	check_strides();
	check_cookies();
	check_epochs();
	check_late_writers();
	check_buffers();
	check_reachability();
	check_mixed_room();
	check_transport();
}
