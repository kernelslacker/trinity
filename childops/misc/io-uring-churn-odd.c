/*
 * io_uring_churn odd shapes: IOPOLL's short opcode list, a disabled
 * ring under restrictions, 128-byte SQEs and 32-byte CQEs mixed with
 * plain ones, and a lossy skip-success batch no installer may join.
 */

#include <fcntl.h>
#include <poll.h>
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>

#include "io-uring-churn-internal.h"
#include "random.h"
#include "shm.h"

static void odd_iopoll(struct iou_ctx *ctx)
{
	struct iou_ring *ring = &ctx->rings[0];
	const int files[] = { ctx->direct, ctx->file, ctx->pipe_fds[0],
			      ctx->pipe_fds[1], ctx->eventfd, ctx->memfd };
	struct iou_sqe *sqe;
	struct iovec *iov;
	int slot, fd = ctx->direct >= 0 ? ctx->direct : ctx->file;

	iou_register_tables(ctx, ring, files, 6);
	if (!iou_batch_begin(ctx, ring, false))
		return;
	iou_add_nop(ctx, ring, 0);
	iou_pattern_fill(ctx->regbuf, 4096, 0x29);
	sqe = iou_add(ctx, ring, IORING_OP_WRITE, IOU_FD_NONE, IOSQE_IO_LINK,
		      &slot);
	if (sqe) {
		sqe->fd = fd;
		sqe->off = 0;
		sqe->addr = (uint64_t)(uintptr_t)ctx->regbuf;
		sqe->len = 4096;
	}
	sqe = iou_add(ctx, ring, IORING_OP_READ, IOU_FD_NONE, 0, &slot);
	if (sqe) {
		sqe->fd = fd;
		sqe->off = 0;
		sqe->addr = (uint64_t)(uintptr_t)(ctx->regbuf + 4096);
		sqe->len = 4096;
	}
	sqe = iou_add(ctx, ring, IORING_OP_READV, IOU_FD_NONE, 0, &slot);
	if (sqe) {
		iov = (struct iovec *)(iou_slot_mem(ctx, slot) + IOU_MEM_IOV);
		iov[0].iov_base = ctx->regbuf + 8192;
		iov[0].iov_len = 4096;
		sqe->fd = fd;
		sqe->off = 4096;
		sqe->addr = (uint64_t)(uintptr_t)iov;
		sqe->len = 1;
	}
	sqe = iou_add(ctx, ring, IORING_OP_READ_FIXED, IOU_FD_NONE,
		      IOSQE_FIXED_FILE, &slot);
	if (sqe) {
		sqe->fd = 0;
		sqe->off = 0;
		sqe->addr = (uint64_t)(uintptr_t)(ctx->regbuf + 12288);
		sqe->len = 4096;
		sqe->buf_index = IOU_BUF_INDEX(3);
	}
	sqe = iou_add(ctx, ring, IORING_OP_FILES_UPDATE, IOU_FD_NONE, 0,
		      &slot);
	if (sqe) {
		int *fds = (int *)(iou_slot_mem(ctx, slot) + IOU_MEM_DATA);

		fds[0] = ctx->memfd;
		sqe->off = 6;
		sqe->addr = (uint64_t)(uintptr_t)fds;
		sqe->len = 1;
	}
	iou_batch_submit(ctx, ring);
	iou_wait_batch(ctx, ring, 10);
}

/* Restrictions on this ring alone, while it is still disabled: task
 * restrictions and BPF filters would outlive the op, and io-wq limits
 * are the child's, not the ring's. */
static bool odd_restrict(struct iou_ctx *ctx)
{
	static const unsigned int ops[] = {
		IORING_OP_NOP, IORING_OP_POLL_ADD, IORING_OP_POLL_REMOVE,
		IORING_OP_TIMEOUT, IORING_OP_TIMEOUT_REMOVE,
		IORING_OP_LINK_TIMEOUT, IORING_OP_ASYNC_CANCEL,
		IORING_OP_READ, IORING_OP_WRITE,
	};
	struct trinity_io_uring_restriction res[16];
	unsigned int i, nr = 0;

	memset(res, 0, sizeof(res));
	for (i = 0; i < sizeof(ops) / sizeof(ops[0]); i++) {
		res[nr].opcode = IORING_RESTRICTION_SQE_OP;
		res[nr++].op = ops[i];
	}
	res[nr].opcode = IORING_RESTRICTION_SQE_FLAGS_ALLOWED;
	res[nr++].op = IOSQE_IO_LINK | IOSQE_IO_HARDLINK | IOSQE_IO_DRAIN |
		       IOSQE_ASYNC;
	res[nr].opcode = IORING_RESTRICTION_REGISTER_OP;
	res[nr++].op = IORING_REGISTER_SYNC_CANCEL;
	res[nr].opcode = IORING_RESTRICTION_REGISTER_OP;
	res[nr++].op = IORING_REGISTER_ENABLE_RINGS;
	if (iou_register(ctx, &ctx->rings[0], IORING_REGISTER_RESTRICTIONS,
			 res, nr) < 0)
		return false;
	if (ctx->plan.teardown == IOU_TEAR_NEVER_ENABLED)
		return true;
	if (iou_register(ctx, &ctx->rings[0], IORING_REGISTER_ENABLE_RINGS,
			 NULL, 0) < 0)
		return false;
	ctx->rings[0].disabled = false;
	return true;
}

static void odd_restricted(struct iou_ctx *ctx)
{
	struct iou_ring *ring = &ctx->rings[0];
	struct iou_sqe *sqe;
	int slot, poll, slots[2] = { -1, -1 };

	if (!odd_restrict(ctx) || ring->disabled)
		return;
	if (!iou_batch_begin(ctx, ring, false))
		return;
	iou_add_write(ctx, ring, IOSQE_IO_LINK, ctx->file, 16384, 128, 0x37);
	slots[0] = iou_add_read_pattern(ctx, ring, 0, ctx->file, 16384, 128,
					0x37);
	poll = iou_add_poll(ctx, ring, 0, ctx->park_fds[0], POLLIN, false);
	slots[1] = iou_add_timeout(ctx, ring, 0, 2000000, 0, 0);
	/* Not on the list: -EACCES, contained. */
	sqe = iou_add(ctx, ring, IORING_OP_FSYNC, IOU_FD_NONE, 0, &slot);
	if (sqe)
		sqe->fd = ctx->file;
	iou_batch_submit(ctx, ring);
	iou_wait_slots(ctx, slots, 2, 8);
	if (poll >= 0 && iou_batch_begin(ctx, ring, false)) {
		iou_add_cancel(ctx, ring, IORING_ASYNC_CANCEL_USERDATA,
			       iou_cookie_of(ctx, poll), -1, 0);
		iou_batch_submit(ctx, ring);
		iou_wait_batch(ctx, ring, 6);
	}
}

static int add_big_nop(struct iou_ctx *ctx, struct iou_ring *ring,
		       bool big_sqe, bool big_cqe)
{
	struct iou_sqe *sqe;
	int slot;

	sqe = iou_add(ctx, ring, big_sqe ? IORING_OP_NOP128 : IORING_OP_NOP,
		      IOU_FD_NONE, 0, &slot);
	if (!sqe)
		return -1;
	if (big_cqe) {
		sqe->op_flags = IORING_NOP_CQE32;
		sqe->off = 0x1122334455667788ULL ^ (unsigned int)slot;
		sqe->addr = 0x99aabbccddeeff00ULL ^ ctx->generation;
		ctx->slots[slot].expect_extra = true;
		ctx->slots[slot].extra1 = sqe->off;
		ctx->slots[slot].extra2 = sqe->addr;
	}
	if (big_sqe)
		iou_pattern_fill((char *)sqe + 64, 64, 0x42);
	return slot;
}

static void odd_general(struct iou_ctx *ctx)
{
	struct iou_ring *ring = &ctx->rings[0];
	const int files[] = { ctx->file, ctx->tmpfile, ctx->pipe_fds[0],
			      ctx->pipe_fds[1], ctx->eventfd, ctx->memfd };
	bool big_sqe = ring->flags & (IORING_SETUP_SQE128 |
				      IORING_SETUP_SQE_MIXED);
	bool big_cqe = ring->flags & (IORING_SETUP_CQE32 |
				      IORING_SETUP_CQE_MIXED);
	struct iou_sqe *sqe;
	int slot, poll;
	unsigned int i, batch;

	iou_register_tables(ctx, ring, files, 6);
	if (iou_batch_begin(ctx, ring, false)) {
		sqe = iou_add(ctx, ring, IORING_OP_NOP, IOU_FD_NONE, 0, &slot);
		if (sqe) {
			sqe->op_flags = IORING_NOP_INJECT_RESULT |
					IORING_NOP_TW;
			sqe->len = 17 + (ctx->variant & 31);
			ctx->slots[slot].expect_res = true;
			ctx->slots[slot].want_res = sqe->len;
		}
		sqe = iou_add(ctx, ring, IORING_OP_NOP, IOU_FD_NONE, 0, &slot);
		if (sqe) {
			sqe->op_flags = IORING_NOP_FILE;
			sqe->fd = ctx->file;
		}
		sqe = iou_add(ctx, ring, IORING_OP_NOP, IOU_FD_NONE, 0, &slot);
		if (sqe) {
			sqe->op_flags = IORING_NOP_FILE |
					IORING_NOP_FIXED_FILE |
					IORING_NOP_FIXED_BUFFER;
			sqe->fd = 0;
			sqe->buf_index = IOU_BUF_INDEX(0);
		}
		if (big_sqe && ctx->tcp_client >= 0) {
			sqe = iou_add(ctx, ring, IORING_OP_URING_CMD128,
				      IOU_FD_NONE, 0, &slot);
			if (sqe) {
				sqe->fd = ctx->tcp_client;
				sqe->cmd_op = SOCKET_URING_OP_SIOCOUTQ;
				iou_pattern_fill((char *)sqe + 64, 64, 0x43);
			}
		}
		/* Big and plain alternating to the ring's own size, so
		 * a mixed CQ meets its wrap with either stride at the
		 * end and an SQ8 is sized, not truncated. */
		for (i = 0; i < ring->entries; i++) {
			bool big = big_sqe && i % 2;

			if (!iou_ring_room(ctx, ring,
						   big ? IORING_OP_NOP128 :
							 IORING_OP_NOP, 0))
				break;
			add_big_nop(ctx, ring, big, big_cqe && i % 2);
		}
		iou_batch_submit(ctx, ring);
		iou_wait_batch(ctx, ring, 8);
	}
	/* Lossy: a dropped CQE here loses nothing, which is why no
	 * installer is admitted to the batch. */
	if (ctx->plan.teardown != IOU_TEAR_DRAIN &&
	    ctx->plan.teardown != IOU_TEAR_DEFERRED &&
	    iou_batch_begin(ctx, ring, true)) {
		for (i = 0; i < 4; i++)
			iou_add_nop(ctx, ring, IOSQE_CQE_SKIP_SUCCESS);
		iou_add_write(ctx, ring, IOSQE_CQE_SKIP_SUCCESS, ctx->memfd,
			      16384, 128, 0x55);
		iou_add_nop(ctx, ring, 0);
		iou_batch_submit(ctx, ring);
		iou_wait_batch(ctx, ring, 8);
	}
	for (batch = 0; batch < 2; batch++) {
		if (!iou_batch_begin(ctx, ring, false))
			break;
		poll = batch ? -1 :
			iou_add_poll(ctx, ring, 0, ctx->park_fds[0], POLLIN,
				     false);
		/* The cancel's entry is reserved, filler included: a
		 * silent iou_add() failure is not the scenario. */
		for (i = 0; i < ring->entries; i++) {
			bool big = big_sqe && (i + batch) % 3 == 0;

			if (!iou_ring_room(ctx, ring,
						   big ? IORING_OP_NOP128 :
							 IORING_OP_NOP,
						   poll >= 0 ? 1 : 0))
				break;
			add_big_nop(ctx, ring, big, big_cqe && (i + batch) % 2);
		}
		if (poll >= 0)
			iou_add_cancel(ctx, ring,
				       IORING_ASYNC_CANCEL_ANY |
				       IORING_ASYNC_CANCEL_ALL, 0, -1, 0);
		iou_batch_submit(ctx, ring);
		iou_wait_batch(ctx, ring, 8);
	}
}

void iou_scenario_odd(struct iou_ctx *ctx)
{
	if (ctx->rings[0].flags & IORING_SETUP_IOPOLL)
		odd_iopoll(ctx);
	else if (ctx->rings[0].disabled)
		odd_restricted(ctx);
	else
		odd_general(ctx);
}
