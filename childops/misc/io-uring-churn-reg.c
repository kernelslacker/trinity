/*
 * io_uring_churn registration scenario: tables, eventfd, personality
 * and buffer rings churned under parked I/O, then a second ring for
 * MSG_RING, CLONE_BUFFERS and ATTACH_WQ.  Restrictions are the odd
 * scenario's, on a disabled ring; nothing here outlives the op.
 */

#include <poll.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

#include "io-uring-churn-internal.h"
#include "shm.h"
#include "syscall-gate.h"

static void reg_park(struct iou_ctx *ctx)
{
	struct iou_ring *ring = &ctx->rings[0];
	struct iou_sqe *sqe;
	int slot;

	if (!iou_batch_begin(ctx, ring, false))
		return;
	/* Fixed file, fixed buffer and provided buffer, all parked,
	 * so the unregisters below have in-flight holders. */
	sqe = iou_add(ctx, ring, IORING_OP_POLL_ADD, IOU_FD_NONE,
		      IOSQE_FIXED_FILE, &slot);
	if (sqe) {
		sqe->fd = 2;
		sqe->op_flags = iou_poll_events(POLLIN);
	}
	sqe = iou_add(ctx, ring, IORING_OP_READ_FIXED, IOU_FD_NONE, 0, &slot);
	if (sqe) {
		sqe->fd = ctx->pipe2_fds[0];
		sqe->off = (uint64_t)-1;
		sqe->addr = (uint64_t)(uintptr_t)ctx->regbuf;
		sqe->len = 128;
		sqe->buf_index = IOU_BUF_INDEX(0);
	}
	sqe = iou_add(ctx, ring, IORING_OP_RECV, IOU_FD_NONE,
		      IOSQE_BUFFER_SELECT, &slot);
	if (sqe) {
		sqe->fd = ctx->pair[0];
		sqe->len = 128;
		sqe->buf_index = 2;
		ctx->slots[slot].bgid = 2;
	}
	iou_add_timeout(ctx, ring, 0, 300000000ULL, 0, 0);
	iou_batch_submit(ctx, ring);
	/* Parked on purpose: issue the task work, wait for nothing. */
	iou_poke(ctx);
}

static void reg_churn(struct iou_ctx *ctx, const int *files)
{
	struct iou_ring *ring = &ctx->rings[0];
	struct trinity_io_uring_rsrc_update2 update;
	struct trinity_io_uring_file_index_range range;
	struct trinity_io_uring_buf_status status;
	struct trinity_io_uring_buf_reg buf_reg;
	struct trinity_io_uring_clock_register clock_reg;
	struct iovec iov;
	int fds[2] = { ctx->memfd, ctx->eventfd };
	uint64_t tags[2] = { 0 };
	char probe[16 + TRINITY_IORING_OP_NR * 8];
	int aux;

	aux = iou_aux_slot(ctx, 0);
	if (aux >= 0)
		tags[0] = iou_cookie_make(IOU_COOKIE_TAG, 0, aux,
					  ctx->generation);
	memset(&update, 0, sizeof(update));
	update.offset = 6;
	update.data = (uint64_t)(uintptr_t)fds;
	update.tags = (uint64_t)(uintptr_t)tags;
	update.nr = 2;
	iou_register(ctx, ring, IORING_REGISTER_FILES_UPDATE2, &update,
		     sizeof(update));
	iov.iov_base = ctx->regbuf + 16384;
	iov.iov_len = 4096;
	memset(&update, 0, sizeof(update));
	update.offset = 3;	/* a hole in the sparse table */
	update.data = (uint64_t)(uintptr_t)&iov;
	update.nr = 1;
	iou_register(ctx, ring, IORING_REGISTER_BUFFERS_UPDATE, &update,
		     sizeof(update));
	memset(&range, 0, sizeof(range));
	range.off = 6;
	range.len = 6;
	iou_register(ctx, ring, IORING_REGISTER_FILE_ALLOC_RANGE, &range, 0);
	memset(&status, 0, sizeof(status));
	status.buf_group = 2;
	iou_register(ctx, ring, IORING_REGISTER_PBUF_STATUS, &status, 1);
	if (ctx->eventfd >= 0)
		iou_register(ctx, ring,
			     ctx->variant & 1 ? IORING_REGISTER_EVENTFD_ASYNC :
						IORING_REGISTER_EVENTFD,
			     &ctx->eventfd, 1);
	ring->personality = iou_register(ctx, ring,
					 IORING_REGISTER_PERSONALITY, NULL, 0);
	memset(probe, 0, sizeof(probe));
	iou_register(ctx, ring, IORING_REGISTER_PROBE, probe,
		     TRINITY_IORING_OP_NR);
	memset(&clock_reg, 0, sizeof(clock_reg));
	clock_reg.clockid = ctx->variant & 2 ? CLOCK_BOOTTIME :
					       CLOCK_MONOTONIC;
	iou_register(ctx, ring, IORING_REGISTER_CLOCK, &clock_reg, 0);
	/* Under the parked holders, then back.  The tags the old
	 * nodes carried post aux CQEs the ledger already knows. */
	if (iou_register(ctx, ring, IORING_UNREGISTER_BUFFERS, NULL, 0) >= 0)
		ring->buffers_registered = false;
	if (iou_register(ctx, ring, IORING_UNREGISTER_FILES, NULL, 0) >= 0)
		ring->files_registered = false;
	iou_register_tables(ctx, ring, files, 6);
	/* Group 2, which the parked recv is holding, not idle group 3. */
	memset(&buf_reg, 0, sizeof(buf_reg));
	buf_reg.bgid = 2;
	if (iou_register(ctx, ring, IORING_UNREGISTER_PBUF_RING, &buf_reg,
			 1) >= 0)
		ring->groups[2].dead = true;
	iou_reap_all(ctx);
}

static void reg_ring_fds(struct iou_ctx *ctx)
{
	struct iou_ring *ring = &ctx->rings[0];
	struct trinity_io_uring_rsrc_update update;

	memset(&update, 0, sizeof(update));
	update.offset = (uint32_t)-1;
	update.data = ring->fd;
	if (iou_register(ctx, ring, IORING_REGISTER_RING_FDS, &update, 1) > 0) {
		ring->registered_index = update.offset;
		/* Enter and register through it from here; the
		 * teardown unregisters before either ring closes. */
		ring->use_registered = true;
	}
}

static int add_msg_data(struct iou_ctx *ctx, struct iou_ring *ring,
			struct iou_ring *target, int32_t payload)
{
	struct iou_sqe *sqe;
	int slot, aux = iou_aux_slot(ctx, target->idx);

	if (aux < 0)
		return -1;
	ctx->slots[aux].expect_msg = true;
	ctx->slots[aux].msg_res = payload;
	sqe = iou_add(ctx, ring, IORING_OP_MSG_RING, IOU_FD_NONE, 0, &slot);
	if (!sqe)
		return -1;
	sqe->fd = target->fd;
	sqe->addr = IORING_MSG_DATA;
	sqe->off = iou_cookie_make(IOU_COOKIE_MSG, target->idx, aux,
				   ctx->generation);
	sqe->len = payload;
	return slot;
}

static void reg_second_ring(struct iou_ctx *ctx)
{
	struct iou_ring *ring = &ctx->rings[0], *two = &ctx->rings[1];
	struct trinity_io_uring_clone_buffers clone;
	const int files[] = { ctx->file, ctx->memfd, ctx->pipe_fds[0],
			      ctx->pipe_fds[1], ctx->eventfd, ctx->tmpfile };
	struct iou_sqe *sqe;
	int slot, aux, slots[4] = { -1, -1, -1, -1 };

	if (!iou_ring_create(ctx, 1, IORING_SETUP_ATTACH_WQ, 16, 0,
			     ring->fd) &&
	    !iou_ring_create(ctx, 1, 0, 16, 0, -1))
		return;
	memset(&clone, 0, sizeof(clone));
	clone.src_fd = ring->fd;
	if (iou_register(ctx, two, IORING_REGISTER_CLONE_BUFFERS, &clone,
			 1) >= 0)
		two->buffers_registered = true;
	iou_register_tables(ctx, two, files, 6);

	if (iou_batch_begin(ctx, ring, false)) {
		slots[0] = add_msg_data(ctx, ring, two, 0x1234);
		aux = iou_aux_slot(ctx, 1);
		sqe = aux < 0 ? NULL :
			iou_add(ctx, ring, IORING_OP_MSG_RING, IOU_FD_NONE, 0,
				&slot);
		if (sqe) {
			/* Fixed file 0 into the other ring's slot 9.  A
			 * named slot returns 0, not the slot, and posts
			 * the aux CQE only on success, so 0 is judged. */
			ctx->slots[aux].expect_msg = true;
			ctx->slots[aux].msg_res = 0;
			sqe->fd = two->fd;
			sqe->addr = IORING_MSG_SEND_FD;
			sqe->off = iou_cookie_make(IOU_COOKIE_MSG, 1, aux,
						   ctx->generation);
			sqe->addr3 = 0;
			sqe->file_index = 10;
		}
		sqe = iou_add(ctx, ring, IORING_OP_NOP, IOU_FD_NONE, 0, &slot);
		if (sqe && ring->personality > 0)
			sqe->personality = ring->personality;
		iou_batch_submit(ctx, ring);
	}
	if (iou_batch_begin(ctx, two, false)) {
		slots[1] = add_msg_data(ctx, two, ring, 0x4321);
		sqe = iou_add(ctx, two, IORING_OP_READ_FIXED, IOU_FD_NONE,
			      IOSQE_FIXED_FILE, &slot);
		if (sqe) {
			sqe->fd = 0;
			sqe->off = 0;
			sqe->addr = (uint64_t)(uintptr_t)ctx->regbuf;
			sqe->len = 128;
			sqe->buf_index = IOU_BUF_INDEX(0);
			slots[2] = slot;
		}
		iou_add_poll(ctx, two, 0, ctx->park_fds[0], POLLIN, false);
		slots[3] = iou_add_invalid(ctx, two);
		iou_batch_submit(ctx, two);
	}
	/* The messages, the read and the invalid's tail, not the
	 * parked holders either ring is carrying. */
	iou_wait_slots(ctx, slots, 4, 8);
#if defined(__NR_io_uring_register)
	/* The blind form, no ring of its own: one more MSG_DATA into
	 * ring two, judged like the SQE ones. */
	aux = iou_aux_slot(ctx, 1);
	if (aux >= 0) {
		struct iou_sqe msg;

		ctx->slots[aux].expect_msg = true;
		ctx->slots[aux].msg_res = 0x777;
		memset(&msg, 0, sizeof(msg));
		msg.opcode = IORING_OP_MSG_RING;
		msg.fd = two->fd;
		msg.addr = IORING_MSG_DATA;
		msg.off = iou_cookie_make(IOU_COOKIE_MSG, 1, aux,
					  ctx->generation);
		msg.len = 0x777;
		long ret;

		ctx->direct_calls++;
		ret = trinity_raw_syscall(__NR_io_uring_register, -1,
					  IORING_REGISTER_SEND_MSG_RING,
					  &msg, 1);
		IOU_BUMP(register_calls, 1);
		IOU_BUMP(register_calls_failed, ret < 0);
		iou_reap_all(ctx);
	}
#endif
	if (ring->personality > 0) {
		iou_register(ctx, ring, IORING_UNREGISTER_PERSONALITY, NULL,
			     ring->personality);
		ring->personality = -1;
	}
	iou_register(ctx, ring, IORING_UNREGISTER_EVENTFD, NULL, 0);
}

void iou_scenario_reg(struct iou_ctx *ctx)
{
	const int files[] = { ctx->file, ctx->tmpfile, ctx->pipe_fds[0],
			      ctx->pipe_fds[1], ctx->eventfd, ctx->memfd };

	iou_register_tables(ctx, &ctx->rings[0], files, 6);
	iou_pbuf_register(ctx, &ctx->rings[0], 2, false);
	iou_pbuf_register(ctx, &ctx->rings[0], 3, true);
	reg_park(ctx);
	reg_churn(ctx, files);
	reg_ring_fds(ctx);
	reg_second_ring(ctx);
}
