/*
 * io_uring_churn builders and the core scenario: read/write, poll,
 * timeouts, LINK_TIMEOUT, cancels aimed at parked heads, and futex.
 * io_try_cancel() reaches neither the drain list nor link tails, so
 * what is cancelled here is what is parked.
 */

#include <fcntl.h>
#include <poll.h>
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>

#include "io-uring-churn-internal.h"
#include "random.h"
#include "rnd.h"

#include "kernel/futex.h"

int iou_add_nop(struct iou_ctx *ctx, struct iou_ring *ring, uint8_t sqe_flags)
{
	int slot;

	return iou_add(ctx, ring, IORING_OP_NOP, IOU_FD_NONE, sqe_flags,
		       &slot) ? slot : -1;
}

int iou_add_timeout(struct iou_ctx *ctx, struct iou_ring *ring,
		    uint8_t sqe_flags, uint64_t ns, uint32_t timeout_flags,
		    uint32_t off)
{
	struct iou_sqe *sqe;
	int slot;

	sqe = iou_add(ctx, ring, IORING_OP_TIMEOUT, IOU_FD_NONE, sqe_flags,
		      &slot);
	if (!sqe)
		return -1;
	sqe->len = 1;
	sqe->off = off;
	sqe->op_flags = timeout_flags;
	if (timeout_flags & IORING_TIMEOUT_IMMEDIATE_ARG) {
		sqe->addr = ns;
	} else {
		struct timespec *ts = (struct timespec *)
			(iou_slot_mem(ctx, slot) + IOU_MEM_AUX);

		ts->tv_sec = ns / 1000000000ULL;
		ts->tv_nsec = ns % 1000000000ULL;
		sqe->addr = (uint64_t)(uintptr_t)ts;
	}
	return slot;
}

int iou_add_poll(struct iou_ctx *ctx, struct iou_ring *ring,
		 uint8_t sqe_flags, int fd, uint32_t events, bool multi)
{
	struct iou_sqe *sqe;
	int slot;

	if (fd < 0)
		return -1;
	sqe = iou_add(ctx, ring, IORING_OP_POLL_ADD, IOU_FD_NONE, sqe_flags,
		      &slot);
	if (!sqe)
		return -1;
	sqe->fd = fd;
	sqe->op_flags = iou_poll_events(events);
	sqe->len = multi ? IORING_POLL_ADD_MULTI : 0;
	return slot;
}

int iou_add_cancel(struct iou_ctx *ctx, struct iou_ring *ring,
		   uint32_t cancel_flags, uint64_t user_data, int fd,
		   unsigned int opcode)
{
	struct iou_sqe *sqe;
	int slot;

	sqe = iou_add(ctx, ring, IORING_OP_ASYNC_CANCEL, IOU_FD_NONE, 0,
		      &slot);
	if (!sqe)
		return -1;
	sqe->addr = user_data;
	sqe->fd = fd;
	sqe->op_flags = cancel_flags;
	if (cancel_flags & IORING_ASYNC_CANCEL_OP)
		sqe->len = opcode;
	ctx->slots[slot].cancel = true;
	ctx->slots[slot].cancel_all =
		cancel_flags & (IORING_ASYNC_CANCEL_ALL |
				IORING_ASYNC_CANCEL_ANY);
	return slot;
}

int iou_add_write(struct iou_ctx *ctx, struct iou_ring *ring,
		  uint8_t sqe_flags, int fd, uint64_t off, unsigned int len,
		  uint8_t pattern_seed)
{
	struct iou_sqe *sqe;
	int slot;

	if (fd < 0 || len > 512)
		return -1;
	sqe = iou_add(ctx, ring, IORING_OP_WRITE, IOU_FD_NONE, sqe_flags,
		      &slot);
	if (!sqe)
		return -1;
	iou_pattern_fill(iou_slot_mem(ctx, slot) + IOU_MEM_DATA, len, pattern_seed);
	sqe->fd = fd;
	sqe->off = off;
	sqe->addr = (uint64_t)(uintptr_t)(iou_slot_mem(ctx, slot) +
					   IOU_MEM_DATA);
	sqe->len = len;
	return slot;
}

int iou_add_read_pattern(struct iou_ctx *ctx, struct iou_ring *ring,
			 uint8_t sqe_flags, int fd, uint64_t off,
			 unsigned int len, uint8_t pattern_seed)
{
	struct iou_sqe *sqe;
	int slot;

	if (fd < 0 || len > 512)
		return -1;
	sqe = iou_add(ctx, ring, IORING_OP_READ, IOU_FD_NONE, sqe_flags,
		      &slot);
	if (!sqe)
		return -1;
	sqe->fd = fd;
	sqe->off = off;
	sqe->addr = (uint64_t)(uintptr_t)(iou_slot_mem(ctx, slot) +
					   IOU_MEM_DATA);
	sqe->len = len;
	ctx->slots[slot].pattern_len = len;
	ctx->slots[slot].pattern_seed = pattern_seed;
	return slot;
}

/* One contained invalid with a tracked NOP behind it, returned:
 * SUBMIT_ALL has something to continue with, SQ_REWIND a tail to
 * drop, and a plain ring a rest its re-enter must reach. */
int iou_add_invalid(struct iou_ctx *ctx, struct iou_ring *ring)
{
	static const unsigned int ops[] = {
		0x80, IORING_OP_NOP, IORING_OP_TIMEOUT,
		IORING_OP_ASYNC_CANCEL,
	};
	unsigned int opcode = ops[rnd_modulo_u32(4)];
	struct iou_sqe *sqe;
	int slot;

	sqe = iou_add(ctx, ring, opcode, IOU_FD_NONE, 0, &slot);
	if (!sqe)
		return -1;
	if (opcode == IORING_OP_NOP)
		sqe->op_flags = 1U << 20;
	else if (opcode == IORING_OP_ASYNC_CANCEL)
		sqe->op_flags = 1U << 20;
	/* A timeout of no timespecs, and an opcode nobody has. */
	{
		int tail = iou_add_nop(ctx, ring, 0);

		return tail >= 0 ? tail : slot;
	}
}

static int add_futex(struct iou_ctx *ctx, struct iou_ring *ring,
		     unsigned int opcode, unsigned int which, uint64_t val)
{
	struct iou_sqe *sqe;
	int slot;

	sqe = iou_add(ctx, ring, opcode, IOU_FD_NONE, 0, &slot);
	if (!sqe)
		return -1;
	sqe->fd = FUTEX2_SIZE_U32 | FUTEX2_PRIVATE;
	sqe->addr = (uint64_t)(uintptr_t)iou_futex_word(ctx, which);
	sqe->off = val;
	sqe->addr3 = 0xffffffffU;
	return slot;
}

static void core_io(struct iou_ctx *ctx)
{
	struct iou_ring *ring = &ctx->rings[0];
	struct iou_sqe *sqe;
	struct iovec *iov;
	uint64_t off = ((ctx->variant >> 4) & 7) * 4096ULL;
	int slot, slots[3] = { -1, -1, -1 };
	bool fsync = ONE_IN(16);

	if (!iou_batch_begin(ctx, ring, false))
		return;
	/* A single writer at its own offset, read back down the link:
	 * the pattern is determined, so the CQE reader judges it. */
	iou_add_write(ctx, ring, IOSQE_IO_LINK, ctx->file, off, 256, 0x31);
	slots[0] = iou_add_read_pattern(ctx, ring, 0, ctx->file, off, 256,
					0x31);
	sqe = iou_add(ctx, ring, IORING_OP_WRITEV, IOU_FD_NONE, IOSQE_IO_LINK,
		      &slot);
	if (sqe) {
		iov = (struct iovec *)(iou_slot_mem(ctx, slot) + IOU_MEM_IOV);
		iou_pattern_fill(iou_slot_mem(ctx, slot) + IOU_MEM_DATA, 256,
				 0x77);
		iov[0].iov_base = iou_slot_mem(ctx, slot) + IOU_MEM_DATA;
		iov[0].iov_len = 128;
		iov[1].iov_base = iou_slot_mem(ctx, slot) + IOU_MEM_DATA + 128;
		iov[1].iov_len = 128;
		sqe->fd = ctx->memfd;
		sqe->off = off;
		sqe->addr = (uint64_t)(uintptr_t)iov;
		sqe->len = 2;
	}
	sqe = iou_add(ctx, ring, IORING_OP_READV, IOU_FD_NONE, 0, &slot);
	if (sqe) {
		iov = (struct iovec *)(iou_slot_mem(ctx, slot) + IOU_MEM_IOV);
		iov[0].iov_base = iou_slot_mem(ctx, slot) + IOU_MEM_DATA;
		iov[0].iov_len = 256;
		sqe->fd = ctx->memfd;
		sqe->off = off;
		sqe->addr = (uint64_t)(uintptr_t)iov;
		sqe->len = 1;
		ctx->slots[slot].pattern_len = 256;
		ctx->slots[slot].pattern_seed = 0x77;
		slots[1] = slot;
	}
	if (ctx->variant & 0x10)
		slots[2] = iou_add_invalid(ctx, ring);
	/* Rare: ring close waits for io-wq storage work and the alarm
	 * cannot break it, so an fsync an invocation prices the fleet. */
	sqe = fsync ? iou_add(ctx, ring, IORING_OP_FSYNC, IOU_FD_NONE,
			      IOSQE_ASYNC, &slot) : NULL;
	if (sqe) {
		sqe->fd = ctx->file;
		sqe->op_flags = RAND_BOOL() ? IORING_FSYNC_DATASYNC : 0;
	}
	sqe = iou_add(ctx, ring, IORING_OP_SYNC_FILE_RANGE, IOU_FD_NONE, 0,
		      &slot);
	if (sqe) {
		sqe->fd = ctx->file;
		sqe->off = off;
		sqe->len = 256;
		sqe->op_flags = SYNC_FILE_RANGE_WRITE;
	}
	sqe = iou_ring_room(ctx, ring, IORING_OP_FADVISE,
			    slots[2] >= 0 ? 0 : 2) ?
		iou_add(ctx, ring, IORING_OP_FADVISE, IOU_FD_NONE, 0, &slot) :
		NULL;
	if (sqe) {
		sqe->fd = ctx->file;
		sqe->off = off;
		sqe->addr = 4096;
		sqe->op_flags = POSIX_FADV_WILLNEED;
	}
	if (slots[2] < 0)
		slots[2] = iou_add_invalid(ctx, ring);
	iou_batch_submit(ctx, ring);
	/* The reads and the invalid's tail, not the fsync. */
	iou_wait_slots(ctx, slots, 3, 8);
}

struct parked {
	int poll_pipe, timeout, futex, poll_event, poll_timer;
};

static void core_park(struct iou_ctx *ctx, struct parked *parked)
{
	struct iou_ring *ring = &ctx->rings[0];
	struct iou_sqe *sqe;
	int slot, head, link_timeout = -1;

	memset(parked, -1, sizeof(*parked));
	if (!iou_batch_begin(ctx, ring, false))
		return;
	parked->poll_pipe = iou_add_poll(ctx, ring, 0, ctx->park_fds[0],
					 POLLIN, false);
	parked->timeout = iou_add_timeout(ctx, ring, 0, 300000000ULL, 0, 0);
	parked->futex = add_futex(ctx, ring, IORING_OP_FUTEX_WAIT, 0, 0);
	parked->poll_event = iou_add_poll(ctx, ring, 0, ctx->eventfd,
					  POLLIN, true);
	parked->poll_timer = iou_add_poll(ctx, ring, 0, ctx->timerfd,
					  POLLIN, false);
	iou_add_timeout(ctx, ring, 0, 1000000, IORING_TIMEOUT_MULTISHOT, 3);
	head = iou_add_poll(ctx, ring, IOSQE_IO_LINK, ctx->pipe2_fds[0],
			    POLLIN, false);
	if (head >= 0) {
		sqe = iou_add(ctx, ring, IORING_OP_LINK_TIMEOUT, IOU_FD_NONE,
			      0, &slot);
		if (sqe) {
			struct timespec *ts = (struct timespec *)
				(iou_slot_mem(ctx, slot) + IOU_MEM_AUX);

			ts->tv_sec = 0;
			ts->tv_nsec = 2000000;
			sqe->len = 1;
			sqe->addr = (uint64_t)(uintptr_t)ts;
			link_timeout = slot;
		}
	}
	iou_batch_submit(ctx, ring);
	/* The multishot poll meets data, not just a cancel. */
	if (ctx->eventfd >= 0) {
		uint64_t one = 1;

		ctx->direct_calls++;
		(void)!write(ctx->eventfd, &one, sizeof(one));
	}
	iou_wait_slots(ctx, &link_timeout, 1, 8);
}

static void core_cancel(struct iou_ctx *ctx, const struct parked *parked)
{
	struct iou_ring *ring = &ctx->rings[0];
	struct iou_sqe *sqe;
	int slot;

	if (!iou_batch_begin(ctx, ring, false))
		return;
	/* The forms rotate over the parked heads: by user_data, by fd
	 * and by opcode, none of them reaching a link tail. */
	if (ctx->variant & 4) {
		if (parked->futex >= 0)
			iou_add_cancel(ctx, ring, IORING_ASYNC_CANCEL_USERDATA,
				       iou_cookie_of(ctx, parked->futex), -1, 0);
		iou_add_cancel(ctx, ring,
			       IORING_ASYNC_CANCEL_OP | IORING_ASYNC_CANCEL_ALL,
			       0, -1, IORING_OP_POLL_ADD);
	} else {
		if (parked->poll_pipe >= 0)
			iou_add_cancel(ctx, ring, IORING_ASYNC_CANCEL_USERDATA,
				       iou_cookie_of(ctx, parked->poll_pipe),
				       -1, 0);
		iou_add_cancel(ctx, ring,
			       IORING_ASYNC_CANCEL_FD | IORING_ASYNC_CANCEL_ALL,
			       0, ctx->eventfd, 0);
		iou_add_cancel(ctx, ring,
			       IORING_ASYNC_CANCEL_OP | IORING_ASYNC_CANCEL_ALL,
			       0, -1, IORING_OP_FUTEX_WAIT);
	}
	if (parked->timeout >= 0) {
		sqe = iou_add(ctx, ring, IORING_OP_TIMEOUT_REMOVE,
			      IOU_FD_NONE, 0, &slot);
		if (sqe) {
			sqe->addr = iou_cookie_of(ctx, parked->timeout);
			if (ctx->variant & 1) {
				/* Update it to arm's length instead,
				 * and let the teardown find it parked. */
				struct timespec *ts = (struct timespec *)
					(iou_slot_mem(ctx, slot) + IOU_MEM_AUX);

				ts->tv_sec = 0;
				ts->tv_nsec = 250000000;
				sqe->off = (uint64_t)(uintptr_t)ts;
				sqe->op_flags = IORING_TIMEOUT_UPDATE;
			}
		}
	}
	if (parked->poll_timer >= 0) {
		sqe = iou_add(ctx, ring, IORING_OP_POLL_REMOVE, IOU_FD_NONE,
			      0, &slot);
		if (sqe) {
			sqe->addr = iou_cookie_of(ctx, parked->poll_timer);
			if (ctx->variant & 2) {
				sqe->len = IORING_POLL_UPDATE_EVENTS;
				sqe->op_flags = iou_poll_events(POLLIN | POLLERR);
			}
		}
	}
	/* Skip-success only where no drain follows it on this ring. */
	if (ctx->plan.teardown != IOU_TEAR_DRAIN &&
	    ctx->plan.teardown != IOU_TEAR_DEFERRED)
		iou_add_nop(ctx, ring, IOSQE_CQE_SKIP_SUCCESS);
	iou_batch_submit(ctx, ring);
	iou_wait_batch(ctx, ring, 8);
}

static void core_tail(struct iou_ctx *ctx)
{
	struct iou_ring *ring = &ctx->rings[0];
	struct iou_sqe *sqe;
	struct timespec now;
	unsigned int parked = iou_ledger_live(&ctx->ledger);
	int slot, slots[2] = { -1, -1 };

	if (!iou_batch_begin(ctx, ring, false))
		return;
	sqe = iou_add(ctx, ring, IORING_OP_FUTEX_WAITV, IOU_FD_NONE, 0, &slot);
	if (sqe) {
		/* struct futex_waitv: val, uaddr, flags, reserved. */
		uint64_t *waiters = (uint64_t *)(iou_slot_mem(ctx, slot) +
						 IOU_MEM_AUX);
		unsigned int i;

		for (i = 0; i < 2; i++) {
			waiters[i * 3] = 0;
			waiters[i * 3 + 1] =
				(uint64_t)(uintptr_t)iou_futex_word(ctx, 2 + i);
			waiters[i * 3 + 2] = FUTEX2_SIZE_U32 | FUTEX2_PRIVATE;
		}
		sqe->fd = 0;
		sqe->addr = (uint64_t)(uintptr_t)waiters;
		sqe->len = 2;
	}
	add_futex(ctx, ring, IORING_OP_FUTEX_WAKE, 2, 1);
	iou_add_timeout(ctx, ring, 0, 1000000,
			IORING_TIMEOUT_IMMEDIATE_ARG |
			(ctx->variant & 8 ? IORING_TIMEOUT_BOOTTIME : 0), 0);
	clock_gettime(CLOCK_MONOTONIC, &now);
	slots[0] = iou_add_timeout(ctx, ring, 0,
			(uint64_t)now.tv_sec * 1000000000ULL + now.tv_nsec +
				2000000,
			IORING_TIMEOUT_ABS | IORING_TIMEOUT_ETIME_SUCCESS, 0);
	/* A hardlink past a failure, where a link would cancel. */
	slot = iou_add_read_pattern(ctx, ring, IOSQE_IO_HARDLINK,
				    ctx->pipe_fds[1], 0, 16, 0);
	if (slot >= 0)
		ctx->slots[slot].pattern_len = 0;
	slots[1] = iou_add_nop(ctx, ring, IOSQE_ASYNC);
	/* A drain behind parked work holds everything after it in
	 * the defer list too; that shape is the teardown's. */
	if (!parked && !ring->skip_used)
		iou_add_nop(ctx, ring, IOSQE_IO_DRAIN);
	iou_batch_submit(ctx, ring);
	/* Not the waitv: its wake can win the race to arm it. */
	iou_wait_slots(ctx, slots, 2, 8);
}

void iou_scenario_core(struct iou_ctx *ctx)
{
	struct parked parked;

	core_io(ctx);
	core_park(ctx, &parked);
	core_cancel(ctx, &parked);
	core_tail(ctx);
}
