/*
 * io_uring_churn WAITID and exit teardown: a helper forked before
 * any ring or object, which leaves a ring of its own parked and
 * exits on it.  The child waits on its own pid only, and reaps it
 * whatever the ring did.
 */

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include "io-uring-churn-internal.h"
#include "shm.h"
#include "utils.h"

/* In the helper.  Its own context and arena, so nothing it writes
 * is the child's; the ring is left with parked work and never
 * closed, which is the exit path under test. */
static void helper_run(pid_t parent)
{
	struct iou_ctx ctx;
	int pipe_fds[2];

	prctl(PR_SET_PDEATHSIG, SIGKILL);
	if (getppid() != parent)
		_exit(3);
	/* Long enough for the child to park its WAITID first. */
	nanosleep(&(struct timespec){ 0, 4000000 }, NULL);
	memset(&ctx, 0, sizeof(ctx));
	clock_gettime(CLOCK_MONOTONIC, &ctx.start);
	ctx.generation = 0x5eed;
	ctx.batch_budget = IOU_MAX_BATCHES;
	ctx.sqe_budget = IOU_MAX_SQES;
	ctx.arena_sz = 512 * 1024;
	ctx.arena = mmap(NULL, ctx.arena_sz, PROT_READ | PROT_WRITE,
			 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ctx.helper = -1;
	ctx.quiet = true;	/* its CQEs are never read */
	if (ctx.arena == MAP_FAILED || pipe2(pipe_fds, O_CLOEXEC) != 0)
		_exit(3);
	iou_ledger_init(&ctx.ledger);
	if (!iou_ring_create(&ctx, 0, 0, 8, 0, -1))
		_exit(4);
	if (iou_batch_begin(&ctx, &ctx.rings[0], false)) {
		iou_add_poll(&ctx, &ctx.rings[0], 0, pipe_fds[0], POLLIN,
			     false);
		iou_add_timeout(&ctx, &ctx.rings[0], 0, 500000000ULL, 0, 0);
		iou_add_nop(&ctx, &ctx.rings[0], IOSQE_ASYNC);
		iou_batch_submit(&ctx, &ctx.rings[0]);
	}
	_exit(7);
}

bool iou_helper_fork(struct iou_ctx *ctx)
{
	pid_t parent = getpid(), pid;

	ctx->direct_calls++;
	pid = fork();
	if (pid == 0)
		helper_run(parent);
	if (pid < 0)
		return false;
	ctx->helper = pid;
	IOU_BUMP(helpers_forked, 1);
	return true;
}

void iou_helper_reap(struct iou_ctx *ctx)
{
	unsigned int i;
	int status;

	if (ctx->helper <= 0 || ctx->helper_reaped)
		return;
	while (waitpid_eintr(ctx->helper, &status, WNOHANG) == 0) {
		if (!iou_remaining_ms(ctx))
			break;
		nanosleep(&(struct timespec){ 0, 500000 }, NULL);
	}
	if (waitpid_eintr(ctx->helper, &status, WNOHANG) != 0)
		goto reaped;
	kill(ctx->helper, SIGKILL);
	/* Bounded past the deadline: a D-state helper exit must not
	 * wedge the child past its alarm on a blocking waitpid. */
	for (i = 0; i < 10; i++) {
		if (waitpid_eintr(ctx->helper, &status, WNOHANG) != 0)
			goto reaped;
		nanosleep(&(struct timespec){ 0, 500000 }, NULL);
	}
	/* PDEATHSIG takes it with the child, which exits for it. */
	IOU_BUMP(helpers_unreaped, 1);
	ctx->recycle_child = true;
	return;
reaped:
	ctx->helper_reaped = true;
	IOU_BUMP(helpers_reaped, 1);
}

static int add_waitid(struct iou_ctx *ctx, unsigned int options)
{
	struct iou_sqe *sqe;
	int slot;

	sqe = iou_add(ctx, &ctx->rings[0], IORING_OP_WAITID, IOU_FD_NONE, 0,
		      &slot);
	if (!sqe)
		return -1;
	sqe->fd = ctx->helper;
	sqe->len = P_PID;
	sqe->file_index = options;
	sqe->off = (uint64_t)(uintptr_t)(iou_slot_mem(ctx, slot) +
					  IOU_MEM_AUX);
	return slot;
}

void iou_scenario_waitid(struct iou_ctx *ctx)
{
	struct iou_ring *ring = &ctx->rings[0];
	int slot;

	if (ctx->helper <= 0)
		return;
	if (iou_batch_begin(ctx, ring, false)) {
		/* A peek first, down no link: it parks until the
		 * helper's exit, which is what the wait is for. */
		slot = add_waitid(ctx, WEXITED | WNOWAIT);
		iou_add_poll(ctx, ring, 0, ctx->park_fds[0], POLLIN, false);
		iou_add_timeout(ctx, ring, 0, 5000000, 0, 0);
		iou_batch_submit(ctx, ring);
		/* The WAITID alone: the poll beside it never fires. */
		iou_wait_slots(ctx, &slot, 1, 15);
	}
	if (!iou_batch_begin(ctx, ring, false))
		return;
	slot = add_waitid(ctx, WEXITED);
	iou_add_nop(ctx, ring, IOSQE_ASYNC);
	iou_add_invalid(ctx, ring);
	iou_batch_submit(ctx, ring);
	iou_wait_slots(ctx, &slot, 1, 8);
	if (slot >= 0 && ctx->slots[slot].res_seen &&
	    ctx->slots[slot].res == 0) {
		ctx->helper_reaped = true;
		IOU_BUMP(helpers_reaped, 1);
	}
}
