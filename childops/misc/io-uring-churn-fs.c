/*
 * io_uring_churn filesystem: installers in their own epoch, metadata,
 * the *AT family down a hardlink chain, fixed tables, splice and tee.
 * Names are the invocation's under its scratch dirfd.
 */

#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>

#include "io-uring-churn-internal.h"
#include "random.h"
#include "shm.h"

#include "kernel/falloc.h"
#include "kernel/fcntl.h"

static char *slot_name(struct iou_ctx *ctx, int slot, unsigned int off,
		       const char *suffix)
{
	char *name = iou_slot_mem(ctx, slot) + off;

	snprintf(name, 128, "%s%s", ctx->prefix, suffix);
	return name;
}

static void fs_installers(struct iou_ctx *ctx)
{
	struct iou_ring *ring = &ctx->rings[0];
	struct iou_sqe *sqe;
	int slot;

	if (!iou_batch_begin(ctx, ring, false))
		return;
	sqe = iou_add(ctx, ring, IORING_OP_OPENAT, IOU_FD_INSTALLER,
		      IOSQE_IO_LINK, &slot);
	if (sqe) {
		sqe->fd = ctx->dirfd;
		sqe->addr = (uint64_t)(uintptr_t)slot_name(ctx, slot,
							    IOU_MEM_NAME, "f");
		sqe->op_flags = O_RDWR | O_CLOEXEC;
		ctx->slots[slot].adopt = IOU_ADOPT_RES;
	}
	/* The link tail, so the invalid's tail fits an SQ8. */
	sqe = iou_add(ctx, ring, IORING_OP_OPENAT2, IOU_FD_NONE, 0, &slot);
	if (sqe) {
		struct trinity_open_how *how = (struct trinity_open_how *)
			(iou_slot_mem(ctx, slot) + IOU_MEM_AUX);

		how->flags = O_CREAT | O_RDWR;
		how->mode = 0600;
		how->resolve = TRINITY_RESOLVE_BENEATH;
		sqe->fd = ctx->dirfd;
		sqe->addr = (uint64_t)(uintptr_t)slot_name(ctx, slot,
							    IOU_MEM_NAME, "o2");
		sqe->off = (uint64_t)(uintptr_t)how;
		sqe->len = sizeof(*how);
		sqe->file_index = 9;	/* direct slot 8 */
	}
	sqe = iou_add(ctx, ring, IORING_OP_OPENAT, IOU_FD_NONE, IOSQE_ASYNC,
		      &slot);
	if (sqe) {
		sqe->fd = ctx->dirfd;
		sqe->addr = (uint64_t)(uintptr_t)slot_name(ctx, slot,
							    IOU_MEM_NAME, "f");
		sqe->op_flags = O_RDONLY;
		sqe->file_index = IORING_FILE_INDEX_ALLOC;
	}
	sqe = iou_add(ctx, ring, IORING_OP_PIPE, IOU_FD_INSTALLER, 0, &slot);
	if (sqe) {
		sqe->fd = 0;
		sqe->addr = (uint64_t)(uintptr_t)(iou_slot_mem(ctx, slot) +
						   IOU_MEM_DATA);
		sqe->op_flags = O_CLOEXEC | O_NONBLOCK;
		ctx->slots[slot].adopt = IOU_ADOPT_PIPE;
	}
	sqe = iou_add(ctx, ring, IORING_OP_PIPE, IOU_FD_NONE, 0, &slot);
	if (sqe) {
		sqe->fd = 0;
		sqe->addr = (uint64_t)(uintptr_t)(iou_slot_mem(ctx, slot) +
						   IOU_MEM_DATA);
		sqe->op_flags = O_NONBLOCK;
		sqe->file_index = 11;	/* direct slots 10 and 11 */
	}
	sqe = iou_add(ctx, ring, IORING_OP_FIXED_FD_INSTALL,
		      IOU_FD_INSTALLER, IOSQE_FIXED_FILE, &slot);
	if (sqe) {
		sqe->fd = 0;
		sqe->op_flags = ctx->variant & 1 ? IORING_FIXED_FD_NO_CLOEXEC
						  : 0;
		ctx->slots[slot].adopt = IOU_ADOPT_RES;
	}
	iou_add_invalid(ctx, ring);
	iou_batch_submit(ctx, ring);
	iou_settle(ctx, 8);
}

static void fs_meta(struct iou_ctx *ctx)
{
	struct iou_ring *ring = &ctx->rings[0];
	struct iou_sqe *sqe;
	int slot;
	/* The slot's aux, not a truncated path to somewhere else. */
	size_t sl = strlen(ctx->scratch), pl = strlen(ctx->prefix);
	bool xpath = sl + pl + 3 < 700;
	char path[700];

	if (xpath) {
		memcpy(path, ctx->scratch, sl);
		path[sl] = '/';
		memcpy(path + sl + 1, ctx->prefix, pl);
		memcpy(path + sl + 1 + pl, "f", 2);
	}

	if (!iou_batch_begin(ctx, ring, false))
		return;
	sqe = iou_add(ctx, ring, IORING_OP_STATX, IOU_FD_NONE, 0, &slot);
	if (sqe) {
		sqe->fd = ctx->dirfd;
		sqe->addr = (uint64_t)(uintptr_t)slot_name(ctx, slot,
							    IOU_MEM_NAME, "f");
		sqe->off = (uint64_t)(uintptr_t)(iou_slot_mem(ctx, slot) +
						  IOU_MEM_AUX);
		sqe->len = 0xfff;	/* STATX_BASIC_STATS and friends */
		sqe->op_flags = AT_SYMLINK_NOFOLLOW;
	}
	sqe = iou_add(ctx, ring, IORING_OP_FALLOCATE, IOU_FD_NONE, 0, &slot);
	if (sqe) {
		sqe->fd = ctx->tmpfile;
		sqe->off = 0;
		sqe->addr = 16384;
		sqe->len = FALLOC_FL_KEEP_SIZE;
	}
	sqe = iou_add(ctx, ring, IORING_OP_FTRUNCATE, IOU_FD_NONE,
		      IOSQE_ASYNC, &slot);
	if (sqe) {
		sqe->fd = ctx->tmpfile;
		sqe->off = 8192;
	}
	sqe = iou_add(ctx, ring, IORING_OP_MADVISE, IOU_FD_NONE, 0, &slot);
	if (sqe) {
		sqe->addr = (uint64_t)(uintptr_t)ctx->advice;
		sqe->off = ctx->advice_sz;
		sqe->op_flags = ctx->variant & 2 ? MADV_DONTNEED : MADV_WILLNEED;
	}
	/* xattrs, by fd and by the one absolute path this op knows. */
	sqe = iou_add(ctx, ring, IORING_OP_FSETXATTR, IOU_FD_NONE,
		      IOSQE_IO_LINK, &slot);
	if (sqe) {
		char *mem = iou_slot_mem(ctx, slot);

		snprintf(mem + IOU_MEM_NAME, 128, "user.trinity");
		memcpy(mem + IOU_MEM_DATA, "churn", 5);
		sqe->fd = ctx->file;
		sqe->addr = (uint64_t)(uintptr_t)(mem + IOU_MEM_NAME);
		sqe->off = (uint64_t)(uintptr_t)(mem + IOU_MEM_DATA);
		sqe->len = 5;
	}
	sqe = iou_add(ctx, ring, IORING_OP_FGETXATTR, IOU_FD_NONE, 0, &slot);
	if (sqe) {
		char *mem = iou_slot_mem(ctx, slot);

		snprintf(mem + IOU_MEM_NAME, 128, "user.trinity");
		sqe->fd = ctx->file;
		sqe->addr = (uint64_t)(uintptr_t)(mem + IOU_MEM_NAME);
		sqe->off = (uint64_t)(uintptr_t)(mem + IOU_MEM_DATA);
		sqe->len = 64;
	}
	sqe = xpath ? iou_add(ctx, ring, IORING_OP_SETXATTR, IOU_FD_NONE,
			      IOSQE_IO_HARDLINK, &slot) : NULL;
	if (sqe) {
		char *mem = iou_slot_mem(ctx, slot);

		snprintf(mem + IOU_MEM_NAME, 128, "user.trinity2");
		memcpy(mem + IOU_MEM_DATA, "ring", 4);
		memcpy(mem + IOU_MEM_AUX, path, sl + pl + 3);
		sqe->addr = (uint64_t)(uintptr_t)(mem + IOU_MEM_NAME);
		sqe->off = (uint64_t)(uintptr_t)(mem + IOU_MEM_DATA);
		sqe->len = 4;
		sqe->addr3 = (uint64_t)(uintptr_t)(mem + IOU_MEM_AUX);
	}
	sqe = xpath ? iou_add(ctx, ring, IORING_OP_GETXATTR, IOU_FD_NONE, 0,
			      &slot) : NULL;
	if (sqe) {
		char *mem = iou_slot_mem(ctx, slot);

		snprintf(mem + IOU_MEM_NAME, 128, "user.trinity2");
		memcpy(mem + IOU_MEM_AUX, path, sl + pl + 3);
		sqe->addr = (uint64_t)(uintptr_t)(mem + IOU_MEM_NAME);
		sqe->off = (uint64_t)(uintptr_t)(mem + IOU_MEM_DATA);
		sqe->len = 64;
		sqe->addr3 = (uint64_t)(uintptr_t)(mem + IOU_MEM_AUX);
	}
	iou_batch_submit(ctx, ring);
	iou_wait_batch(ctx, ring, 8);
}

/* The *AT family down one hardlink chain: every one is forced async,
 * so unlinked they would race each other in io-wq, and a plain link
 * would cancel the rest on the first failure. */
static void fs_at(struct iou_ctx *ctx)
{
	struct iou_ring *ring = &ctx->rings[0];
	struct iou_sqe *sqe;
	int slot;

	if (!iou_batch_begin(ctx, ring, false))
		return;
	sqe = iou_add(ctx, ring, IORING_OP_MKDIRAT, IOU_FD_NONE,
		      IOSQE_IO_HARDLINK, &slot);
	if (sqe) {
		sqe->fd = ctx->dirfd;
		sqe->addr = (uint64_t)(uintptr_t)slot_name(ctx, slot,
							    IOU_MEM_NAME, "d");
		sqe->len = 0700;
	}
	sqe = iou_add(ctx, ring, IORING_OP_SYMLINKAT, IOU_FD_NONE,
		      IOSQE_IO_HARDLINK, &slot);
	if (sqe) {
		sqe->fd = ctx->dirfd;
		sqe->addr = (uint64_t)(uintptr_t)slot_name(ctx, slot,
							    IOU_MEM_NAME, "f");
		sqe->off = (uint64_t)(uintptr_t)slot_name(ctx, slot,
							   IOU_MEM_NAME2, "s");
	}
	sqe = iou_add(ctx, ring, IORING_OP_LINKAT, IOU_FD_NONE,
		      IOSQE_IO_HARDLINK, &slot);
	if (sqe) {
		sqe->fd = ctx->dirfd;
		sqe->len = ctx->dirfd;
		sqe->addr = (uint64_t)(uintptr_t)slot_name(ctx, slot,
							    IOU_MEM_NAME, "f");
		sqe->off = (uint64_t)(uintptr_t)slot_name(ctx, slot,
							   IOU_MEM_NAME2, "h");
	}
	sqe = iou_add(ctx, ring, IORING_OP_RENAMEAT, IOU_FD_NONE,
		      IOSQE_IO_HARDLINK, &slot);
	if (sqe) {
		sqe->fd = ctx->dirfd;
		sqe->len = ctx->dirfd;
		sqe->addr = (uint64_t)(uintptr_t)slot_name(ctx, slot,
							    IOU_MEM_NAME, "h");
		sqe->off = (uint64_t)(uintptr_t)slot_name(ctx, slot,
							   IOU_MEM_NAME2, "r");
		sqe->op_flags = ctx->variant & 4 ? 1 : 0; /* RENAME_NOREPLACE */
	}
	sqe = iou_add(ctx, ring, IORING_OP_UNLINKAT, IOU_FD_NONE,
		      IOSQE_IO_HARDLINK, &slot);
	if (sqe) {
		sqe->fd = ctx->dirfd;
		sqe->addr = (uint64_t)(uintptr_t)slot_name(ctx, slot,
							    IOU_MEM_NAME, "r");
	}
	sqe = iou_add(ctx, ring, IORING_OP_UNLINKAT, IOU_FD_NONE, 0, &slot);
	if (sqe) {
		sqe->fd = ctx->dirfd;
		sqe->addr = (uint64_t)(uintptr_t)slot_name(ctx, slot,
							    IOU_MEM_NAME, "d");
		sqe->op_flags = AT_REMOVEDIR;
	}
	iou_add_nop(ctx, ring, IOSQE_IO_DRAIN);
	iou_batch_submit(ctx, ring);
	iou_wait_batch(ctx, ring, 8);
}

static void fs_fixed(struct iou_ctx *ctx)
{
	struct iou_ring *ring = &ctx->rings[0];
	struct iou_sqe *sqe;
	struct iovec *iov;
	int slot, *fds;
	unsigned int base = (ctx->variant >> 6) & 3, buf;

	if (!iou_batch_begin(ctx, ring, false))
		return;
	iou_pattern_fill(ctx->regbuf + base * 4096, 256, 0x41);
	sqe = iou_add(ctx, ring, IORING_OP_WRITE_FIXED, IOU_FD_NONE,
		      IOSQE_FIXED_FILE | IOSQE_IO_LINK, &slot);
	if (sqe) {
		sqe->fd = 0;
		sqe->off = 8192;
		sqe->addr = (uint64_t)(uintptr_t)(ctx->regbuf + base * 4096);
		sqe->len = 256;
		sqe->buf_index = IOU_BUF_INDEX(base);
	}
	sqe = iou_add(ctx, ring, IORING_OP_READ_FIXED, IOU_FD_NONE,
		      IOSQE_FIXED_FILE, &slot);
	if (sqe) {
		sqe->fd = 0;
		sqe->off = 8192;
		buf = (base + 1) & 3;
		sqe->addr = (uint64_t)(uintptr_t)(ctx->regbuf + buf * 4096);
		sqe->len = 256;
		sqe->buf_index = IOU_BUF_INDEX(buf);
	}
	sqe = iou_add(ctx, ring, IORING_OP_WRITEV_FIXED, IOU_FD_NONE,
		      IOSQE_IO_HARDLINK, &slot);
	if (sqe) {
		iov = (struct iovec *)(iou_slot_mem(ctx, slot) + IOU_MEM_IOV);
		buf = (base + 2) & 3;
		iov[0].iov_base = ctx->regbuf + buf * 4096;
		iov[0].iov_len = 128;
		sqe->fd = ctx->memfd;
		sqe->off = 8192;
		sqe->addr = (uint64_t)(uintptr_t)iov;
		sqe->len = 1;
		sqe->buf_index = IOU_BUF_INDEX(buf);
	}
	sqe = iou_add(ctx, ring, IORING_OP_READV_FIXED, IOU_FD_NONE, 0, &slot);
	if (sqe) {
		iov = (struct iovec *)(iou_slot_mem(ctx, slot) + IOU_MEM_IOV);
		buf = (base + 3) & 3;
		iov[0].iov_base = ctx->regbuf + buf * 4096;
		iov[0].iov_len = 128;
		sqe->fd = ctx->memfd;
		sqe->off = 8192;
		sqe->addr = (uint64_t)(uintptr_t)iov;
		sqe->len = 1;
		sqe->buf_index = IOU_BUF_INDEX(buf);
	}
	sqe = iou_add(ctx, ring, IORING_OP_FILES_UPDATE, IOU_FD_NONE, 0,
		      &slot);
	if (sqe) {
		/* Sacrificial slots only: slot 8 is skipped, not cleared,
		 * so the direct close below meets the openat2. */
		fds = (int *)(iou_slot_mem(ctx, slot) + IOU_MEM_DATA);
		fds[0] = ctx->memfd;
		fds[1] = -1;
		fds[2] = IORING_REGISTER_FILES_SKIP;
		sqe->off = 6;
		sqe->addr = (uint64_t)(uintptr_t)fds;
		sqe->len = 3;
	}
	sqe = iou_add(ctx, ring, IORING_OP_CLOSE, IOU_FD_NONE, 0, &slot);
	if (sqe) {
		sqe->fd = 0;
		sqe->file_index = 9;	/* direct slot 8, the openat2 */
	}
	iou_batch_submit(ctx, ring);
	iou_wait_batch(ctx, ring, 8);
}

static void fs_splice(struct iou_ctx *ctx)
{
	struct iou_ring *ring = &ctx->rings[0];
	struct iou_sqe *sqe;
	uint64_t one = 1;
	int slot, dupfd, index;

	if (ctx->pipe_fds[1] >= 0) {
		ctx->direct_calls++;
		(void)!write(ctx->pipe_fds[1], "splice-me-please", 16);
	}
	if (ctx->eventfd >= 0) {
		ctx->direct_calls++;
		(void)!write(ctx->eventfd, &one, sizeof(one));
	}
	if (!iou_batch_begin(ctx, ring, false))
		return;
	sqe = iou_add(ctx, ring, IORING_OP_SPLICE, IOU_FD_NONE,
		      IOSQE_IO_HARDLINK, &slot);
	if (sqe) {
		sqe->fd = ctx->pipe2_fds[1];
		sqe->off = (uint64_t)-1;
		sqe->addr = (uint64_t)-1;
		sqe->len = 16;
		sqe->file_index = ctx->pipe_fds[0];
		sqe->op_flags = SPLICE_F_NONBLOCK;
	}
	sqe = iou_add(ctx, ring, IORING_OP_TEE, IOU_FD_NONE, 0, &slot);
	if (sqe) {
		sqe->fd = ctx->pipe_fds[1];
		sqe->len = 16;
		sqe->file_index = ctx->pipe2_fds[0];
		sqe->op_flags = SPLICE_F_NONBLOCK;
	}
	sqe = iou_add(ctx, ring, IORING_OP_EPOLL_CTL, IOU_FD_NONE,
		      IOSQE_IO_HARDLINK, &slot);
	if (sqe) {
		struct epoll_event *ev = (struct epoll_event *)
			(iou_slot_mem(ctx, slot) + IOU_MEM_AUX);

		ev->events = EPOLLIN;
		ev->data.fd = ctx->eventfd;
		sqe->fd = ctx->epoll;
		sqe->off = ctx->eventfd;
		sqe->len = EPOLL_CTL_ADD;
		sqe->addr = (uint64_t)(uintptr_t)ev;
	}
	sqe = iou_add(ctx, ring, IORING_OP_EPOLL_WAIT, IOU_FD_NONE, 0, &slot);
	if (sqe) {
		sqe->fd = ctx->epoll;
		sqe->addr = (uint64_t)(uintptr_t)(iou_slot_mem(ctx, slot) +
						   IOU_MEM_AUX);
		sqe->len = 4;
	}
	/* A normal CLOSE of a dup made for it, no installer live. */
	ctx->direct_calls++;
	dupfd = ctx->file >= 0 ? dup(ctx->file) : -1;
	index = iou_hold_fd(ctx, dupfd);
	if (index >= 0) {
		sqe = iou_add(ctx, ring, IORING_OP_CLOSE, IOU_FD_CLOSER,
			      IOSQE_ASYNC, &slot);
		if (sqe) {
			sqe->fd = dupfd;
			ctx->slots[slot].close_index = index;
		}
	}
	iou_add_invalid(ctx, ring);
	iou_batch_submit(ctx, ring);
	iou_settle(ctx, 8);
}

void iou_scenario_fs(struct iou_ctx *ctx)
{
	const int files[] = { ctx->file, ctx->tmpfile, ctx->pipe_fds[0],
			      ctx->pipe_fds[1], ctx->eventfd, ctx->memfd };

	iou_register_tables(ctx, &ctx->rings[0], files, 6);
	fs_installers(ctx);
	fs_meta(ctx);
	fs_at(ctx);
	fs_fixed(ctx);
	fs_splice(ctx);
}
