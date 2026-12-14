/*
 * io_uring_churn network scenario: the MSG forms and SCM_RIGHTS on
 * a socketpair, SEND_ZC on TCP (AF_UNIX lacks SOCK_SUPPORT_ZC),
 * socket URING_CMD, accept/connect/socket/bind, multishot receives
 * and provided buffers.  Every socket is the invocation's.
 */

#include <fcntl.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

#include "io-uring-churn-internal.h"
#include "random.h"
#include "shm.h"

static struct msghdr *slot_msg(struct iou_ctx *ctx, int slot,
			       unsigned int len, bool control)
{
	char *mem = iou_slot_mem(ctx, slot);
	struct iovec *iov = (struct iovec *)(mem + IOU_MEM_IOV);
	struct msghdr *msg = (struct msghdr *)(mem + IOU_MEM_MSG);

	memset(msg, 0, sizeof(*msg));
	iov[0].iov_base = mem + IOU_MEM_DATA;
	iov[0].iov_len = len;
	msg->msg_iov = iov;
	msg->msg_iovlen = 1;
	if (control) {
		msg->msg_control = mem + IOU_MEM_CONTROL;
		msg->msg_controllen = 256;
	}
	return msg;
}

static void net_msg(struct iou_ctx *ctx)
{
	struct iou_ring *ring = &ctx->rings[0];
	struct iou_sqe *sqe;
	int slot, fds[2];
	unsigned int bid;

	if (!iou_batch_begin(ctx, ring, false))
		return;
	sqe = iou_add(ctx, ring, IORING_OP_PROVIDE_BUFFERS, IOU_FD_NONE,
		      IOSQE_IO_HARDLINK, &slot);
	if (sqe) {
		sqe->fd = 4;
		sqe->addr = (uint64_t)(uintptr_t)iou_pbuf_mem(ctx, 0, 1, 0);
		sqe->len = IOU_PBUF_LEN;
		sqe->buf_index = 1;
		for (bid = 0; bid < 4; bid++)
			iou_buf_provide(&ring->groups[1], bid);
	}
	sqe = iou_add(ctx, ring, IORING_OP_SEND, IOU_FD_NONE,
		      IOSQE_IO_HARDLINK, &slot);
	if (sqe) {
		iou_pattern_fill(iou_slot_mem(ctx, slot) + IOU_MEM_DATA, 64,
				 0x51);
		sqe->fd = ctx->pair[1];
		sqe->addr = (uint64_t)(uintptr_t)(iou_slot_mem(ctx, slot) +
						   IOU_MEM_DATA);
		sqe->len = 64;
	}
	sqe = iou_add(ctx, ring, IORING_OP_RECV, IOU_FD_NONE,
		      IOSQE_BUFFER_SELECT | IOSQE_IO_HARDLINK, &slot);
	if (sqe) {
		sqe->fd = ctx->pair[0];
		sqe->len = 64;
		sqe->buf_index = 2;
		sqe->ioprio = IORING_RECVSEND_POLL_FIRST;
		ctx->slots[slot].bgid = 2;
	}
	sqe = iou_add(ctx, ring, IORING_OP_SENDMSG, IOU_FD_NONE,
		      IOSQE_IO_HARDLINK, &slot);
	if (sqe) {
		struct msghdr *msg = slot_msg(ctx, slot, 16, true);
		struct cmsghdr *cmsg = CMSG_FIRSTHDR(msg);

		/* Sacrificial fds only, secondary fields included. */
		fds[0] = ctx->eventfd;
		fds[1] = ctx->memfd;
		msg->msg_controllen = CMSG_SPACE(sizeof(fds));
		cmsg->cmsg_level = SOL_SOCKET;
		cmsg->cmsg_type = SCM_RIGHTS;
		cmsg->cmsg_len = CMSG_LEN(sizeof(fds));
		memcpy(CMSG_DATA(cmsg), fds, sizeof(fds));
		memcpy(iou_slot_mem(ctx, slot) + IOU_MEM_DATA, "rights", 6);
		sqe->fd = ctx->pair[1];
		sqe->addr = (uint64_t)(uintptr_t)msg;
	}
	sqe = iou_add(ctx, ring, IORING_OP_RECVMSG, IOU_FD_INSTALLER, 0,
		      &slot);
	if (sqe) {
		sqe->fd = ctx->pair[0];
		sqe->addr = (uint64_t)(uintptr_t)slot_msg(ctx, slot, 64, true);
		sqe->op_flags = MSG_CMSG_CLOEXEC;
		ctx->slots[slot].adopt = IOU_ADOPT_SCM;
	}
	sqe = iou_add(ctx, ring, IORING_OP_RECV, IOU_FD_NONE,
		      IOSQE_BUFFER_SELECT, &slot);
	if (sqe) {
		/* The legacy group, nothing queued: -EAGAIN by poll
		 * first is as much the surface as a buffer. */
		sqe->fd = ctx->pair[0];
		sqe->len = 32;
		sqe->buf_index = 1;
		sqe->op_flags = MSG_DONTWAIT;
		ctx->slots[slot].bgid = 1;
	}
	iou_batch_submit(ctx, ring);
	iou_settle(ctx, 8);
}

static int add_cmd(struct iou_ctx *ctx, struct iou_ring *ring, int fd,
		   unsigned int cmd_op)
{
	struct iou_sqe *sqe;
	int slot;

	sqe = iou_add(ctx, ring, IORING_OP_URING_CMD, IOU_FD_NONE, 0, &slot);
	if (!sqe)
		return -1;
	sqe->fd = fd;
	sqe->cmd_op = cmd_op;
	if (cmd_op == SOCKET_URING_OP_GETSOCKOPT ||
	    cmd_op == SOCKET_URING_OP_SETSOCKOPT) {
		int *val = (int *)(iou_slot_mem(ctx, slot) + IOU_MEM_AUX);

		*val = 1;
		sqe->level = SOL_SOCKET;
		sqe->optname = cmd_op == SOCKET_URING_OP_GETSOCKOPT ?
					SO_RCVBUF : SO_KEEPALIVE;
		sqe->file_index = sizeof(*val);
		sqe->addr3 = (uint64_t)(uintptr_t)val;
	} else if (cmd_op == SOCKET_URING_OP_GETSOCKNAME) {
		unsigned int *len = (unsigned int *)
			(iou_slot_mem(ctx, slot) + IOU_MEM_AUX);

		*len = 128;
		sqe->addr = (uint64_t)(uintptr_t)(iou_slot_mem(ctx, slot) +
						   IOU_MEM_ADDR);
		sqe->addr3 = (uint64_t)(uintptr_t)len;
		sqe->file_index = ctx->variant & 1;
	}
	return slot;
}

static void net_tcp(struct iou_ctx *ctx)
{
	struct iou_ring *ring = &ctx->rings[0];
	struct iou_sqe *sqe;
	int slot, slots[3] = { -1, -1, -1 };

	if (!iou_batch_begin(ctx, ring, false))
		return;
	sqe = iou_add(ctx, ring, IORING_OP_SEND_ZC, IOU_FD_NONE,
		      IOSQE_IO_HARDLINK, &slot);
	if (sqe) {
		iou_pattern_fill(iou_slot_mem(ctx, slot) + IOU_MEM_DATA, 256,
				 0x63);
		sqe->fd = ctx->tcp_client;
		sqe->addr = (uint64_t)(uintptr_t)(iou_slot_mem(ctx, slot) +
						   IOU_MEM_DATA);
		sqe->len = 256;
		sqe->ioprio = IORING_SEND_ZC_REPORT_USAGE;
		sqe->addr3 = iou_cookie_make(IOU_COOKIE_NOTIF, 0, slot,
					     ctx->generation);
	}
	sqe = iou_add(ctx, ring, IORING_OP_RECV, IOU_FD_NONE,
		      IOSQE_BUFFER_SELECT | IOSQE_IO_HARDLINK, &slot);
	if (sqe) {
		sqe->fd = ctx->tcp_peer;
		sqe->len = 256;
		sqe->buf_index = 3;
		ctx->slots[slot].bgid = 3;
		slots[0] = slot;
	}
	sqe = iou_add(ctx, ring, IORING_OP_SENDMSG_ZC, IOU_FD_NONE,
		      IOSQE_IO_HARDLINK, &slot);
	if (sqe) {
		iou_pattern_fill(iou_slot_mem(ctx, slot) + IOU_MEM_DATA, 128,
				 0x64);
		sqe->fd = ctx->tcp_peer;
		sqe->addr = (uint64_t)(uintptr_t)slot_msg(ctx, slot, 128,
							   false);
		sqe->addr3 = iou_cookie_make(IOU_COOKIE_NOTIF, 0, slot,
					     ctx->generation);
	}
	sqe = iou_add(ctx, ring, IORING_OP_RECVMSG, IOU_FD_NONE, 0, &slot);
	if (sqe) {
		sqe->fd = ctx->tcp_client;
		sqe->addr = (uint64_t)(uintptr_t)slot_msg(ctx, slot, 256,
							   false);
		slots[1] = slot;
	}
	add_cmd(ctx, ring, ctx->tcp_client, SOCKET_URING_OP_SIOCINQ);
	add_cmd(ctx, ring, ctx->tcp_client, SOCKET_URING_OP_GETSOCKOPT);
	add_cmd(ctx, ring, ctx->tcp_peer, SOCKET_URING_OP_SETSOCKOPT);
	slots[2] = add_cmd(ctx, ring, ctx->tcp_client,
			   SOCKET_URING_OP_GETSOCKNAME);
	iou_batch_submit(ctx, ring);
	/* The receives and the last command, not a ZC notification
	 * the peer's ACK decides. */
	iou_wait_slots(ctx, slots, 3, 8);
}

static int add_accept(struct iou_ctx *ctx, struct iou_ring *ring, int fd,
		       bool multi)
{
	struct iou_sqe *sqe;
	socklen_t *len;
	int slot;

	if (fd < 0)
		return -1;
	sqe = iou_add(ctx, ring, IORING_OP_ACCEPT, IOU_FD_INSTALLER, 0, &slot);
	if (!sqe)
		return -1;
	len = (socklen_t *)(iou_slot_mem(ctx, slot) + IOU_MEM_AUX);
	*len = 128;
	sqe->fd = fd;
	sqe->addr = (uint64_t)(uintptr_t)(iou_slot_mem(ctx, slot) +
					   IOU_MEM_ADDR);
	sqe->off = (uint64_t)(uintptr_t)len;
	sqe->op_flags = SOCK_CLOEXEC | SOCK_NONBLOCK;
	sqe->ioprio = multi ? IORING_ACCEPT_MULTISHOT :
		      ctx->variant & 0x20 ? IORING_ACCEPT_DONTWAIT :
					    IORING_ACCEPT_POLL_FIRST;
	ctx->slots[slot].adopt = IOU_ADOPT_RES;
	return slot;
}

static void net_connect(struct iou_ctx *ctx)
{
	struct iou_ring *ring = &ctx->rings[0];
	struct sockaddr_in sin;
	struct iou_sqe *sqe;
	int slot, client = -1, unix_client = -1, slots[3] = { -1, -1, -1 };

	ctx->direct_calls += 2;
	client = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
			0);
	if (client >= 0 && iou_hold_fd(ctx, client) < 0) {
		close(client);
		client = -1;
	}
	unix_client = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK |
			     SOCK_CLOEXEC, 0);
	if (unix_client >= 0 && iou_hold_fd(ctx, unix_client) < 0) {
		close(unix_client);
		unix_client = -1;
	}
	if (unix_client >= 0 && ctx->unix_addrlen) {
		ctx->direct_calls++;
		(void)connect(unix_client,
			      (struct sockaddr *)&ctx->unix_addr,
			      ctx->unix_addrlen);
	}
	if (!iou_batch_begin(ctx, ring, false))
		return;
	/* A direct socket, bound and listening down the chain: its
	 * number is the table's, which is the only way the next SQE
	 * can name a socket this batch made. */
	sqe = iou_add(ctx, ring, IORING_OP_SOCKET, IOU_FD_NONE,
		      IOSQE_IO_HARDLINK, &slot);
	if (sqe) {
		sqe->fd = AF_INET;
		sqe->off = SOCK_STREAM | SOCK_NONBLOCK;
		sqe->file_index = 9;
	}
	sqe = iou_add(ctx, ring, IORING_OP_BIND, IOU_FD_NONE,
		      IOSQE_FIXED_FILE | IOSQE_IO_HARDLINK, &slot);
	if (sqe) {
		memset(&sin, 0, sizeof(sin));
		sin.sin_family = AF_INET;
		sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		memcpy(iou_slot_mem(ctx, slot) + IOU_MEM_ADDR, &sin,
		       sizeof(sin));
		sqe->fd = 8;
		sqe->addr = (uint64_t)(uintptr_t)(iou_slot_mem(ctx, slot) +
						   IOU_MEM_ADDR);
		sqe->off = sizeof(sin);
	}
	sqe = iou_add(ctx, ring, IORING_OP_LISTEN, IOU_FD_NONE,
		      IOSQE_FIXED_FILE, &slot);
	if (sqe) {
		sqe->fd = 8;
		sqe->len = 4;
	}
	sqe = iou_add(ctx, ring, IORING_OP_SOCKET, IOU_FD_INSTALLER, 0, &slot);
	if (sqe) {
		sqe->fd = AF_UNIX;
		sqe->off = SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK;
		ctx->slots[slot].adopt = IOU_ADOPT_RES;
		slots[0] = slot;
	}
	if (client >= 0 && ctx->tcp_addrlen) {
		sqe = iou_add(ctx, ring, IORING_OP_CONNECT, IOU_FD_NONE, 0,
			      &slot);
		if (sqe) {
			memcpy(iou_slot_mem(ctx, slot) + IOU_MEM_ADDR,
			       &ctx->tcp_addr, ctx->tcp_addrlen);
			sqe->fd = client;
			sqe->addr = (uint64_t)(uintptr_t)
				(iou_slot_mem(ctx, slot) + IOU_MEM_ADDR);
			sqe->off = ctx->tcp_addrlen;
			slots[1] = slot;
		}
	}
	slots[2] = add_accept(ctx, ring, ctx->tcp_listener, false);
	add_accept(ctx, ring, ctx->unix_listener, true);
	iou_batch_submit(ctx, ring);
	/* Everything that can finish, then no grace for the multishot
	 * accept: it is an installer until the sync cancel. */
	iou_wait_slots(ctx, slots, 3, 6);
	iou_settle(ctx, 0);
}

static void net_multishot(struct iou_ctx *ctx)
{
	struct iou_ring *ring = &ctx->rings[0];
	struct iou_sqe *sqe;
	int slot, shots[3] = { -1, -1, -1 };
	unsigned int i;

	if (!iou_batch_begin(ctx, ring, false))
		return;
	sqe = iou_add(ctx, ring, IORING_OP_RECV, IOU_FD_NONE,
		      IOSQE_BUFFER_SELECT, &slot);
	if (sqe) {
		sqe->fd = ctx->pair[0];
		sqe->len = 64;
		sqe->buf_index = 2;
		sqe->ioprio = IORING_RECV_MULTISHOT;
		ctx->slots[slot].bgid = 2;
		shots[0] = slot;
	}
	sqe = iou_add(ctx, ring, IORING_OP_READ_MULTISHOT, IOU_FD_NONE,
		      IOSQE_BUFFER_SELECT, &slot);
	if (sqe) {
		sqe->fd = ctx->pipe_fds[0];
		sqe->off = (uint64_t)-1;
		sqe->buf_index = 3;
		ctx->slots[slot].bgid = 3;
		shots[1] = slot;
	}
	if (ctx->tcp_peer >= 0) {
		sqe = iou_add(ctx, ring, IORING_OP_RECVMSG, IOU_FD_NONE,
			      IOSQE_BUFFER_SELECT, &slot);
		if (sqe) {
			sqe->fd = ctx->tcp_peer;
			sqe->addr = (uint64_t)(uintptr_t)
				slot_msg(ctx, slot, 512, false);
			sqe->buf_index = 2;
			sqe->ioprio = IORING_RECV_MULTISHOT;
			ctx->slots[slot].bgid = 2;
			shots[2] = slot;
		}
	}
	sqe = iou_add(ctx, ring, IORING_OP_SEND, IOU_FD_NONE, 0, &slot);
	if (sqe && ctx->tcp_client >= 0) {
		iou_pattern_fill(ctx->regbuf, 64, 0x71);
		sqe->fd = ctx->tcp_client;
		sqe->addr = (uint64_t)(uintptr_t)ctx->regbuf;
		sqe->len = 64;
		sqe->ioprio = IORING_RECVSEND_FIXED_BUF;
		sqe->buf_index = IOU_BUF_INDEX(0);
	}
	iou_batch_submit(ctx, ring);
	/* The fixed send and its receive, then bursts a reap apart:
	 * back to back, a stream socket coalesces them into one CQE
	 * and the multishot has fired once.  Each burst is the pair,
	 * the pipe and TCP, and the reap replenishes their buffers. */
	iou_wait_cqes(ctx, 2, 6);
	for (i = 0; i < 2 + (ctx->variant & 1); i++) {
		static const char *bursts[] = { "one", "two", "three" };

		ctx->direct_calls += 3;
		(void)!send(ctx->pair[1], bursts[i], strlen(bursts[i]),
			    MSG_DONTWAIT | MSG_NOSIGNAL);
		(void)!write(ctx->pipe_fds[1], "pipe-multishot", 14);
		(void)!send(ctx->tcp_client, bursts[i], strlen(bursts[i]),
			    MSG_DONTWAIT | MSG_NOSIGNAL);
		iou_wait_cqes(ctx, 3, 6);
	}

	if (!iou_batch_begin(ctx, ring, false))
		return;
	for (i = 0; i < 3; i++)
		if (shots[i] >= 0)
			iou_add_cancel(ctx, ring, IORING_ASYNC_CANCEL_USERDATA,
				       iou_cookie_of(ctx, shots[i]), -1, 0);
	sqe = iou_add(ctx, ring, IORING_OP_REMOVE_BUFFERS, IOU_FD_NONE, 0,
		      &slot);
	if (sqe) {
		sqe->fd = 2;
		sqe->buf_index = 1;
		ring->groups[1].dead = true;
	}
	if (ctx->tcp_client >= 0) {
		sqe = iou_add(ctx, ring, IORING_OP_SHUTDOWN, IOU_FD_NONE, 0,
			      &slot);
		if (sqe) {
			sqe->fd = ctx->tcp_client;
			sqe->len = SHUT_WR;
		}
	}
	iou_add_invalid(ctx, ring);
	iou_batch_submit(ctx, ring);
	iou_wait_batch(ctx, ring, 8);
}

void iou_scenario_net(struct iou_ctx *ctx)
{
	const int files[] = { ctx->tcp_peer, ctx->tcp_client, ctx->pair[0],
			      ctx->pair[1], ctx->eventfd, ctx->file };

	iou_register_tables(ctx, &ctx->rings[0], files, 6);
	iou_pbuf_register(ctx, &ctx->rings[0], 2, false);
	iou_pbuf_register(ctx, &ctx->rings[0], 3, true);
	net_msg(ctx);
	net_tcp(ctx);
	net_connect(ctx);
	net_multishot(ctx);
}
