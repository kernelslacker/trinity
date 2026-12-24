/*
 * io_uring_churn - a private ring or two made, driven and destroyed
 * per invocation, against sacrificial objects only: links, drains,
 * cancels against completion, unregisters under in-flight I/O and
 * closes with work parked.  Transport and pure policy are siblings.
 */

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/timerfd.h>
#include <sys/un.h>
#include <unistd.h>

#include "child.h"
#include "childop-outcome.h"
#include "io-uring-churn-internal.h"
#include "pids.h"
#include "random.h"
#include "rnd.h"
#include "shm.h"
#include "syscall-gate.h"
#include "tmpdir.h"
#include "trinity.h"
#include "utils.h"

#include "kernel/fcntl.h"

static bool iou_unavailable;
static unsigned long iou_counter;

static void hold(struct iou_ctx *ctx, int *field, int fd)
{
	*field = iou_hold_fd(ctx, fd) >= 0 ? fd : -1;
	if (*field < 0 && fd >= 0)
		close(fd);
}

static bool scratch_dir(struct iou_ctx *ctx)
{
	struct stat st;
	int fd;

	if (snprintf(ctx->scratch, sizeof(ctx->scratch),
		     "%s/" IOU_CHURN_DIR_PREFIX "%d", trinity_tmpdir_abs(),
		     mypid()) >= (int)sizeof(ctx->scratch))
		return false;
	if (make_scratch_dir(ctx->scratch) != NULL)
		return false;
	iou_scratch_created = true;
	ctx->direct_calls++;
	fd = open(ctx->scratch, O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
		  O_CLOEXEC);
	if (fd < 0 || fstat(fd, &st) != 0 || st.st_uid != geteuid()) {
		if (fd >= 0)
			close(fd);
		return false;
	}
	hold(ctx, &ctx->dirfd, fd);
	return ctx->dirfd >= 0;
}

static void tcp_pair(struct iou_ctx *ctx)
{
	struct sockaddr_in sin;
	socklen_t len = sizeof(sin);
	struct pollfd pfd;
	int err = 0, listener, client;

	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	ctx->direct_calls += 4;
	listener = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
			  0);
	hold(ctx, &ctx->tcp_listener, listener);
	if (ctx->tcp_listener < 0 ||
	    bind(ctx->tcp_listener, (struct sockaddr *)&sin, sizeof(sin)) ||
	    listen(ctx->tcp_listener, 4) ||
	    getsockname(ctx->tcp_listener, (struct sockaddr *)&sin, &len))
		return;
	memcpy(&ctx->tcp_addr, &sin, sizeof(sin));
	ctx->tcp_addrlen = sizeof(sin);
	ctx->direct_calls += 3;
	client = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
			0);
	hold(ctx, &ctx->tcp_client, client);
	if (ctx->tcp_client < 0 ||
	    (connect(ctx->tcp_client, (struct sockaddr *)&sin, sizeof(sin)) &&
	     errno != EINPROGRESS))
		return;
	pfd.fd = ctx->tcp_client;
	pfd.events = POLLOUT;
	/* Loopback, inside the deadline: a slow connect is a
	 * setup failure for the scenarios that need the pair. */
	if (poll(&pfd, 1, 5) != 1)
		return;
	len = sizeof(err);
	ctx->direct_calls += 2;
	if (getsockopt(ctx->tcp_client, SOL_SOCKET, SO_ERROR, &err, &len) ||
	    err)
		return;
	hold(ctx, &ctx->tcp_peer,
	     accept4(ctx->tcp_listener, NULL, NULL,
		     SOCK_NONBLOCK | SOCK_CLOEXEC));
}

static void unix_listener(struct iou_ctx *ctx)
{
	struct sockaddr_un sun;
	int fd, client;

	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	/* Abstract, and the invocation's: a pathname under the
	 * scratch can run past sun_path, and a fixed one collides. */
	snprintf(sun.sun_path + 1, sizeof(sun.sun_path) - 1,
		 "trinity-iou-%d-%lu-%x", mypid(), iou_counter,
		 ctx->variant);
	ctx->unix_addrlen = offsetof(struct sockaddr_un, sun_path) + 1 +
			    strlen(sun.sun_path + 1);
	memcpy(&ctx->unix_addr, &sun, ctx->unix_addrlen);
	ctx->direct_calls += 3;
	fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	hold(ctx, &ctx->unix_listener, fd);
	if (ctx->unix_listener < 0 ||
	    bind(ctx->unix_listener, (struct sockaddr *)&sun,
		 ctx->unix_addrlen) ||
	    listen(ctx->unix_listener, 4)) {
		ctx->unix_addrlen = 0;
		return;
	}
	ctx->direct_calls += 2;
	client = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
			0);
	hold(ctx, &ctx->unix_client, client);
	if (ctx->unix_client >= 0)
		(void)connect(ctx->unix_client, (struct sockaddr *)&sun,
			      ctx->unix_addrlen);
}

/* What the scenario cannot be itself without.  Optional objects
 * (a timerfd, an IOPOLL direct file, odd's TCP pair) are not here:
 * their SQEs are gated where they are built. */
static bool objects_ready(struct iou_ctx *ctx)
{
	if (ctx->park_fds[0] < 0 || ctx->park_fds[1] < 0)
		return false;
	if (ctx->plan.scenario == IOU_SCEN_WAITID)
		return ctx->helper > 0;
	if (ctx->dirfd < 0 || ctx->file < 0 || ctx->memfd < 0 ||
	    ctx->eventfd < 0 || ctx->pipe_fds[0] < 0 ||
	    ctx->pipe_fds[1] < 0 || ctx->pipe2_fds[0] < 0 ||
	    ctx->pipe2_fds[1] < 0)
		return false;
	switch (ctx->plan.scenario) {
	case IOU_SCEN_FS:
		return ctx->tmpfile >= 0 && ctx->epoll >= 0;
	case IOU_SCEN_NET:
		return ctx->pair[0] >= 0 && ctx->pair[1] >= 0 &&
		       ctx->tcp_listener >= 0 && ctx->tcp_client >= 0 &&
		       ctx->tcp_peer >= 0 && ctx->unix_listener >= 0 &&
		       ctx->unix_addrlen;
	case IOU_SCEN_REG:
		return ctx->tmpfile >= 0 && ctx->pair[0] >= 0 &&
		       ctx->pair[1] >= 0;
	default:
		return true;
	}
}

/* The scenario's subset, held until the rings die, or false when a
 * prerequisite failed -- a ring driven against -1 fds would count
 * submissions for work that was never there.  No pooled, protected
 * or random fd reaches any field from here. */
static bool make_objects(struct iou_ctx *ctx)
{
	enum iou_scenario scenario = ctx->plan.scenario;
	struct itimerspec timer = { .it_value.tv_nsec = 250000000 };
	char name[128];
	int fds[2];

	if (pipe2(fds, O_CLOEXEC | O_NONBLOCK) == 0) {
		hold(ctx, &ctx->pipe_fds[0], fds[0]);
		hold(ctx, &ctx->pipe_fds[1], fds[1]);
	}
	if (pipe2(fds, O_CLOEXEC | O_NONBLOCK) == 0) {
		hold(ctx, &ctx->pipe2_fds[0], fds[0]);
		hold(ctx, &ctx->pipe2_fds[1], fds[1]);
	}
	if (pipe2(fds, O_CLOEXEC | O_NONBLOCK) == 0) {
		hold(ctx, &ctx->park_fds[0], fds[0]);
		hold(ctx, &ctx->park_fds[1], fds[1]);
	}
	ctx->direct_calls += 3;
	if (scenario == IOU_SCEN_WAITID)
		return objects_ready(ctx);
	if (!scratch_dir(ctx))
		return false;
	snprintf(name, sizeof(name), "%sf", ctx->prefix);
	ctx->direct_calls += 3;
	hold(ctx, &ctx->file,
	     openat(ctx->dirfd, name, O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC,
		    0600));
	if (ctx->file >= 0)
		(void)!ftruncate(ctx->file, 65536);
	hold(ctx, &ctx->memfd, memfd_create("trinity-iou", MFD_CLOEXEC));
	if (ctx->memfd >= 0)
		(void)!ftruncate(ctx->memfd, 65536);
	hold(ctx, &ctx->eventfd, eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC));
	if (scenario == IOU_SCEN_FS || scenario == IOU_SCEN_REG) {
		ctx->direct_calls++;
		hold(ctx, &ctx->tmpfile,
		     openat(ctx->dirfd, ".", O_TMPFILE | O_RDWR | O_CLOEXEC,
			    0600));
		if (ctx->tmpfile >= 0)
			(void)!ftruncate(ctx->tmpfile, 65536);
	}
	if (scenario == IOU_SCEN_CORE) {
		ctx->direct_calls += 2;
		hold(ctx, &ctx->timerfd,
		     timerfd_create(CLOCK_MONOTONIC,
				    TFD_NONBLOCK | TFD_CLOEXEC));
		if (ctx->timerfd >= 0)
			timerfd_settime(ctx->timerfd, 0, &timer, NULL);
	}
	if (scenario == IOU_SCEN_FS) {
		ctx->direct_calls++;
		hold(ctx, &ctx->epoll, epoll_create1(EPOLL_CLOEXEC));
	}
	if (scenario == IOU_SCEN_ODD) {
		snprintf(name, sizeof(name), "%sdirect", ctx->prefix);
		ctx->direct_calls++;
		hold(ctx, &ctx->direct,
		     openat(ctx->dirfd, name,
			    O_CREAT | O_EXCL | O_RDWR | O_DIRECT | O_CLOEXEC,
			    0600));
		if (ctx->direct >= 0)
			(void)!ftruncate(ctx->direct, 65536);
	}
	if (scenario == IOU_SCEN_NET || scenario == IOU_SCEN_REG) {
		ctx->direct_calls++;
		if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK |
			       SOCK_CLOEXEC, 0, fds) == 0) {
			hold(ctx, &ctx->pair[0], fds[0]);
			hold(ctx, &ctx->pair[1], fds[1]);
		}
	}
	if (scenario == IOU_SCEN_NET || scenario == IOU_SCEN_ODD)
		tcp_pair(ctx);
	if (scenario == IOU_SCEN_NET)
		unix_listener(ctx);
	return objects_ready(ctx);
}

/* True only when the arm's defining work was built and published,
 * and for overflow seen in the ring flags: a disabled ring, a batch
 * the caps refused or a CQ that never listed is teardown_skipped. */
static bool teardown_arm(struct iou_ctx *ctx)
{
	struct iou_ring *ring = &ctx->rings[0];
	unsigned int i;
	int head = -1, tail = -1;

	if (ctx->plan.teardown == IOU_TEAR_NEVER_ENABLED)
		return ring->disabled;
	if (ring->disabled)
		return false;
	switch (ctx->plan.teardown) {
	case IOU_TEAR_DRAIN:
	case IOU_TEAR_CANCEL_ALL: {
		int slots[2 * IOU_NR_RINGS];
		unsigned int nr = 0;
		bool ran = false;

		for (i = 0; i < ctx->nr_rings; i++) {
			struct iou_ring *each = &ctx->rings[i];
			int cancel = -1, drain = -1;

			if (!iou_batch_begin(ctx, each, false))
				continue;
			cancel = iou_add_cancel(ctx, each,
						IORING_ASYNC_CANCEL_ANY |
						IORING_ASYNC_CANCEL_ALL, 0, -1, 0);
			if (ctx->plan.teardown == IOU_TEAR_DRAIN)
				drain = iou_add_nop(ctx, each, IOSQE_IO_DRAIN);
			if (!iou_batch_submit(ctx, each))
				continue;
			slots[nr++] = cancel;
			slots[nr++] = drain;
			ran |= ctx->plan.teardown == IOU_TEAR_DRAIN ?
				drain >= 0 : cancel >= 0;
		}
		if (ran)
			iou_wait_slots(ctx, slots, nr, 8);
		return ran;
	}
	case IOU_TEAR_CLOSE_PARKED:
		if (!iou_batch_begin(ctx, ring, false))
			return false;
		head = iou_add_poll(ctx, ring, 0, ctx->park_fds[0], POLLIN,
				    false);
		tail = iou_add_timeout(ctx, ring, 0, 500000000ULL, 0, 0);
		break;
	case IOU_TEAR_DEFERRED:
		if (!iou_batch_begin(ctx, ring, false))
			return false;
		head = iou_add_poll(ctx, ring, 0, ctx->park_fds[0], POLLIN,
				    false);
		tail = iou_add_nop(ctx, ring, IOSQE_IO_DRAIN);
		iou_add_nop(ctx, ring, 0);
		break;
	case IOU_TEAR_LINKED:
		if (!iou_batch_begin(ctx, ring, false))
			return false;
		head = iou_add_poll(ctx, ring, IOSQE_IO_LINK, ctx->park_fds[0],
				    POLLIN, false);
		/* WAITID has no memfd; the NOP is the link tail there. */
		iou_add_write(ctx, ring, IOSQE_IO_LINK, ctx->memfd, 24576, 64,
			      0x66);
		tail = iou_add_nop(ctx, ring, 0);
		break;
	case IOU_TEAR_OVERFLOW: {
		unsigned int need, batches, sent = 0;

		/* The reserve iou_drive_budgets() held back, from the
		 * ring the kernel made.  Plain NOPs, none reaped and no
		 * installer among them: a listed CQE loses nothing. */
		if (!iou_overflow_need(ring->entries, ring->cq_entries,
				       &need, &batches))
			return false;
		iou_wait_sq_empty(ctx, ring, 6);
		while (sent < need && iou_batch_begin(ctx, ring, true)) {
			unsigned int batch = need - sent;

			if (batch > ring->entries)
				batch = ring->entries;
			for (i = 0; i < batch; i++)
				if (iou_add_nop(ctx, ring, 0) >= 0)
					sent++;
			if (!iou_batch_submit(ctx, ring))
				break;
			iou_wait_sq_empty(ctx, ring, 6);
		}
		return sent >= need && iou_wait_overflow(ctx, ring, 6);
	}
	case IOU_TEAR_SQPOLL_TAIL:
		/* Past the thread's 1 ms idle, then no wakeup. */
		iou_sleep_ms(ctx, 2);
		if (!iou_batch_begin(ctx, ring, false))
			return false;
		head = iou_add_poll(ctx, ring, 0, ctx->park_fds[0], POLLIN,
				    false);
		iou_add_nop(ctx, ring, 0);
		iou_add_nop(ctx, ring, IOSQE_ASYNC);
		return head >= 0 && iou_batch_publish_only(ctx, ring);
	default:
		return false;
	}
	/* Parked by construction on a pipe nothing writes; a poke issues
	 * the task work and no wait follows, since completion is the one
	 * outcome these arms are not for. */
	if (head < 0 || tail < 0 || !iou_batch_submit(ctx, ring))
		return false;
	iou_poke(ctx);
	return true;
}

/* Both rings close before anything is released, registered fds and
 * mmaps first: each holds a reference deferring the release.  From
 * 7.4 the release waits for the requests in flight
 * (io_ring_ctx_wait_inflight()), heeding fatal signals only, so
 * nothing here frees on a timeout; before 7.4 it only queues the exit
 * work, and io-wq can run a request on after close() returns.  Which
 * of the two waited is not known here, so a request still live that
 * may write user memory keeps the arena, regbuf and advice regions
 * mapped, and the child exits rather than map anything over them. */
void iou_teardown(struct iou_ctx *ctx)
{
	static const char *names[] = { "f", "o2", "s", "h", "r", "direct" };
	unsigned int i, ring_nr, unreaped = 0;
	bool keep_regions;
	char name[128];

	ctx->teardown = true;
	ctx->batch_budget = IOU_MAX_BATCHES;
	ctx->sqe_budget = IOU_MAX_SQES;
	iou_settle(ctx, 6);
	if (teardown_arm(ctx))
		IOU_BUMP(teardowns[ctx->plan.teardown], 1);
	else
		IOU_BUMP(teardown_skipped, 1);
	iou_reconcile_all(ctx);
	IOU_BUMP(live_at_close, iou_ledger_live(&ctx->ledger));
	IOU_BUMP(installers_unresolved, ctx->ledger.installers);
	IOU_BUMP(closers_unresolved, ctx->ledger.closers);
	/* Sync cancel cannot reach drain-list or running io-wq work, so
	 * an epoch still live here may install into the ring's own
	 * freed number while the release waits for it (from 7.4) or
	 * after close() returns (before), or close a dup nobody can then
	 * account for.  The rings still die first; the child then exits
	 * rather than carry the fd. */
	if (ctx->ledger.installers || ctx->ledger.closers)
		ctx->recycle_child = true;
	keep_regions = iou_ledger_writer_live(&ctx->ledger);
	if (keep_regions)
		ctx->recycle_child = true;
	for (i = 0; i < ctx->nr_rings; i++) {
		unreaped += iou_cq_unreaped(&ctx->rings[i]);
		IOU_BUMP(sq_unconsumed_at_close,
			 iou_sq_unconsumed(&ctx->rings[i]));
		iou_ring_overflowed(ctx, &ctx->rings[i]);
	}
	IOU_BUMP(unreaped_at_close, unreaped);

	for (ring_nr = 0; ring_nr < ctx->nr_rings; ring_nr++) {
		struct iou_ring *ring = &ctx->rings[ring_nr];

		if (ring->registered_index >= 0) {
			struct trinity_io_uring_rsrc_update update;

			ring->use_registered = false;
			memset(&update, 0, sizeof(update));
			update.offset = ring->registered_index;
			iou_register(ctx, ring, IORING_UNREGISTER_RING_FDS,
				     &update, 1);
			ring->registered_index = -1;
		}
	}
	for (ring_nr = 0; ring_nr < ctx->nr_rings; ring_nr++) {
		struct iou_ring *ring = &ctx->rings[ring_nr];

		for (i = 0; i < IOU_NR_BGIDS; i++)
			if (ring->pbufs[i].ring)
				munmap(ring->pbufs[i].ring,
				       ring->pbufs[i].ring_sz);
		if (ring->sqes)
			munmap(ring->sqes, ring->sqes_sz);
		if (ring->rings)
			munmap(ring->rings, ring->rings_sz);
		ring->sqes = ring->rings = NULL;
	}
	for (ring_nr = 0; ring_nr < ctx->nr_rings; ring_nr++)
		if (ctx->rings[ring_nr].fd >= 0) {
			ctx->direct_calls++;
			close(ctx->rings[ring_nr].fd);
			ctx->rings[ring_nr].fd = -1;
		}
	iou_helper_reap(ctx);

	/* A closer still unresolved may or may not have run, and its
	 * number may have been reused: leave it to the child's exit. */
	for (i = 0; i < ctx->ledger.nr; i++)
		if (ctx->ledger.slots[i].live &&
		    ctx->slots[i].close_index >= 0)
			ctx->fds[ctx->slots[i].close_index] = -1;
	if (ctx->dirfd >= 0) {
		for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
			snprintf(name, sizeof(name), "%s%s", ctx->prefix,
				 names[i]);
			ctx->direct_calls++;
			(void)unlinkat(ctx->dirfd, name, 0);
		}
		snprintf(name, sizeof(name), "%sd", ctx->prefix);
		(void)unlinkat(ctx->dirfd, name, AT_REMOVEDIR);
	}
	for (i = 0; i < ctx->nr_fds; i++)
		if (ctx->fds[i] >= 0)
			close(ctx->fds[i]);
	if (keep_regions)
		return;
	munmap(ctx->arena, ctx->arena_sz);
	munmap(ctx->regbuf, ctx->regbuf_sz);
	munmap(ctx->advice, ctx->advice_sz);
}

static enum iou_scenario pick_scenario(void)
{
	unsigned int draw = rnd_modulo_u32(100);

	if (draw < 20)
		return IOU_SCEN_CORE;
	if (draw < 40)
		return IOU_SCEN_FS;
	if (draw < 60)
		return IOU_SCEN_NET;
	if (draw < 75)
		return IOU_SCEN_REG;
	if (draw < 90)
		return IOU_SCEN_ODD;
	return IOU_SCEN_WAITID;
}

/* -x on any of the three leaves a ring that can be made but not
 * driven, or driven but not registered: latch before any object. */
static bool iou_excluded(void)
{
#if defined(__NR_io_uring_setup) && defined(__NR_io_uring_enter) && \
	defined(__NR_io_uring_register)
	return syscall_nr_is_excluded(__NR_io_uring_setup) ||
	       syscall_nr_is_excluded(__NR_io_uring_enter) ||
	       syscall_nr_is_excluded(__NR_io_uring_register);
#else
	return true;
#endif
}

bool io_uring_churn(struct childdata *child)
{
	const enum child_op_type op = child->op_type;
	const bool valid_op = (int)op >= 0 && op < NR_CHILD_OP_TYPES;
	struct iou_ctx *ctx = NULL;
	bool recycle;
	int err;

	IOU_BUMP(runs, 1);
	if (!iou_unavailable && iou_excluded())
		iou_unavailable = true;
	if (iou_unavailable) {
		IOU_BUMP(latched, 1);
		return true;
	}
	ctx = calloc(1, sizeof(*ctx));
	if (!ctx) {
		IOU_BUMP(setup_failed, 1);
		return true;
	}
	clock_gettime(CLOCK_MONOTONIC, &ctx->start);
	iou_plan_make(&ctx->plan, pick_scenario(), rnd_u32(), rnd_u32(),
		      rnd_u32());
	ctx->variant = rnd_u32();
	ctx->generation = (uint16_t)(++iou_counter * 2654435761U >> 16);
	iou_drive_budgets(&ctx->plan, &ctx->batch_budget, &ctx->sqe_budget);
	ctx->helper = -1;
	ctx->rings[0].fd = ctx->rings[1].fd = -1;
	ctx->dirfd = ctx->file = ctx->tmpfile = ctx->memfd = -1;
	ctx->direct = ctx->unix_listener = ctx->unix_client = -1;
	ctx->tcp_listener = ctx->tcp_client = ctx->tcp_peer = -1;
	ctx->eventfd = ctx->timerfd = ctx->epoll = -1;
	ctx->pipe_fds[0] = ctx->pipe_fds[1] = -1;
	ctx->pipe2_fds[0] = ctx->pipe2_fds[1] = -1;
	ctx->pair[0] = ctx->pair[1] = -1;
	ctx->park_fds[0] = ctx->park_fds[1] = -1;
	snprintf(ctx->prefix, sizeof(ctx->prefix), "u%lu-%x-", iou_counter,
		 ctx->variant & 0xffff);
	iou_ledger_init(&ctx->ledger);
	ctx->arena_sz = 512 * 1024;
	ctx->regbuf_sz = 32768;	/* locked_vm is per-user, not per-child */
	ctx->advice_sz = 16384;
	ctx->arena = mmap(NULL, ctx->arena_sz, PROT_READ | PROT_WRITE,
			  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ctx->regbuf = mmap(NULL, ctx->regbuf_sz, PROT_READ | PROT_WRITE,
			   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ctx->advice = mmap(NULL, ctx->advice_sz, PROT_READ | PROT_WRITE,
			   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (ctx->arena == MAP_FAILED || ctx->regbuf == MAP_FAILED ||
	    ctx->advice == MAP_FAILED) {
		IOU_BUMP(setup_failed, 1);
		goto out_free;
	}
	/* First, so it inherits no ring and no object. */
	if (ctx->plan.scenario == IOU_SCEN_WAITID)
		iou_helper_fork(ctx);
	if (!make_objects(ctx)) {
		IOU_BUMP(setup_failed, 1);
		iou_teardown(ctx);
		goto out;
	}
	/* Seccomp and the sysctl are the child's, not a probe's in the
	 * parent: a vanilla ring refused latches this child alone. */
	if (!iou_ring_create(ctx, 0, ctx->plan.setup_flags,
			     ctx->plan.entries,
			     ctx->plan.shape == IOU_SHAPE_CQSIZE ?
					     ctx->plan.cq_entries : 0, -1)) {
		err = errno;
		if (ctx->plan.shape != IOU_SHAPE_VANILLA) {
			IOU_BUMP(shape_rejected, 1);
			ctx->plan.shape = IOU_SHAPE_VANILLA;
			ctx->plan.setup_flags = 0;
			ctx->plan.cq_entries = ctx->plan.entries * 2;
			if (!iou_teardown_fits(ctx->plan.scenario,
					       IOU_SHAPE_VANILLA,
					       ctx->plan.teardown,
					       ctx->plan.entries,
					       ctx->plan.cq_entries))
				ctx->plan.teardown = IOU_TEAR_DRAIN;
			if (!iou_ring_create(ctx, 0, 0, ctx->plan.entries, 0,
					     -1))
				err = errno;
			else
				err = 0;
		}
		if (err) {
			IOU_BUMP(setup_failed, 1);
			if (err == ENOSYS || err == EPERM) {
				iou_unavailable = true;
				IOU_BUMP(latched, 1);
			}
			iou_teardown(ctx);
			goto out;
		}
	}
	/* Budgets from the ring the kernel made, not the plan a
	 * refused shape left behind. */
	ctx->plan.cq_entries = ctx->rings[0].cq_entries;
	if (!iou_teardown_fits(ctx->plan.scenario, ctx->plan.shape,
				       ctx->plan.teardown, ctx->plan.entries,
				       ctx->plan.cq_entries))
		ctx->plan.teardown = IOU_TEAR_DRAIN;
	iou_drive_budgets(&ctx->plan, &ctx->batch_budget, &ctx->sqe_budget);
	IOU_BUMP(runs_by_scenario[ctx->plan.scenario], 1);
	IOU_BUMP(rings_by_shape[ctx->plan.shape], 1);
	if (valid_op)
		__atomic_add_fetch(&shm->stats.childop.setup_accepted[op], 1,
				   __ATOMIC_RELAXED);
	switch (ctx->plan.scenario) {
	case IOU_SCEN_CORE:	iou_scenario_core(ctx); break;
	case IOU_SCEN_FS:	iou_scenario_fs(ctx); break;
	case IOU_SCEN_NET:	iou_scenario_net(ctx); break;
	case IOU_SCEN_REG:	iou_scenario_reg(ctx); break;
	case IOU_SCEN_ODD:	iou_scenario_odd(ctx); break;
	case IOU_SCEN_WAITID:	iou_scenario_waitid(ctx); break;
	default:		break;
	}
	iou_teardown(ctx);
	if (valid_op && ctx->data_path)
		__atomic_add_fetch(&shm->stats.childop.data_path[op], 1,
				   __ATOMIC_RELAXED);
out:
	if (valid_op)
		childop_direct_syscalls_add(op, ctx->direct_calls +
					    ctx->submitted);
	recycle = ctx->recycle_child;
	if (recycle)
		IOU_BUMP(children_recycled, 1);
	free(ctx);
	/* FAIL ends the child loop through its graceful cleanup, and
	 * the parent respawns the slot: the only containment for an fd
	 * whose number nobody read. */
	return !recycle;
out_free:
	if (ctx->arena != MAP_FAILED)
		munmap(ctx->arena, ctx->arena_sz);
	if (ctx->regbuf != MAP_FAILED)
		munmap(ctx->regbuf, ctx->regbuf_sz);
	if (ctx->advice != MAP_FAILED)
		munmap(ctx->advice, ctx->advice_sz);
	free(ctx);
	return true;
}
