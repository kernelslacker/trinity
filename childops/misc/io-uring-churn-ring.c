/*
 * io_uring_churn transport: private rings made, driven and read
 * back by hand, since the shapes are the surface and a library
 * would hide the strides.  Kernel rules are io_uring/io_uring.c's;
 * the ledgers a CQE is held to are the policy TU's.
 */

#include <errno.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

#include "childops-util.h"
#include "io-uring-churn-internal.h"
#include "pids.h"
#include "shm.h"
#include "syscall-gate.h"
#include "tmpdir.h"
#include "trinity.h"
#include "utils.h"

struct iou_params {
	uint32_t sq_entries;
	uint32_t cq_entries;
	uint32_t flags;
	uint32_t sq_thread_cpu;
	uint32_t sq_thread_idle;
	uint32_t features;
	uint32_t wq_fd;
	uint32_t resv[3];
	struct {
		uint32_t head, tail, ring_mask, ring_entries, flags;
		uint32_t dropped, array, resv1;
		uint64_t user_addr;
	} sq_off;
	struct {
		uint32_t head, tail, ring_mask, ring_entries, overflow;
		uint32_t cqes, flags, resv1;
		uint64_t user_addr;
	} cq_off;
};

bool iou_scratch_created;

/* Graceful exit, and the parent reaping a child killed first: the
 * scratch dir is per pid, so leaving it is a dir per child that ever
 * ran the op, plus a killed child's files. */
void io_uring_churn_cleanup(void)
{
	if (!iou_scratch_created)
		return;
	cleanup_pid_scratch_dir(IOU_CHURN_DIR_PREFIX, mypid());
	iou_scratch_created = false;
}

void io_uring_churn_reap(pid_t pid)
{
	cleanup_pid_scratch_dir(IOU_CHURN_DIR_PREFIX, pid);
}

char *iou_slot_mem(struct iou_ctx *ctx, int slot)
{
	return ctx->arena + (size_t)slot * IOU_SLOT_BYTES;
}

uint32_t *iou_futex_word(struct iou_ctx *ctx, unsigned int which)
{
	/* Past the slots and the provided buffers, in the arena's tail. */
	return (uint32_t *)(ctx->arena + ctx->arena_sz - 64) + (which & 3);
}

char *iou_pbuf_mem(struct iou_ctx *ctx, unsigned int ring,
		   unsigned int bgid, unsigned int bid)
{
	size_t off = (size_t)IOU_MAX_SLOTS * IOU_SLOT_BYTES;

	off += (((size_t)ring * IOU_NR_BGIDS + bgid) * IOU_MAX_BIDS + bid) *
	       IOU_PBUF_LEN;
	return ctx->arena + off;
}

int iou_hold_fd(struct iou_ctx *ctx, int fd)
{
	unsigned int i;

	if (fd < 0 || ctx->nr_fds >= IOU_MAX_FDS)
		return -1;
	for (i = 0; i < ctx->nr_fds; i++)
		if (ctx->fds[i] == fd)
			return -1;
	ctx->fds[ctx->nr_fds] = fd;
	return ctx->nr_fds++;
}

void iou_pattern_fill(char *buf, unsigned int len, uint8_t seed)
{
	unsigned int i;

	for (i = 0; i < len; i++)
		buf[i] = (char)(seed + i * 37U + (i >> 3));
}

uint64_t iou_cookie_of(struct iou_ctx *ctx, int slot)
{
	if (slot < 0)
		return 0;
	return iou_cookie_make(IOU_COOKIE_REQ, ctx->slots[slot].ring,
			       slot, ctx->generation);
}

/* poll32_events is word-reversed for BE, where poll_events was a
 * u16 in its first half: io_poll_parse_events() swaps the halves. */
uint32_t iou_poll_events(uint32_t events)
{
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
	return (events << 16) | (events >> 16);
#else
	return events;
#endif
}

bool iou_ring_create(struct iou_ctx *ctx, unsigned int idx, uint32_t flags,
		     unsigned int entries, unsigned int cq_entries,
		     int wq_fd)
{
#if defined(__NR_io_uring_setup)
	struct iou_ring *ring = &ctx->rings[idx];
	struct iou_params params;
	size_t cq_end, sq_end;
	long fd;

	memset(ring, 0, sizeof(*ring));
	ring->fd = -1;
	ring->idx = idx;
	ring->personality = -1;
	ring->registered_index = -1;
	memset(&params, 0, sizeof(params));
	params.flags = flags;
	params.cq_entries = cq_entries;
	if (flags & IORING_SETUP_SQPOLL)
		params.sq_thread_idle = 1;	/* ms: it should sleep */
	if (flags & IORING_SETUP_ATTACH_WQ)
		params.wq_fd = wq_fd;
	ctx->direct_calls++;
	fd = trinity_raw_syscall(__NR_io_uring_setup, entries, &params);
	if (fd < 0)
		return false;	/* errno is the caller's to read */
	/* SINGLE_MMAP puts the CQ in the SQ ring's mapping; without
	 * it this transport would need a second one for no gain. */
	if (!(params.features & IORING_FEAT_SINGLE_MMAP) ||
	    params.sq_entries != entries || !params.cq_entries ||
	    params.cq_entries > 256) {
		close(fd);
		errno = EINVAL;
		return false;
	}
	ring->fd = fd;
	ring->flags = flags;
	ring->features = params.features;
	ring->entries = params.sq_entries;
	ring->cq_entries = params.cq_entries;
	ring->disabled = flags & IORING_SETUP_R_DISABLED;
	cq_end = params.cq_off.cqes +
		 (size_t)ring->cq_entries * iou_cqe_bytes(flags);
	sq_end = flags & IORING_SETUP_NO_SQARRAY ? 0 :
		 params.sq_off.array + (size_t)entries * 4;
	ring->rings_sz = cq_end > sq_end ? cq_end : sq_end;
	ring->sqes_sz = (size_t)entries * iou_sqe_bytes(flags);
	ctx->direct_calls += 2;
	ring->rings = mmap(NULL, ring->rings_sz, PROT_READ | PROT_WRITE,
			   MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_SQ_RING);
	ring->sqes = mmap(NULL, ring->sqes_sz, PROT_READ | PROT_WRITE,
			  MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_SQES);
	if (ring->rings == MAP_FAILED || ring->sqes == MAP_FAILED) {
		if (ring->rings != MAP_FAILED)
			munmap(ring->rings, ring->rings_sz);
		if (ring->sqes != MAP_FAILED)
			munmap(ring->sqes, ring->sqes_sz);
		ring->rings = ring->sqes = NULL;
		close(fd);
		ring->fd = -1;
		errno = ENOMEM;
		return false;
	}
	ring->sq_head = (uint32_t *)((char *)ring->rings + params.sq_off.head);
	ring->sq_tail = (uint32_t *)((char *)ring->rings + params.sq_off.tail);
	ring->sq_flags = (uint32_t *)((char *)ring->rings + params.sq_off.flags);
	ring->sq_array = flags & IORING_SETUP_NO_SQARRAY ? NULL :
		(uint32_t *)((char *)ring->rings + params.sq_off.array);
	ring->cq_head = (uint32_t *)((char *)ring->rings + params.cq_off.head);
	ring->cq_tail = (uint32_t *)((char *)ring->rings + params.cq_off.tail);
	ring->cq_overflow = (uint32_t *)((char *)ring->rings +
					 params.cq_off.overflow);
	ring->cqes = (char *)ring->rings + params.cq_off.cqes;
	if (idx >= ctx->nr_rings)
		ctx->nr_rings = idx + 1;
	IOU_BUMP(rings, 1);
	return true;
#else
	(void)ctx; (void)idx; (void)flags; (void)entries;
	(void)cq_entries; (void)wq_fd;
	errno = ENOSYS;
	return false;
#endif
}

static long iou_enter(struct iou_ctx *ctx, struct iou_ring *ring,
		      unsigned int to_submit, uint32_t flags)
{
#if defined(__NR_io_uring_enter)
	long fd = ring->fd;

	if (ring->use_registered && ring->registered_index >= 0) {
		fd = ring->registered_index;
		flags |= IORING_ENTER_REGISTERED_RING;
	}
	ctx->direct_calls++;
	return trinity_raw_syscall(__NR_io_uring_enter, fd, to_submit, 0,
				   flags, NULL, 0);
#else
	(void)ctx; (void)ring; (void)to_submit; (void)flags;
	errno = ENOSYS;
	return -1;
#endif
}

long iou_register(struct iou_ctx *ctx, struct iou_ring *ring,
		  unsigned int opcode, void *arg, unsigned int nr_args)
{
#if defined(__NR_io_uring_register)
	long fd = ring->fd, ret;

	if (ring->use_registered && ring->registered_index >= 0) {
		fd = ring->registered_index;
		opcode |= IORING_REGISTER_USE_REGISTERED_RING;
	}
	ctx->direct_calls++;
	ret = trinity_raw_syscall(__NR_io_uring_register, fd, opcode, arg,
				  nr_args);
	ctx->data_path |= ret >= 0;
	IOU_BUMP(register_calls, 1);
	IOU_BUMP(register_calls_failed, ret < 0);
	return ret;
#else
	(void)ctx; (void)ring; (void)opcode; (void)arg; (void)nr_args;
	errno = ENOSYS;
	return -1;
#endif
}

bool iou_batch_begin(struct iou_ctx *ctx, struct iou_ring *ring, bool lossy)
{
	if (ring->fd < 0 || ring->disabled || ring->batch_open ||
	    ctx->batches >= ctx->batch_budget ||
	    (!ctx->teardown && budget_elapsed_ns(&ctx->start, IOU_DRIVE_NS)))
		return false;
	ring->batch_open = true;
	ring->batch_lossy = lossy;
	ring->batch_entries = 0;
	ring->batch_nr = 0;
	return true;
}

static struct iou_sqe *sqe_at(struct iou_ring *ring, uint32_t pos)
{
	unsigned int idx = pos & (ring->entries - 1);

	if (ring->sq_array)
		ring->sq_array[idx] = idx;
	return (struct iou_sqe *)((char *)ring->sqes +
				  (size_t)idx * iou_sqe_bytes(ring->flags));
}

static unsigned int sq_used(struct iou_ring *ring)
{
	return ring->flags & IORING_SETUP_SQ_REWIND ? ring->local_tail :
		ring->local_tail -
		__atomic_load_n(ring->sq_head, __ATOMIC_ACQUIRE);
}

bool iou_ring_room(struct iou_ctx *ctx, struct iou_ring *ring,
		   unsigned int opcode, unsigned int reserve)
{
	bool filler;
	unsigned int needed = iou_sqe_place(ring->flags, ring->entries,
					    ring->local_tail, opcode,
					    &filler);

	return ring->batch_open && ring->batch_nr < 38 &&
	       iou_batch_has_room(ring->flags, ring->entries,
				  ring->local_tail, sq_used(ring), opcode,
				  reserve) &&
	       ctx->sqes + needed + reserve <= ctx->sqe_budget;
}

struct iou_sqe *iou_add(struct iou_ctx *ctx, struct iou_ring *ring,
			unsigned int opcode, enum iou_fd_effect effect,
			uint8_t sqe_flags, int *slot_out)
{
	struct iou_sqe *sqe;
	unsigned int needed, used;
	bool filler;
	int slot;

	*slot_out = -1;
	if (!ring->batch_open || ring->batch_nr >= 38)
		return NULL;
	/* A drain after a skip-success is -EOPNOTSUPP, not a drain,
	 * and io_init_req() refuses a non-.iopoll opcode outright. */
	if (ring->skip_used && (sqe_flags & IOSQE_IO_DRAIN))
		return NULL;
	if ((ring->flags & IORING_SETUP_IOPOLL) && !iou_op_iopoll(opcode))
		return NULL;
	needed = iou_sqe_place(ring->flags, ring->entries, ring->local_tail,
			       opcode, &filler);
	used = sq_used(ring);
	if (used > ring->entries || needed > ring->entries - used ||
	    ctx->sqes + needed > ctx->sqe_budget ||
	    ctx->ledger.nr + needed > IOU_MAX_SLOTS)
		return NULL;
	slot = iou_ledger_add(&ctx->ledger, opcode, effect,
			      sqe_flags & IOSQE_CQE_SKIP_SUCCESS,
			      ring->batch_lossy);
	if (slot < 0)
		return NULL;
	memset(&ctx->slots[slot], 0, sizeof(ctx->slots[slot]));
	ctx->slots[slot].ring = ring->idx;
	ctx->slots[slot].close_index = -1;
	if (filler) {
		/* The mixed ring's last entry, which no 128-byte op
		 * may start in.  A tracked NOP, not a hole: the
		 * kernel submits what the tail covers. */
		int fill = iou_ledger_add(&ctx->ledger, IORING_OP_NOP,
					  IOU_FD_NONE, false, false);
		struct iou_sqe *fsqe = sqe_at(ring, ring->local_tail++);

		memset(&ctx->slots[fill], 0, sizeof(ctx->slots[fill]));
		ctx->slots[fill].ring = ring->idx;
		ctx->slots[fill].close_index = -1;
		ctx->slots[fill].sq_end = ring->local_tail;
		ctx->slots[fill].sq_entries = 1;
		memset(fsqe, 0, iou_sqe_bytes(ring->flags));
		fsqe->opcode = IORING_OP_NOP;
		fsqe->user_data = iou_cookie_of(ctx, fill);
		ring->batch_ends[ring->batch_nr] = ring->batch_entries + 1;
		ring->batch_slots[ring->batch_nr++] = fill;
	}
	sqe = sqe_at(ring, ring->local_tail);
	/* Zero the whole stride: a 128-byte entry's tail is command
	 * data, and last batch's is still in it. */
	memset(sqe, 0, (needed - filler) * iou_sqe_bytes(ring->flags));
	if (needed - filler == 2)
		(void)sqe_at(ring, ring->local_tail + 1);
	ring->local_tail += needed - filler;
	ring->batch_entries += needed;
	ctx->slots[slot].sq_end = ring->local_tail;
	ctx->slots[slot].sq_entries = needed - filler;
	ring->batch_ends[ring->batch_nr] = ring->batch_entries;
	ring->batch_slots[ring->batch_nr++] = slot;
	ctx->sqes += needed;
	sqe->opcode = opcode;
	sqe->flags = sqe_flags;
	sqe->fd = -1;
	sqe->user_data = iou_cookie_of(ctx, slot);
	if (sqe_flags & IOSQE_CQE_SKIP_SUCCESS)
		ring->skip_used = true;
	*slot_out = slot;
	return sqe;
}

static void account_slot(struct iou_ctx *ctx, unsigned int slot_nr)
{
	struct iou_slot *slot = &ctx->slots[slot_nr];

	if (slot->accounted)
		return;
	slot->accounted = true;
	ctx->submitted += slot->sq_entries;
	ctx->data_path = true;
	IOU_BUMP(sqes_submitted, slot->sq_entries);
	if (ctx->ledger.slots[slot_nr].opcode < TRINITY_IORING_OP_NR)
		IOU_BUMP(opcode_submitted[ctx->ledger.slots[slot_nr].opcode],
			 1);
	if (slot->cancel)
		IOU_BUMP(cancels, 1);
}

static void batch_published(struct iou_ctx *ctx, struct iou_ring *ring)
{
	unsigned int i;

	ctx->batches++;
	IOU_BUMP(batches, 1);
	IOU_BUMP(sqes_published, ring->batch_entries);
	for (i = 0; i < ring->batch_nr; i++)
		ctx->slots[ring->batch_slots[i]].published = true;
}

/*
 * The kernel's SQ head is the submission record, not the enter that
 * hoped for it: an SQPOLL thread, a later batch's re-enter and a
 * wakeup nobody sent all move it after the fact, and a failed enter
 * or an unconsumed tail never does.
 */
static void reconcile_ring(struct iou_ctx *ctx, struct iou_ring *ring)
{
	uint32_t head;
	unsigned int i;

	if (!ring->rings || (ring->flags & IORING_SETUP_SQ_REWIND))
		return;
	head = __atomic_load_n(ring->sq_head, __ATOMIC_ACQUIRE);
	for (i = 0; i < ctx->ledger.nr; i++)
		if (ctx->slots[i].ring == ring->idx &&
		    ctx->slots[i].published && !ctx->slots[i].accounted &&
		    (int32_t)(head - ctx->slots[i].sq_end) >= 0)
			account_slot(ctx, i);
}

void iou_reconcile_all(struct iou_ctx *ctx)
{
	unsigned int i;

	for (i = 0; i < ctx->nr_rings; i++)
		reconcile_ring(ctx, &ctx->rings[i]);
}

unsigned int iou_sq_unconsumed(struct iou_ring *ring)
{
	unsigned int used;

	if (!ring->rings || (ring->flags & IORING_SETUP_SQ_REWIND))
		return 0;
	used = sq_used(ring);
	return used <= ring->entries ? used : 0;
}

bool iou_batch_submit(struct iou_ctx *ctx, struct iou_ring *ring)
{
	unsigned int i, pending;
	long ret = 0;
	int tries;

	if (!ring->batch_open)
		return false;
	ring->batch_open = false;
	if (!ring->batch_entries)
		return false;
	batch_published(ctx, ring);
	if (ring->flags & IORING_SETUP_SQ_REWIND) {
		/* Head and tail stay zero; the count is the batch.  An
		 * init failure stops it and the rest cannot be resumed
		 * from an offset the kernel has already forgotten. */
		ret = iou_enter(ctx, ring, ring->batch_entries, 0);
		if (ret < 0 && errno == EINTR)
			ret = iou_enter(ctx, ring, ring->batch_entries, 0);
		if (ret < 0)
			ret = 0;
		if ((unsigned int)ret > ring->batch_entries)
			ret = ring->batch_entries;
		/* The return is entries; what it does not cover was
		 * published and dropped, never submitted. */
		i = iou_entries_accepted(ring->batch_ends, ring->batch_nr,
					 ret);
		for (pending = 0; pending < i; pending++)
			account_slot(ctx, ring->batch_slots[pending]);
		for (; i < ring->batch_nr; i++) {
			IOU_BUMP(sqes_dropped,
				 ctx->slots[ring->batch_slots[i]].sq_entries);
			iou_ledger_drop(&ctx->ledger, ring->batch_slots[i]);
		}
		ring->local_tail = 0;
		return ret > 0;
	}
	__atomic_store_n(ring->sq_tail, ring->local_tail, __ATOMIC_RELEASE);
	if (ring->flags & IORING_SETUP_SQPOLL) {
		/* The SQ thread takes it from here, an init failure
		 * included: it loops back for what is left. */
		ret = iou_enter(ctx, ring, ring->batch_entries,
				IORING_ENTER_SQ_WAKEUP);
		reconcile_ring(ctx, ring);
		return ret >= 0;
	}
	/* Without SUBMIT_ALL an init failure stops the submit with the
	 * rest still in the ring, so enter again for what the head
	 * says is left rather than what this batch added. */
	for (tries = 0; tries < 8; tries++) {
		pending = ring->local_tail -
			  __atomic_load_n(ring->sq_head, __ATOMIC_ACQUIRE);
		if (!pending || pending > ring->entries)
			break;
		ret = iou_enter(ctx, ring, pending, 0);
		if (ret < 0 && errno != EINTR && errno != EAGAIN)
			break;
		if (!ret)
			break;
	}
	reconcile_ring(ctx, ring);
	return true;
}

static void adopt_fd(struct iou_ctx *ctx, int fd)
{
	unsigned int i;

	if (fd < 0)
		return;
	/* A number already held is not held twice: the second close
	 * would be of whatever took the number since.  The epoch rule
	 * says an installer cannot have made one, so it is an anomaly,
	 * but a contained one. */
	for (i = 0; i < ctx->nr_fds; i++)
		if (ctx->fds[i] == fd) {
			IOU_BUMP(anomalies, 1);
			return;
		}
	/* Past the cap the fd is left open rather than closed under a
	 * live installer, and the child exits after teardown: a
	 * counter alone would leave it open for the child's life. */
	if (fd > (1 << 20) || ctx->nr_adopted >= IOU_MAX_ADOPTED ||
	    iou_hold_fd(ctx, fd) < 0) {
		IOU_BUMP(fds_uncontained, 1);
		ctx->recycle_child = true;
		return;
	}
	ctx->nr_adopted++;
	IOU_BUMP(fds_adopted, 1);
}

static void adopt_scm(struct iou_ctx *ctx, int slot)
{
	char *mem = iou_slot_mem(ctx, slot);
	struct msghdr *user = (struct msghdr *)(mem + IOU_MEM_MSG);
	struct msghdr msg;
	struct cmsghdr *cmsg;

	memset(&msg, 0, sizeof(msg));
	msg.msg_control = mem + IOU_MEM_CONTROL;
	msg.msg_controllen = user->msg_controllen;
	if (msg.msg_controllen > 256)
		msg.msg_controllen = 256;
	for (cmsg = CMSG_FIRSTHDR(&msg); cmsg;
	     cmsg = CMSG_NXTHDR(&msg, cmsg)) {
		unsigned int i, nr;

		if (cmsg->cmsg_level != SOL_SOCKET ||
		    cmsg->cmsg_type != SCM_RIGHTS ||
		    cmsg->cmsg_len < CMSG_LEN(0))
			continue;
		nr = (cmsg->cmsg_len - CMSG_LEN(0)) / sizeof(int);
		if (nr > 4)
			nr = 4;
		for (i = 0; i < nr; i++) {
			int fd;

			memcpy(&fd, CMSG_DATA(cmsg) + i * sizeof(fd),
			       sizeof(fd));
			adopt_fd(ctx, fd);
		}
	}
}

static void cqe_buffer(struct iou_ctx *ctx, struct iou_ring *ring,
		       struct iou_slot *slot, uint32_t flags)
{
	unsigned int bid = flags >> IORING_CQE_BUFFER_SHIFT;

	if (!slot->bgid || slot->bgid >= IOU_NR_BGIDS ||
	    !iou_buf_returned(&ring->groups[slot->bgid], bid)) {
		IOU_BUMP(anomalies, 1);	/* unissued, or returned twice */
		return;
	}
	IOU_BUMP(buffers_returned, 1);
	/* A buffer ring takes it straight back; a legacy group would
	 * need a PROVIDE_BUFFERS of its own, so its buffers stay out
	 * and the group is spent. */
	if (ring->pbufs[slot->bgid].ring &&
	    iou_buf_replenish(&ring->groups[slot->bgid], bid))
		iou_pbuf_add(ctx, ring, slot->bgid, bid);
}

static void cqe_seen(struct iou_ctx *ctx, struct iou_ring *ring,
		     uint64_t user_data, int32_t res, uint32_t flags,
		     const uint64_t *extra)
{
	struct iou_cookie cookie;
	struct iou_slot *slot;
	enum iou_cqe_verdict verdict;

	if (!iou_cookie_decode(user_data, &cookie) ||
	    cookie.generation != ctx->generation ||
	    cookie.ring != ring->idx) {
		IOU_BUMP(anomalies, 1);
		return;
	}
	verdict = iou_ledger_cqe(&ctx->ledger, cookie.slot, cookie.class,
				 flags);
	if (verdict == IOU_CQE_DUPLICATE || verdict == IOU_CQE_UNKNOWN) {
		IOU_BUMP(anomalies, 1);
		return;
	}
	slot = &ctx->slots[cookie.slot];
	if (ctx->ledger.slots[cookie.slot].aux) {
		if (slot->expect_msg) {
			if (res != slot->msg_res)
				IOU_BUMP(anomalies, 1);
			else
				IOU_BUMP(msg_ring_ok, 1);
		}
		return;
	}
	if (verdict == IOU_CQE_OK_NOTIF)
		return;
	slot->res = res;
	slot->res_seen = true;
	if (res < 0) {
		IOU_BUMP(cqe_negative, 1);
		if (ctx->ledger.slots[cookie.slot].opcode <
		    TRINITY_IORING_OP_NR)
			IOU_BUMP(opcode_negative[
					ctx->ledger.slots[cookie.slot].opcode],
				 1);
	}
	if (flags & IORING_CQE_F_BUFFER)
		cqe_buffer(ctx, ring, slot, flags);
	if (slot->cancel &&
	    (slot->cancel_all ? res > 0 : res == 0 || res == -EALREADY))
		IOU_BUMP(cancels_live, 1);
	if (slot->close_index >= 0 && res == 0)
		ctx->fds[slot->close_index] = -1;
	if (slot->pattern_len && res == (int32_t)slot->pattern_len) {
		char want[512];

		iou_pattern_fill(want, slot->pattern_len, slot->pattern_seed);
		IOU_BUMP(patterns_checked, 1);
		if (memcmp(iou_slot_mem(ctx, cookie.slot) + IOU_MEM_DATA,
			   want, slot->pattern_len))
			IOU_BUMP(anomalies, 1);
	}
	if (res < 0)
		return;
	/* A negative result is an old kernel refusing the NOP flag,
	 * not an oracle failure; a result at all is determined. */
	if (slot->expect_res) {
		IOU_BUMP(cqe_oracles_checked, 1);
		if (res != slot->want_res)
			IOU_BUMP(anomalies, 1);
	}
	if (slot->expect_extra) {
		IOU_BUMP(cqe_oracles_checked, 1);
		/* F_32 is the mixed ring's alone: ctx_cqe32_flags(). */
		if (!extra ||
		    ((ring->flags & IORING_SETUP_CQE_MIXED) &&
		     !(flags & IORING_CQE_F_32)) ||
		    extra[0] != slot->extra1 || extra[1] != slot->extra2)
			IOU_BUMP(anomalies, 1);
	}
	if (slot->adopt == IOU_ADOPT_RES)
		adopt_fd(ctx, res);
	else if (slot->adopt == IOU_ADOPT_PIPE && res == 0) {
		int fds[2];

		memcpy(fds, iou_slot_mem(ctx, cookie.slot) + IOU_MEM_DATA,
		       sizeof(fds));
		adopt_fd(ctx, fds[0]);
		adopt_fd(ctx, fds[1]);
	} else if (slot->adopt == IOU_ADOPT_SCM)
		adopt_scm(ctx, cookie.slot);
}

bool iou_ring_overflowed(struct iou_ctx *ctx, struct iou_ring *ring)
{
	if (!ring->rings ||
	    !(__atomic_load_n(ring->sq_flags, __ATOMIC_RELAXED) &
	      IORING_SQ_CQ_OVERFLOW))
		return false;
	if (!ring->overflow_seen) {
		ring->overflow_seen = true;
		IOU_BUMP(overflow, 1);
	}
	return true;
}

unsigned int iou_reap(struct iou_ctx *ctx, struct iou_ring *ring)
{
	uint32_t head, tail, dropped;
	unsigned int nr = 0;

	if (ring->fd < 0 || !ring->rings)
		return 0;
	reconcile_ring(ctx, ring);
	head = __atomic_load_n(ring->cq_head, __ATOMIC_RELAXED);
	tail = __atomic_load_n(ring->cq_tail, __ATOMIC_ACQUIRE);
	while ((int32_t)(tail - head) > 0) {
		char *cqe = ring->cqes + (size_t)(head & (ring->cq_entries - 1)) *
					 iou_cqe_bytes(ring->flags);
		uint64_t user_data, extra[2];
		int32_t res;
		uint32_t flags, step;
		bool big;

		memcpy(&user_data, cqe, sizeof(user_data));
		memcpy(&res, cqe + 8, sizeof(res));
		memcpy(&flags, cqe + 12, sizeof(flags));
		step = iou_cqe_step(ring->flags, ring->cq_entries,
				    head, tail, flags);
		if (!step) {
			IOU_BUMP(anomalies, 1);
			break;
		}
		/* Copied before the head moves: the kernel may reuse
		 * the entries the moment it does. */
		big = (ring->flags & IORING_SETUP_CQE32) ||
		      ((flags & IORING_CQE_F_32) && step == 2);
		if (big)
			memcpy(extra, cqe + 16, sizeof(extra));
		head += step;
		__atomic_store_n(ring->cq_head, head, __ATOMIC_RELEASE);
		if (flags & IORING_CQE_F_SKIP)
			continue;
		nr++;
		cqe_seen(ctx, ring, user_data, res, flags, big ? extra : NULL);
	}
	dropped = __atomic_load_n(ring->cq_overflow, __ATOMIC_RELAXED);
	if (dropped > ring->dropped_seen) {
		IOU_BUMP(cq_dropped, dropped - ring->dropped_seen);
		ring->dropped_seen = dropped;
	}
	iou_ring_overflowed(ctx, ring);
	IOU_BUMP(cqes, nr);
	return nr;
}

unsigned int iou_reap_all(struct iou_ctx *ctx)
{
	unsigned int i, nr = 0;

	for (i = 0; i < ctx->nr_rings; i++)
		nr += iou_reap(ctx, &ctx->rings[i]);
	return nr;
}

/* CQEs in the ring, walked as the reader walks them: a skip gap is
 * not one and a 32-byte CQE is one, however many entries they take. */
unsigned int iou_cq_unreaped(struct iou_ring *ring)
{
	uint32_t head, tail;
	unsigned int nr = 0;

	if (!ring->rings)
		return 0;
	head = __atomic_load_n(ring->cq_head, __ATOMIC_RELAXED);
	tail = __atomic_load_n(ring->cq_tail, __ATOMIC_ACQUIRE);
	while ((int32_t)(tail - head) > 0) {
		char *cqe = ring->cqes +
			(size_t)(head & (ring->cq_entries - 1)) *
			iou_cqe_bytes(ring->flags);
		uint32_t flags, step;

		memcpy(&flags, cqe + 12, sizeof(flags));
		step = iou_cqe_step(ring->flags, ring->cq_entries,
				    head, tail, flags);
		if (!step)
			break;
		head += step;
		nr += !(flags & IORING_CQE_F_SKIP);
	}
	return nr;
}

static long long elapsed_ns(struct iou_ctx *ctx)
{
	struct timespec now;
	long long ns;

	clock_gettime(CLOCK_MONOTONIC, &now);
	ns = (long long)(now.tv_sec - ctx->start.tv_sec) * 1000000000LL +
	     (now.tv_nsec - ctx->start.tv_nsec);
	return ns < 0 ? 0 : ns;
}

long iou_remaining_ms(struct iou_ctx *ctx)
{
	long long left = IOU_DEADLINE_NS - elapsed_ns(ctx);

	return left <= 0 ? 0 : (long)(left / 1000000);
}

void iou_sleep_ms(struct iou_ctx *ctx, unsigned int ms)
{
	long left = iou_remaining_ms(ctx);

	if ((long)ms > left)
		ms = left;
	if (ms)
		nanosleep(&(struct timespec){ 0, (long)ms * 1000000 }, NULL);
}

struct iou_wait {
	const int *slots;
	unsigned int nr;
	unsigned int want;	/* CQEs, when no slots are named */
	struct iou_ring *ring;	/* an SQ head or an overflow flag */
	bool overflow;
	bool reap;		/* an overflow must keep its CQ */
};

static bool wait_done(struct iou_ctx *ctx, const struct iou_wait *wait,
		      unsigned int seen)
{
	unsigned int i;

	if (wait->ring)
		return wait->overflow ?
			iou_ring_overflowed(ctx, wait->ring) :
			!iou_sq_unconsumed(wait->ring);
	if (wait->want)
		return seen >= wait->want;
	for (i = 0; i < wait->nr; i++) {
		int slot = wait->slots[i];

		/* A skip-success that succeeded posts nothing, so it
		 * cannot be waited for; a dropped slot is final. */
		if (slot >= 0 && (unsigned int)slot < ctx->ledger.nr &&
		    !ctx->ledger.slots[slot].final &&
		    !ctx->ledger.slots[slot].may_skip)
			return false;
	}
	return true;
}

static unsigned int wait_loop(struct iou_ctx *ctx,
			      const struct iou_wait *wait, unsigned int ms)
{
	long long limit = elapsed_ns(ctx) + (long long)ms * 1000000;
	unsigned int seen = 0;

	if (limit > IOU_DEADLINE_NS)
		limit = IOU_DEADLINE_NS;
	for (;;) {
		long long left;

		if (wait->reap)
			seen += iou_reap_all(ctx);
		else
			iou_reconcile_all(ctx);
		if (wait_done(ctx, wait, seen))
			return seen;
		/* GETEVENTS for nothing still runs the local work
		 * DEFER_TASKRUN holds back and polls an IOPOLL ring. */
		iou_poke(ctx);
		if (wait->reap)
			seen += iou_reap_all(ctx);
		else
			iou_reconcile_all(ctx);
		left = limit - elapsed_ns(ctx);
		if (wait_done(ctx, wait, seen) || left <= 0)
			return seen;
		nanosleep(&(struct timespec){ 0, left < 500000 ? left : 500000 },
			  NULL);
	}
}

void iou_wait_slots(struct iou_ctx *ctx, const int *slots, unsigned int nr,
		    unsigned int ms)
{
	struct iou_wait wait = { .slots = slots, .nr = nr, .reap = true };

	wait_loop(ctx, &wait, ms);
}

void iou_wait_batch(struct iou_ctx *ctx, struct iou_ring *ring,
		    unsigned int ms)
{
	iou_wait_slots(ctx, ring->batch_slots, ring->batch_nr, ms);
}

unsigned int iou_wait_cqes(struct iou_ctx *ctx, unsigned int want,
			   unsigned int ms)
{
	struct iou_wait wait = { .want = want, .reap = true };

	return wait_loop(ctx, &wait, ms);
}

void iou_wait_sq_empty(struct iou_ctx *ctx, struct iou_ring *ring,
		       unsigned int ms)
{
	struct iou_wait wait = { .ring = ring };

	wait_loop(ctx, &wait, ms);
}

bool iou_wait_overflow(struct iou_ctx *ctx, struct iou_ring *ring,
		       unsigned int ms)
{
	struct iou_wait wait = { .ring = ring, .overflow = true };

	wait_loop(ctx, &wait, ms);
	return iou_ring_overflowed(ctx, ring);
}

void iou_sync_cancel_all(struct iou_ctx *ctx, struct iou_ring *ring)
{
	struct trinity_io_uring_sync_cancel_reg cancel;
	long ret, left = iou_remaining_ms(ctx);

	if (ring->fd < 0 || ring->disabled || !left)
		return;
	memset(&cancel, 0, sizeof(cancel));
	cancel.flags = IORING_ASYNC_CANCEL_ANY | IORING_ASYNC_CANCEL_ALL;
	cancel.fd = -1;
	/* io_sync_cancel() sleeps in the kernel for this long on
	 * -EALREADY, so it is part of the deadline, not beside it. */
	cancel.timeout_tv_nsec = (left < 2 ? left : 2) * 1000000;
	IOU_BUMP(cancels, 1);
	ret = iou_register(ctx, ring, IORING_REGISTER_SYNC_CANCEL, &cancel, 1);
	if (ret > 0)
		IOU_BUMP(cancels_live, 1);
}

void iou_settle(struct iou_ctx *ctx, unsigned int ms)
{
	int epoch[IOU_MAX_SLOTS];
	unsigned int i, nr = 0;

	for (i = 0; i < ctx->ledger.nr; i++)
		if (ctx->ledger.slots[i].live &&
		    ctx->ledger.slots[i].effect != IOU_FD_NONE)
			epoch[nr++] = i;
	iou_wait_slots(ctx, epoch, nr, ms);
	if (!ctx->ledger.installers && !ctx->ledger.closers)
		return;
	/* A sync cancel costs no batch, but it reaches neither the
	 * drain list nor running io-wq work, so what is still live
	 * after this is the teardown's to recycle the child over. */
	for (i = 0; i < ctx->nr_rings; i++)
		iou_sync_cancel_all(ctx, &ctx->rings[i]);
	iou_wait_slots(ctx, epoch, nr, 6);
}

bool iou_pbuf_add(struct iou_ctx *ctx, struct iou_ring *ring,
		  unsigned int bgid, unsigned int bid)
{
	struct iou_pbuf *pbuf = &ring->pbufs[bgid];
	struct trinity_io_uring_buf *buf;

	if (!pbuf->ring)
		return false;
	buf = (struct trinity_io_uring_buf *)pbuf->ring +
	      (pbuf->tail & (IOU_PBUF_ENTRIES - 1));
	buf->addr = (uint64_t)(uintptr_t)iou_pbuf_mem(ctx, ring->idx, bgid,
						       bid);
	buf->len = IOU_PBUF_LEN;
	buf->bid = bid;
	/* resv of the first entry is the tail itself; leave it. */
	pbuf->tail++;
	__atomic_store_n((uint16_t *)((char *)pbuf->ring + 14), pbuf->tail,
			 __ATOMIC_RELEASE);
	return true;
}

int iou_aux_slot(struct iou_ctx *ctx, unsigned int ring)
{
	int slot = iou_ledger_add_aux(&ctx->ledger);

	if (slot < 0)
		return -1;
	memset(&ctx->slots[slot], 0, sizeof(ctx->slots[slot]));
	ctx->slots[slot].ring = ring;
	ctx->slots[slot].close_index = -1;
	return slot;
}

static uint64_t aux_tag(struct iou_ctx *ctx, struct iou_ring *ring)
{
	int slot = iou_aux_slot(ctx, ring->idx);

	return slot < 0 ? 0 : iou_cookie_make(IOU_COOKIE_TAG, ring->idx,
					      slot, ctx->generation);
}

/*
 * Sparse fixed tables, the files given and -1 past them, two of them
 * tagged.  Identity is not assumed after churn -- an update, a
 * direct open or a MSG_RING send may have put something else in a
 * slot -- but every slot holds something sacrificial or nothing, so
 * a fixed SQE can name any of them.
 */
bool iou_register_tables(struct iou_ctx *ctx, struct iou_ring *ring,
			 const int *files, unsigned int nr_files)
{
	struct trinity_io_uring_rsrc_register reg;
	struct iovec iov[IOU_FIXED_BUFS];
	int fds[IOU_FIXED_FILES];
	uint64_t tags[IOU_FIXED_FILES];
	unsigned int i;
	bool ok = true;

	if (!ring->files_registered) {
		for (i = 0; i < IOU_FIXED_FILES; i++) {
			fds[i] = i < nr_files ? files[i] : -1;
			tags[i] = fds[i] >= 0 && i < 2 ?
				  aux_tag(ctx, ring) : 0;
		}
		memset(&reg, 0, sizeof(reg));
		reg.nr = IOU_FIXED_FILES;
		reg.data = (uint64_t)(uintptr_t)fds;
		reg.tags = (uint64_t)(uintptr_t)tags;
		ring->files_registered =
			iou_register(ctx, ring, IORING_REGISTER_FILES2, &reg,
				     sizeof(reg)) >= 0;
		ok &= ring->files_registered;
	}
	if (!ring->buffers_registered) {
		uint64_t buf_tags[IOU_FIXED_BUFS] = { 0 };

		/* Sparse as the files are: an empty iovec is a hole
		 * io_sqe_buffer_register() leaves, untagged. */
		memset(iov, 0, sizeof(iov));
		for (i = 0; i < IOU_NR_FIXED_BUFS; i++) {
			iov[IOU_BUF_INDEX(i)].iov_base = ctx->regbuf + i * 4096;
			iov[IOU_BUF_INDEX(i)].iov_len = 4096;
		}
		buf_tags[0] = aux_tag(ctx, ring);
		memset(&reg, 0, sizeof(reg));
		reg.nr = IOU_FIXED_BUFS;
		reg.data = (uint64_t)(uintptr_t)iov;
		reg.tags = (uint64_t)(uintptr_t)buf_tags;
		ring->buffers_registered =
			iou_register(ctx, ring, IORING_REGISTER_BUFFERS2, &reg,
				     sizeof(reg)) >= 0;
		ok &= ring->buffers_registered;
	}
	return ok;
}

bool iou_pbuf_register(struct iou_ctx *ctx, struct iou_ring *ring,
		       unsigned int bgid, bool kernel_mmap)
{
	struct trinity_io_uring_buf_reg reg;
	struct iou_pbuf *pbuf = &ring->pbufs[bgid];
	unsigned int bid;

	if (pbuf->ring || ring->groups[bgid].dead)
		return pbuf->ring != NULL;
	memset(&reg, 0, sizeof(reg));
	reg.ring_entries = IOU_PBUF_ENTRIES;
	reg.bgid = bgid;
	pbuf->ring_sz = 4096;
	pbuf->kernel_mmap = kernel_mmap;
	if (kernel_mmap) {
		reg.flags = IOU_PBUF_RING_MMAP;
	} else {
		pbuf->ring = mmap(NULL, pbuf->ring_sz, PROT_READ | PROT_WRITE,
				  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (pbuf->ring == MAP_FAILED) {
			pbuf->ring = NULL;
			return false;
		}
		reg.ring_addr = (uint64_t)(uintptr_t)pbuf->ring;
	}
	if (iou_register(ctx, ring, IORING_REGISTER_PBUF_RING, &reg, 1) < 0)
		goto fail;
	if (kernel_mmap) {
		ctx->direct_calls++;
		pbuf->ring = mmap(NULL, pbuf->ring_sz, PROT_READ | PROT_WRITE,
				  MAP_SHARED | MAP_POPULATE, ring->fd,
				  IORING_OFF_PBUF_RING |
				  ((uint64_t)bgid << IORING_OFF_PBUF_SHIFT));
		if (pbuf->ring == MAP_FAILED) {
			pbuf->ring = NULL;
			return false;
		}
	}
	for (bid = 0; bid < 4; bid++)
		if (iou_buf_provide(&ring->groups[bgid], bid))
			iou_pbuf_add(ctx, ring, bgid, bid);
	return true;
fail:
	if (pbuf->ring)
		munmap(pbuf->ring, pbuf->ring_sz);
	pbuf->ring = NULL;
	return false;
}

void iou_poke(struct iou_ctx *ctx)
{
	unsigned int i;

	for (i = 0; i < ctx->nr_rings; i++)
		if (!ctx->rings[i].disabled && ctx->rings[i].fd >= 0)
			iou_enter(ctx, &ctx->rings[i], 0,
				  IORING_ENTER_GETEVENTS);
}

/* The SQPOLL teardown: the tail published and no wakeup sent, so a
 * thread past its idle has not taken the entries when the ring
 * closes.  It may still wake for its own reasons; the requests are
 * parked shapes either way, and none installs an fd. */
bool iou_batch_publish_only(struct iou_ctx *ctx, struct iou_ring *ring)
{
	if (!ring->batch_open || !ring->batch_entries)
		return false;
	ring->batch_open = false;
	/* Published only: submitted is reconcile_ring()'s to say if
	 * the thread wakes for its own reasons before the close. */
	batch_published(ctx, ring);
	__atomic_store_n(ring->sq_tail, ring->local_tail, __ATOMIC_RELEASE);
	return true;
}
