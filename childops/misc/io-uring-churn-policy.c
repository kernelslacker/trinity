/*
 * Pure policy for io_uring_churn; see include/io-uring-churn-policy.h.
 * The setup rules mirror io_uring_sanitise_params() and
 * io_uring_fill_params() (io_uring/io_uring.c), the strides
 * io_init_req() and io_get_cqe_overflow().
 */

#include <string.h>

#include "io-uring-churn-policy.h"

void iou_shape_params(enum iou_shape shape, unsigned int entries,
		      unsigned int variant, uint32_t *flags,
		      unsigned int *cq_entries)
{
	*cq_entries = 0;
	switch (shape) {
	case IOU_SHAPE_VANILLA:
		*flags = 0;
		break;
	case IOU_SHAPE_SUBMIT_ALL:
		*flags = IORING_SETUP_SUBMIT_ALL;
		break;
	case IOU_SHAPE_CQSIZE:
		*flags = IORING_SETUP_CQSIZE;
		/* The SQ's own size overflows readily; four times it
		 * is the deep CQ a multishot burst wants. */
		*cq_entries = variant & 1 ? entries * 4 : entries;
		break;
	case IOU_SHAPE_COOP:
		*flags = IORING_SETUP_COOP_TASKRUN |
			 IORING_SETUP_TASKRUN_FLAG;
		break;
	case IOU_SHAPE_DEFER:
		*flags = IORING_SETUP_SINGLE_ISSUER |
			 IORING_SETUP_DEFER_TASKRUN |
			 IORING_SETUP_TASKRUN_FLAG;
		break;
	case IOU_SHAPE_SQPOLL:
		*flags = IORING_SETUP_SQPOLL;
		break;
	case IOU_SHAPE_R_DISABLED:
		*flags = IORING_SETUP_R_DISABLED;
		break;
	case IOU_SHAPE_SQE128:
		*flags = IORING_SETUP_SQE128;
		break;
	case IOU_SHAPE_CQE32:
		*flags = IORING_SETUP_CQE32;
		break;
	case IOU_SHAPE_MIXED:
		*flags = IORING_SETUP_SQE_MIXED | IORING_SETUP_CQE_MIXED;
		break;
	case IOU_SHAPE_NO_SQARRAY:
		*flags = IORING_SETUP_NO_SQARRAY;
		break;
	case IOU_SHAPE_SQ_REWIND:
		*flags = IORING_SETUP_NO_SQARRAY | IORING_SETUP_SQ_REWIND;
		break;
	case IOU_SHAPE_IOPOLL:
		*flags = IORING_SETUP_IOPOLL;
		break;
	default:
		*flags = 0;
		break;
	}
}

bool iou_setup_sane(uint32_t flags, unsigned int entries,
		    unsigned int cq_entries)
{
	const uint32_t known = IORING_SETUP_IOPOLL | IORING_SETUP_SQPOLL |
		IORING_SETUP_SQ_AFF | IORING_SETUP_CQSIZE |
		IORING_SETUP_CLAMP | IORING_SETUP_ATTACH_WQ |
		IORING_SETUP_R_DISABLED | IORING_SETUP_SUBMIT_ALL |
		IORING_SETUP_COOP_TASKRUN | IORING_SETUP_TASKRUN_FLAG |
		IORING_SETUP_SQE128 | IORING_SETUP_CQE32 |
		IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN |
		IORING_SETUP_NO_MMAP | IORING_SETUP_REGISTERED_FD_ONLY |
		IORING_SETUP_NO_SQARRAY | IORING_SETUP_HYBRID_IOPOLL |
		IORING_SETUP_CQE_MIXED | IORING_SETUP_SQE_MIXED |
		IORING_SETUP_SQ_REWIND;

	if (flags & ~known)
		return false;
	if ((flags & IORING_SETUP_SQ_REWIND) &&
	    ((flags & IORING_SETUP_SQPOLL) ||
	     !(flags & IORING_SETUP_NO_SQARRAY)))
		return false;
	if ((flags & IORING_SETUP_REGISTERED_FD_ONLY) &&
	    !(flags & IORING_SETUP_NO_MMAP))
		return false;
	if ((flags & IORING_SETUP_SQPOLL) &&
	    (flags & (IORING_SETUP_COOP_TASKRUN |
		      IORING_SETUP_TASKRUN_FLAG |
		      IORING_SETUP_DEFER_TASKRUN)))
		return false;
	if ((flags & IORING_SETUP_TASKRUN_FLAG) &&
	    !(flags & (IORING_SETUP_COOP_TASKRUN |
		       IORING_SETUP_DEFER_TASKRUN)))
		return false;
	if ((flags & IORING_SETUP_HYBRID_IOPOLL) &&
	    !(flags & IORING_SETUP_IOPOLL))
		return false;
	if ((flags & IORING_SETUP_DEFER_TASKRUN) &&
	    !(flags & IORING_SETUP_SINGLE_ISSUER))
		return false;
	if ((flags & (IORING_SETUP_CQE32 | IORING_SETUP_CQE_MIXED)) ==
	    (IORING_SETUP_CQE32 | IORING_SETUP_CQE_MIXED))
		return false;
	if ((flags & (IORING_SETUP_SQE128 | IORING_SETUP_SQE_MIXED)) ==
	    (IORING_SETUP_SQE128 | IORING_SETUP_SQE_MIXED))
		return false;
	if (!entries || (entries > 32768 && !(flags & IORING_SETUP_CLAMP)))
		return false;
	if (flags & IORING_SETUP_CQSIZE) {
		if (!cq_entries ||
		    (cq_entries > 65536 && !(flags & IORING_SETUP_CLAMP)))
			return false;
		/* Both round up to a power of two first; ours already
		 * are, and a CQ below the SQ is refused either way. */
		if (cq_entries < entries)
			return false;
	}
	/* rings_size(): a mixed ring of one entry holds no big entry. */
	if ((flags & IORING_SETUP_SQE_MIXED) && entries < 2)
		return false;
	if ((flags & IORING_SETUP_CQE_MIXED) &&
	    (flags & IORING_SETUP_CQSIZE) && cq_entries < 2)
		return false;
	return true;
}

bool iou_shape_fits(enum iou_scenario scenario, enum iou_shape shape)
{
	if (scenario >= IOU_NR_SCENARIOS || shape >= IOU_NR_SHAPES)
		return false;
	switch (shape) {
	case IOU_SHAPE_IOPOLL:
		/* io_init_req() refuses every opcode without .iopoll,
		 * which is most of every other scenario. */
		return scenario == IOU_SCEN_ODD;
	case IOU_SHAPE_R_DISABLED:
		/* Restrictions name the odd scenario's short opcode
		 * list; a general scenario would run on -EACCES. */
		return scenario == IOU_SCEN_ODD;
	case IOU_SHAPE_SQPOLL:
		/* Not registration, whose second ring attaches to the
		 * first's io-wq and takes its buffers, and not WAITID,
		 * whose helper the SQ thread would wait on. */
		return scenario != IOU_SCEN_REG &&
		       scenario != IOU_SCEN_WAITID;
	default:
		return true;
	}
}

bool iou_overflow_need(unsigned int entries, unsigned int cq_entries,
		       unsigned int *sqes, unsigned int *batches)
{
	if (!entries || !cq_entries)
		return false;
	*sqes = cq_entries + 1;
	*batches = (*sqes + entries - 1) / entries;
	/* A scenario still has to run in what is left: two batches
	 * and a batch of SQEs at the least.  SQ32 with a 4x CQ wants
	 * 129 NOPs alone, past the cap before any drive work. */
	return *batches + 2 <= IOU_MAX_BATCHES &&
	       *sqes + entries <= IOU_MAX_SQES;
}

void iou_drive_budgets(const struct iou_plan *plan, unsigned int *batches,
		       unsigned int *sqes)
{
	unsigned int need_sqes, need_batches;

	if (plan->teardown == IOU_TEAR_OVERFLOW &&
	    iou_overflow_need(plan->entries, plan->cq_entries,
			      &need_sqes, &need_batches)) {
		*batches = IOU_MAX_BATCHES - need_batches;
		*sqes = IOU_MAX_SQES - need_sqes;
		return;
	}
	/* Every other arm is a batch or two of a few SQEs. */
	*batches = 5;
	*sqes = 80;
}

bool iou_teardown_fits(enum iou_scenario scenario, enum iou_shape shape,
		       enum iou_teardown teardown, unsigned int entries,
		       unsigned int cq_entries)
{
	unsigned int need_sqes, need_batches;

	if (!iou_shape_fits(scenario, shape) || teardown >= IOU_NR_TEARDOWNS)
		return false;
	if (teardown == IOU_TEAR_OVERFLOW &&
	    !iou_overflow_need(entries, cq_entries, &need_sqes, &need_batches))
		return false;
	if (teardown == IOU_TEAR_NEVER_ENABLED)
		return shape == IOU_SHAPE_R_DISABLED;
	if (shape == IOU_SHAPE_R_DISABLED && scenario != IOU_SCEN_ODD)
		return false;
	if (teardown == IOU_TEAR_SQPOLL_TAIL)
		return shape == IOU_SHAPE_SQPOLL;
	if (shape == IOU_SHAPE_IOPOLL)
		/* No poll or timeout to park and no cancel opcode, so
		 * close-parked would be an async NOP that has usually
		 * finished: a drain or an overflowed CQ only. */
		return teardown == IOU_TEAR_DRAIN ||
		       teardown == IOU_TEAR_OVERFLOW;
	return true;
}

/* Weighted pick over the rows a filter leaves.  The weights are the
 * point: SQPOLL spawns a kernel thread a child and IOPOLL needs a
 * direct-IO file the scratch may not be, so both stay rare. */
static const unsigned int shape_weights[IOU_NR_SHAPES] = {
	[IOU_SHAPE_VANILLA] = 20,	[IOU_SHAPE_SUBMIT_ALL] = 10,
	[IOU_SHAPE_CQSIZE] = 8,		[IOU_SHAPE_COOP] = 8,
	[IOU_SHAPE_DEFER] = 8,		[IOU_SHAPE_SQPOLL] = 2,
	[IOU_SHAPE_R_DISABLED] = 6,	[IOU_SHAPE_SQE128] = 6,
	[IOU_SHAPE_CQE32] = 6,		[IOU_SHAPE_MIXED] = 8,
	[IOU_SHAPE_NO_SQARRAY] = 6,	[IOU_SHAPE_SQ_REWIND] = 6,
	[IOU_SHAPE_IOPOLL] = 3,
};

static const unsigned int teardown_weights[IOU_NR_TEARDOWNS] = {
	[IOU_TEAR_DRAIN] = 16,		[IOU_TEAR_CANCEL_ALL] = 14,
	[IOU_TEAR_CLOSE_PARKED] = 14,	[IOU_TEAR_DEFERRED] = 10,
	[IOU_TEAR_LINKED] = 12,		[IOU_TEAR_OVERFLOW] = 10,
	[IOU_TEAR_SQPOLL_TAIL] = 12,	[IOU_TEAR_NEVER_ENABLED] = 12,
};

enum iou_shape iou_pick_shape(enum iou_scenario scenario, uint32_t draw)
{
	unsigned int total = 0, i;

	for (i = 0; i < IOU_NR_SHAPES; i++)
		if (iou_shape_fits(scenario, i))
			total += shape_weights[i];
	if (!total)
		return IOU_SHAPE_VANILLA;
	draw %= total;
	for (i = 0; i < IOU_NR_SHAPES; i++) {
		if (!iou_shape_fits(scenario, i))
			continue;
		if (draw < shape_weights[i])
			return i;
		draw -= shape_weights[i];
	}
	return IOU_SHAPE_VANILLA;
}

enum iou_teardown iou_pick_teardown(enum iou_scenario scenario,
				    enum iou_shape shape,
				    unsigned int entries,
				    unsigned int cq_entries, uint32_t draw)
{
	unsigned int total = 0, i;

	for (i = 0; i < IOU_NR_TEARDOWNS; i++)
		if (iou_teardown_fits(scenario, shape, i, entries, cq_entries))
			total += teardown_weights[i];
	if (!total)
		return IOU_TEAR_DRAIN;
	draw %= total;
	for (i = 0; i < IOU_NR_TEARDOWNS; i++) {
		if (!iou_teardown_fits(scenario, shape, i, entries, cq_entries))
			continue;
		if (draw < teardown_weights[i])
			return i;
		draw -= teardown_weights[i];
	}
	return IOU_TEAR_DRAIN;
}

void iou_plan_make(struct iou_plan *plan, enum iou_scenario scenario,
		   uint32_t shape_draw, uint32_t teardown_draw,
		   uint32_t size_draw)
{
	static const unsigned int sizes[] = { 8, 16, 32 };

	memset(plan, 0, sizeof(*plan));
	plan->scenario = scenario;
	plan->shape = iou_pick_shape(scenario, shape_draw);
	plan->entries = plan->shape == IOU_SHAPE_IOPOLL ? 8 :
			sizes[size_draw % 3];
	iou_shape_params(plan->shape, plan->entries, size_draw >> 8,
			 &plan->setup_flags, &plan->cq_entries);
	/* io_uring_fill_params(): no CQSIZE, a CQ twice the SQ. */
	if (!plan->cq_entries)
		plan->cq_entries = plan->entries * 2;
	if (!iou_setup_sane(plan->setup_flags, plan->entries,
			    plan->cq_entries)) {
		/* A curated shape the kernel's sanitise refuses is a
		 * policy bug; drive vanilla rather than waste the
		 * invocation proving it. */
		plan->shape = IOU_SHAPE_VANILLA;
		plan->setup_flags = 0;
		plan->cq_entries = plan->entries * 2;
	}
	plan->teardown = iou_pick_teardown(scenario, plan->shape,
					   plan->entries, plan->cq_entries,
					   teardown_draw);
}

bool iou_op_is_128(unsigned int opcode)
{
	return opcode == IORING_OP_NOP128 ||
	       opcode == IORING_OP_URING_CMD128;
}

/* The .iopoll rows of io_issue_defs[] (io_uring/opdef.c). */
bool iou_op_iopoll(unsigned int opcode)
{
	switch (opcode) {
	case IORING_OP_NOP:
	case IORING_OP_READV:
	case IORING_OP_WRITEV:
	case IORING_OP_READ_FIXED:
	case IORING_OP_WRITE_FIXED:
	case IORING_OP_FILES_UPDATE:
	case IORING_OP_READ:
	case IORING_OP_WRITE:
	case IORING_OP_PROVIDE_BUFFERS:
	case IORING_OP_REMOVE_BUFFERS:
	case IORING_OP_MSG_RING:
	case IORING_OP_URING_CMD:
	case IORING_OP_READV_FIXED:
	case IORING_OP_WRITEV_FIXED:
	case IORING_OP_NOP128:
	case IORING_OP_URING_CMD128:
		return true;
	default:
		return false;
	}
}

unsigned int iou_sqe_bytes(uint32_t setup_flags)
{
	/* A mixed ring's entries stay 64 bytes; a big op takes two. */
	return setup_flags & IORING_SETUP_SQE128 ? 128 : 64;
}

unsigned int iou_cqe_bytes(uint32_t setup_flags)
{
	return setup_flags & IORING_SETUP_CQE32 ? 32 : 16;
}

unsigned int iou_sqe_place(uint32_t setup_flags, unsigned int entries,
			   uint32_t tail, unsigned int opcode, bool *filler)
{
	*filler = false;
	if (!entries || !(setup_flags & IORING_SETUP_SQE_MIXED) ||
	    !iou_op_is_128(opcode))
		return 1;
	*filler = (tail & (entries - 1)) == entries - 1;
	return 2 + *filler;
}

unsigned int iou_cqe_step(uint32_t setup_flags, unsigned int entries,
			  uint32_t head, uint32_t tail, uint32_t cqe_flags)
{
	int32_t avail = (int32_t)(tail - head);

	if (!entries || avail <= 0)
		return 0;
	if (!(setup_flags & IORING_SETUP_CQE_MIXED))
		return 1;	/* CQE32 advances the tail by one too */
	if (cqe_flags & IORING_CQE_F_SKIP)
		return 1;
	if (!(cqe_flags & IORING_CQE_F_32))
		return 1;
	if (avail < 2 || (head & (entries - 1)) == entries - 1)
		return 0;
	return 2;
}

bool iou_batch_has_room(uint32_t setup_flags, unsigned int entries,
			uint32_t tail, unsigned int used,
			unsigned int opcode, unsigned int reserve)
{
	bool filler;
	unsigned int needed = iou_sqe_place(setup_flags, entries, tail,
					    opcode, &filler);

	return used <= entries && reserve <= entries &&
	       needed <= entries - used &&
	       reserve <= entries - used - needed;
}

unsigned int iou_entries_accepted(const unsigned int *ends,
				  unsigned int nr, unsigned int accepted)
{
	unsigned int i = 0;

	while (i < nr && ends[i] <= accepted)
		i++;
	return i;
}

#define IOU_COOKIE_MAGIC	0x1097U

uint64_t iou_cookie_make(enum iou_cookie_class class, unsigned int ring,
			 unsigned int slot, uint16_t generation)
{
	return ((uint64_t)IOU_COOKIE_MAGIC << 48) |
	       ((uint64_t)generation << 32) |
	       ((uint64_t)(class & 0xf) << 28) |
	       ((uint64_t)(ring & 0xf) << 24) |
	       (slot & 0xffffffU);
}

bool iou_cookie_decode(uint64_t user_data, struct iou_cookie *cookie)
{
	if ((user_data >> 48) != IOU_COOKIE_MAGIC)
		return false;
	cookie->generation = (user_data >> 32) & 0xffff;
	cookie->class = (user_data >> 28) & 0xf;
	cookie->ring = (user_data >> 24) & 0xf;
	cookie->slot = user_data & 0xffffffU;
	return cookie->class <= IOU_COOKIE_TAG &&
	       cookie->ring < IOU_NR_RINGS &&
	       cookie->slot < IOU_MAX_SLOTS;
}

void iou_ledger_init(struct iou_ledger *ledger)
{
	memset(ledger, 0, sizeof(*ledger));
}

int iou_ledger_add(struct iou_ledger *ledger, unsigned int opcode,
		   enum iou_fd_effect effect, bool may_skip, bool lossy)
{
	struct iou_slot_state *slot;

	/* An opcode past the known ones is a contained invalid. */
	if (ledger->nr >= IOU_MAX_SLOTS || opcode > 0xff)
		return -1;
	if (effect == IOU_FD_INSTALLER &&
	    (ledger->closers || may_skip || lossy))
		return -1;
	if (effect == IOU_FD_CLOSER && ledger->installers)
		return -1;
	slot = &ledger->slots[ledger->nr];
	memset(slot, 0, sizeof(*slot));
	slot->opcode = opcode;
	slot->effect = effect;
	slot->live = true;
	slot->may_skip = may_skip;
	if (effect == IOU_FD_INSTALLER)
		ledger->installers++;
	else if (effect == IOU_FD_CLOSER)
		ledger->closers++;
	return ledger->nr++;
}

int iou_ledger_add_aux(struct iou_ledger *ledger)
{
	struct iou_slot_state *slot;

	if (ledger->nr >= IOU_MAX_SLOTS)
		return -1;
	slot = &ledger->slots[ledger->nr];
	memset(slot, 0, sizeof(*slot));
	slot->aux = true;
	slot->live = true;
	return ledger->nr++;
}

static void ledger_finish(struct iou_ledger *ledger,
			  struct iou_slot_state *slot)
{
	slot->live = false;
	slot->final = true;
	if (slot->effect == IOU_FD_INSTALLER && ledger->installers)
		ledger->installers--;
	else if (slot->effect == IOU_FD_CLOSER && ledger->closers)
		ledger->closers--;
}

void iou_ledger_drop(struct iou_ledger *ledger, unsigned int slot_nr)
{
	if (slot_nr < ledger->nr && ledger->slots[slot_nr].live)
		ledger_finish(ledger, &ledger->slots[slot_nr]);
}

enum iou_cqe_verdict iou_ledger_cqe(struct iou_ledger *ledger,
				    unsigned int slot_nr,
				    enum iou_cookie_class class,
				    uint32_t cqe_flags)
{
	struct iou_slot_state *slot;
	bool zc;

	if (slot_nr >= ledger->nr)
		return IOU_CQE_UNKNOWN;
	slot = &ledger->slots[slot_nr];
	if (slot->final)
		return IOU_CQE_DUPLICATE;
	if (slot->aux) {
		if (class != IOU_COOKIE_MSG && class != IOU_COOKIE_TAG)
			return IOU_CQE_UNKNOWN;
		ledger_finish(ledger, slot);
		return IOU_CQE_OK_FINAL;
	}
	zc = slot->opcode == IORING_OP_SEND_ZC ||
	     slot->opcode == IORING_OP_SENDMSG_ZC;
	if (class == IOU_COOKIE_NOTIF) {
		/* The notification is task work and the send's own CQE
		 * a submit flush, so either can land first; the slot
		 * is final only once both have. */
		if (!zc || slot->notif_seen)
			return slot->notif_seen ? IOU_CQE_DUPLICATE :
						  IOU_CQE_UNKNOWN;
		slot->notif_seen = true;
		if (slot->main_seen)
			ledger_finish(ledger, slot);
		return IOU_CQE_OK_NOTIF;
	}
	if (class != IOU_COOKIE_REQ)
		return IOU_CQE_UNKNOWN;
	if (zc) {
		if (slot->main_seen)
			return IOU_CQE_DUPLICATE;
		slot->main_seen = true;
		/* No F_MORE is a prep failure before a notification
		 * was owed; with one, the buffer is the kernel's
		 * until the notification says otherwise. */
		if (!(cqe_flags & IORING_CQE_F_MORE) || slot->notif_seen) {
			ledger_finish(ledger, slot);
			return IOU_CQE_OK_FINAL;
		}
		return IOU_CQE_OK_MORE;
	}
	if (cqe_flags & IORING_CQE_F_MORE)
		return IOU_CQE_OK_MORE;
	ledger_finish(ledger, slot);
	return IOU_CQE_OK_FINAL;
}

unsigned int iou_ledger_live(const struct iou_ledger *ledger)
{
	unsigned int i, live = 0;

	/* A skip-success request that succeeded posts nothing, so it
	 * cannot be waited for; its slot stays pinned to the ring's
	 * death all the same.  Aux CQEs are not requests in flight. */
	for (i = 0; i < ledger->nr; i++)
		if (ledger->slots[i].live && !ledger->slots[i].may_skip &&
		    !ledger->slots[i].aux)
			live++;
	return live;
}

/*
 * Opcodes whose requests write no user memory once submitted: they
 * touch none, or only read it, a buffer to write or send, a path, or
 * a timespec, sockaddr, epoll_event or xattr value the prep copies
 * in.  Every other opcode may: a read or recv into its buffer, the
 * results of STATX, GETXATTR, ACCEPT, EPOLL_WAIT, WAITID and PIPE,
 * the indices an allocating FILES_UPDATE hands back, MADVISE on the
 * pages, a URING_CMD's answer, and any opcode added since.
 */
static bool iou_op_writes_user_memory(unsigned int opcode)
{
	switch (opcode) {
	case IORING_OP_NOP:
	case IORING_OP_NOP128:
	case IORING_OP_POLL_ADD:
	case IORING_OP_POLL_REMOVE:
	case IORING_OP_TIMEOUT:
	case IORING_OP_TIMEOUT_REMOVE:
	case IORING_OP_LINK_TIMEOUT:
	case IORING_OP_ASYNC_CANCEL:
	case IORING_OP_WRITE:
	case IORING_OP_WRITEV:
	case IORING_OP_WRITE_FIXED:
	case IORING_OP_WRITEV_FIXED:
	case IORING_OP_SEND:
	case IORING_OP_SENDMSG:
	case IORING_OP_SEND_ZC:
	case IORING_OP_SENDMSG_ZC:
	case IORING_OP_SOCKET:
	case IORING_OP_CONNECT:
	case IORING_OP_BIND:
	case IORING_OP_LISTEN:
	case IORING_OP_SHUTDOWN:
	case IORING_OP_OPENAT:
	case IORING_OP_OPENAT2:
	case IORING_OP_CLOSE:
	case IORING_OP_UNLINKAT:
	case IORING_OP_RENAMEAT:
	case IORING_OP_MKDIRAT:
	case IORING_OP_SYMLINKAT:
	case IORING_OP_LINKAT:
	case IORING_OP_SETXATTR:
	case IORING_OP_FSETXATTR:
	case IORING_OP_FSYNC:
	case IORING_OP_SYNC_FILE_RANGE:
	case IORING_OP_FALLOCATE:
	case IORING_OP_FADVISE:
	case IORING_OP_FTRUNCATE:
	case IORING_OP_SPLICE:
	case IORING_OP_TEE:
	case IORING_OP_EPOLL_CTL:
	case IORING_OP_FUTEX_WAIT:
	case IORING_OP_FUTEX_WAKE:
	case IORING_OP_FUTEX_WAITV:
	case IORING_OP_MSG_RING:
	case IORING_OP_PROVIDE_BUFFERS:
	case IORING_OP_REMOVE_BUFFERS:
	case IORING_OP_FIXED_FD_INSTALL:
		return false;
	default:
		return true;
	}
}

bool iou_ledger_writer_live(const struct iou_ledger *ledger)
{
	unsigned int i;

	for (i = 0; i < ledger->nr; i++)
		if (ledger->slots[i].live &&
		    iou_op_writes_user_memory(ledger->slots[i].opcode))
			return true;
	return false;
}

bool iou_buf_provide(struct iou_buf_group *group, unsigned int bid)
{
	if (group->dead || bid >= IOU_MAX_BIDS || group->in_kernel[bid] ||
	    group->out[bid])
		return false;
	group->in_kernel[bid] = true;
	return true;
}

bool iou_buf_returned(struct iou_buf_group *group, unsigned int bid)
{
	if (bid >= IOU_MAX_BIDS || !group->in_kernel[bid])
		return false;
	group->in_kernel[bid] = false;
	group->out[bid] = true;
	return true;
}

bool iou_buf_replenish(struct iou_buf_group *group, unsigned int bid)
{
	if (group->dead || bid >= IOU_MAX_BIDS || !group->out[bid])
		return false;
	group->out[bid] = false;
	group->in_kernel[bid] = true;
	return true;
}
