#pragma once

/*
 * Pure policy for the io_uring_churn childop: ring shapes and their
 * compatibility with scenarios and teardowns, user_data cookies,
 * SQE/CQE strides, and the request and buffer ledgers the CQE reader
 * holds the kernel to.  No syscalls and no shared memory, so tests/
 * can drive it on fabricated rings.
 */

#include <stdbool.h>
#include <stdint.h>

#include "kernel/io_uring.h"

#define IOU_MAX_BATCHES		8
#define IOU_MAX_SQES		128
/* Request slots plus the aux CQEs (MSG_RING deliveries, resource
 * tags) that carry a cookie of their own.  Slots are never reused
 * within an invocation, so this is also the arena's slot count. */
#define IOU_MAX_SLOTS		192
#define IOU_MAX_BIDS		8
#define IOU_NR_RINGS		2

enum iou_scenario {
	IOU_SCEN_CORE,
	IOU_SCEN_FS,
	IOU_SCEN_NET,
	IOU_SCEN_REG,
	IOU_SCEN_ODD,
	IOU_SCEN_WAITID,
	IOU_NR_SCENARIOS,
};

enum iou_shape {
	IOU_SHAPE_VANILLA,
	IOU_SHAPE_SUBMIT_ALL,
	IOU_SHAPE_CQSIZE,
	IOU_SHAPE_COOP,
	IOU_SHAPE_DEFER,
	IOU_SHAPE_SQPOLL,
	IOU_SHAPE_R_DISABLED,
	IOU_SHAPE_SQE128,
	IOU_SHAPE_CQE32,
	IOU_SHAPE_MIXED,
	IOU_SHAPE_NO_SQARRAY,
	IOU_SHAPE_SQ_REWIND,
	IOU_SHAPE_IOPOLL,
	IOU_NR_SHAPES,
};

enum iou_teardown {
	IOU_TEAR_DRAIN,
	IOU_TEAR_CANCEL_ALL,
	IOU_TEAR_CLOSE_PARKED,
	IOU_TEAR_DEFERRED,
	IOU_TEAR_LINKED,
	IOU_TEAR_OVERFLOW,
	IOU_TEAR_SQPOLL_TAIL,
	IOU_TEAR_NEVER_ENABLED,
	IOU_NR_TEARDOWNS,
};

struct iou_plan {
	enum iou_scenario scenario;
	enum iou_shape shape;
	enum iou_teardown teardown;
	unsigned int entries;
	unsigned int cq_entries;	/* effective: 2x SQ unless CQSIZE */
	uint32_t setup_flags;
};

/* The setup flags and CQ size a shape stands for.  @variant picks
 * between the readings a shape allows (a CQ the SQ's size or four
 * times it); sanitise below is the judge of the result. */
void iou_shape_params(enum iou_shape shape, unsigned int entries,
		      unsigned int variant, uint32_t *flags,
		      unsigned int *cq_entries);

/* io_uring_sanitise_params() and io_uring_fill_params() as the
 * kernel has them, so a curated shape the kernel would refuse is a
 * policy bug the tests catch rather than a wasted invocation. */
bool iou_setup_sane(uint32_t flags, unsigned int entries,
		    unsigned int cq_entries);

bool iou_shape_fits(enum iou_scenario scenario, enum iou_shape shape);
/* Sizes are part of compatibility: an overflow of a deep CQ needs
 * one unreaped CQE past it, which the SQE and batch caps may not hold. */
bool iou_teardown_fits(enum iou_scenario scenario, enum iou_shape shape,
		       enum iou_teardown teardown, unsigned int entries,
		       unsigned int cq_entries);

/* NOPs and batches overflowing a CQ of @cq_entries from empty takes,
 * or false when the caps cannot both drive a scenario and pay for it.
 * Prior unreaped CQEs only help, so this is the worst case. */
bool iou_overflow_need(unsigned int entries, unsigned int cq_entries,
		       unsigned int *sqes, unsigned int *batches);

/* The drive's share of the caps, the teardown's reserve held back. */
void iou_drive_budgets(const struct iou_plan *plan, unsigned int *batches,
		       unsigned int *sqes);

/* Weighted so SQPOLL and IOPOLL stay rare; @draw is any u32. */
enum iou_shape iou_pick_shape(enum iou_scenario scenario, uint32_t draw);
enum iou_teardown iou_pick_teardown(enum iou_scenario scenario,
				    enum iou_shape shape,
				    unsigned int entries,
				    unsigned int cq_entries, uint32_t draw);
void iou_plan_make(struct iou_plan *plan, enum iou_scenario scenario,
		   uint32_t shape_draw, uint32_t teardown_draw,
		   uint32_t size_draw);

bool iou_op_is_128(unsigned int opcode);
bool iou_op_iopoll(unsigned int opcode);
unsigned int iou_sqe_bytes(uint32_t setup_flags);
unsigned int iou_cqe_bytes(uint32_t setup_flags);

/*
 * Entries one SQE takes at @tail, and whether a filler must go in
 * first: on a mixed ring a 128-byte op takes two contiguous entries
 * and io_init_req() refuses one starting in the last, so the last
 * entry gets a filler NOP and the op starts the ring again.
 */
unsigned int iou_sqe_place(uint32_t setup_flags, unsigned int entries,
			   uint32_t tail, unsigned int opcode,
			   bool *filler);

/*
 * CQ entries the CQE at @head takes, or 0 for a walk the kernel
 * cannot have posted (a 32-byte CQE running past the tail or the
 * ring's end).  IORING_CQE_F_SKIP is the gap io_fill_nop_cqe()
 * leaves when a 32-byte CQE would wrap.
 */
unsigned int iou_cqe_step(uint32_t setup_flags, unsigned int entries,
			  uint32_t head, uint32_t tail, uint32_t cqe_flags);

/* Whether @opcode fits at @tail with @used entries taken and
 * @reserve entries still owed to a later SQE of the same batch, so a
 * filler or a cancel is reserved rather than silently dropped. */
bool iou_batch_has_room(uint32_t setup_flags, unsigned int entries,
			uint32_t tail, unsigned int used,
			unsigned int opcode, unsigned int reserve);

/* Requests wholly inside @accepted entries, @ends being each
 * request's cumulative entry end: SQ_REWIND's enter return is
 * entries, and a 128-byte request is two of them. */
unsigned int iou_entries_accepted(const unsigned int *ends,
				  unsigned int nr, unsigned int accepted);

/* user_data: magic, generation, class, ring, slot.  The generation
 * is the invocation's, so a cookie from a ring a previous invocation
 * closed cannot read as this one's. */
enum iou_cookie_class {
	IOU_COOKIE_REQ,
	IOU_COOKIE_NOTIF,
	IOU_COOKIE_MSG,
	IOU_COOKIE_TAG,
};

struct iou_cookie {
	enum iou_cookie_class class;
	unsigned int ring;
	unsigned int slot;
	uint16_t generation;
};

uint64_t iou_cookie_make(enum iou_cookie_class class, unsigned int ring,
			 unsigned int slot, uint16_t generation);
bool iou_cookie_decode(uint64_t user_data, struct iou_cookie *cookie);

/*
 * What a request does to the fd table.  A normal installer (OPENAT,
 * SOCKET, ACCEPT, PIPE, FIXED_FD_INSTALL, an SCM_RIGHTS recv) and a
 * normal CLOSE never stand unresolved together, and no close() runs
 * while an installer is live: a number one freed is the number the
 * other installs into, and a pending SQE naming it then names a file
 * nobody chose.  Fixed slots are the kernel's table and exempt.
 */
enum iou_fd_effect {
	IOU_FD_NONE,
	IOU_FD_INSTALLER,
	IOU_FD_CLOSER,
};

struct iou_slot_state {
	uint8_t opcode;
	uint8_t effect;		/* enum iou_fd_effect */
	bool aux;		/* MSG_RING delivery or resource tag */
	bool live;
	bool final;
	bool main_seen;		/* SEND_ZC's own CQE */
	bool notif_seen;
	bool may_skip;		/* CQE_SKIP_SUCCESS: success posts nothing */
};

struct iou_ledger {
	struct iou_slot_state slots[IOU_MAX_SLOTS];
	unsigned int nr;
	unsigned int installers;
	unsigned int closers;
};

void iou_ledger_init(struct iou_ledger *ledger);

/* A slot, or -1 when the epoch rule above, a lossy batch (skip-success
 * or overflow, where a dropped CQE loses the fd) or the slot cap
 * refuses it.  The request counts live from here, so a batch cannot
 * smuggle both sides of an epoch in before either is submitted. */
int iou_ledger_add(struct iou_ledger *ledger, unsigned int opcode,
		   enum iou_fd_effect effect, bool may_skip, bool lossy);
int iou_ledger_add_aux(struct iou_ledger *ledger);

/* A request the kernel never took: SQ_REWIND resets its head to zero
 * on every commit, so the tail of a batch an init failure stopped
 * cannot be resumed and will post nothing. */
void iou_ledger_drop(struct iou_ledger *ledger, unsigned int slot);

enum iou_cqe_verdict {
	IOU_CQE_OK_MORE,
	IOU_CQE_OK_FINAL,
	IOU_CQE_OK_NOTIF,
	IOU_CQE_DUPLICATE,
	IOU_CQE_UNKNOWN,
};

enum iou_cqe_verdict iou_ledger_cqe(struct iou_ledger *ledger,
				    unsigned int slot,
				    enum iou_cookie_class class,
				    uint32_t cqe_flags);
unsigned int iou_ledger_live(const struct iou_ledger *ledger);

/* Whether a request still live may yet write user memory, which it
 * can do after the rings' close: see iou_teardown(). */
bool iou_ledger_writer_live(const struct iou_ledger *ledger);

/* Provided buffers of one group: in the kernel, or out with us on a
 * CQE.  A buffer is replenished only on its returning CQE. */
struct iou_buf_group {
	bool in_kernel[IOU_MAX_BIDS];
	bool out[IOU_MAX_BIDS];
	bool dead;	/* removed or unregistered; identity is gone */
};

bool iou_buf_provide(struct iou_buf_group *group, unsigned int bid);
bool iou_buf_returned(struct iou_buf_group *group, unsigned int bid);
bool iou_buf_replenish(struct iou_buf_group *group, unsigned int bid);
