#pragma once

/*
 * Cross-file state for io_uring_churn: the transport
 * (io-uring-churn.c), the scenarios it drives, and the per-request
 * slots neither reuses nor frees before the rings die.
 */

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>

#include "io-uring-churn-policy.h"

/* At dormant_default 0 this is a measurable share of fleet
 * iterations, so the waits are the budget: no drive batch starts
 * past 30 ms, and every ring wait or sleep ends by 45 ms from the
 * invocation's start, however many of them a scenario asks for
 * (the killed helper then gets 5 ms more to be reaped).
 * What is left unbounded is kernel time inside a syscall -- a ring
 * close waiting on io-wq, a rare fsync -- which alarm(1) prices. */
#define IOU_DRIVE_NS		30000000L
#define IOU_DEADLINE_NS		45000000L
#define IOU_SLOT_BYTES		2048
#define IOU_MAX_FDS		64
#define IOU_MAX_ADOPTED		16
#define IOU_NR_BGIDS		4	/* 1 legacy, 2 pbuf, 3 pbuf mmap */
#define IOU_PBUF_ENTRIES	8
#define IOU_PBUF_LEN		512
#define IOU_FIXED_FILES		12
/* Eight buffer slots, the odd ones holes: a buffer at IOU_BUF_INDEX(n)
 * is regbuf page n, and an update can install into a hole. */
#define IOU_FIXED_BUFS		8
#define IOU_NR_FIXED_BUFS	4
#define IOU_BUF_INDEX(n)	((n) * 2)

/* One slot's memory.  Fixed offsets rather than a struct: the
 * kernel writes several of these at once, and a union would say
 * they may overlap when they may not. */
#define IOU_MEM_DATA		0	/* 512: payload, pattern, fds */
#define IOU_MEM_NAME		512	/* 128 */
#define IOU_MEM_NAME2		640	/* 128 */
#define IOU_MEM_IOV		768	/* 64: four iovecs */
#define IOU_MEM_MSG		832	/* 64: a msghdr */
#define IOU_MEM_CONTROL		896	/* 256: cmsg space */
#define IOU_MEM_ADDR		1152	/* 128: a sockaddr */
#define IOU_MEM_AUX		1280	/* 768: timespec, statx, how, events */

/* struct io_uring_sqe as the kernel reads it, under our own name:
 * an old uapi header lacks the later union arms, and every field
 * here is one of the offsets they overlay. */
struct iou_sqe {
	uint8_t opcode;
	uint8_t flags;
	uint16_t ioprio;
	int32_t fd;
	union {
		uint64_t off;		/* addr2 */
		struct {
			uint32_t cmd_op;
			uint32_t pad1;
		};
	};
	union {
		uint64_t addr;		/* splice_off_in */
		struct {
			uint32_t level;
			uint32_t optname;
		};
	};
	uint32_t len;
	uint32_t op_flags;
	uint64_t user_data;
	uint16_t buf_index;
	uint16_t personality;
	uint32_t file_index;	/* splice_fd_in, optlen, addr_len */
	uint64_t addr3;		/* optval */
	uint64_t pad2;
};
_Static_assert(sizeof(struct iou_sqe) == 64, "iou_sqe is one SQE");
_Static_assert(offsetof(struct iou_sqe, user_data) == 32, "sqe layout");
_Static_assert(offsetof(struct iou_sqe, addr3) == 48, "sqe layout");

struct iou_pbuf {
	void *ring;		/* io_uring_buf ring, ours or the kernel's */
	size_t ring_sz;
	bool kernel_mmap;
	uint16_t tail;
};

struct iou_ring {
	int fd;
	unsigned int idx;
	uint32_t flags;
	uint32_t features;
	unsigned int entries;
	unsigned int cq_entries;
	void *rings;
	size_t rings_sz;
	void *sqes;
	size_t sqes_sz;
	uint32_t *sq_head;
	uint32_t *sq_tail;
	uint32_t *sq_flags;
	uint32_t *sq_array;	/* NULL under NO_SQARRAY */
	uint32_t *cq_head;
	uint32_t *cq_tail;
	uint32_t *cq_overflow;
	char *cqes;
	uint32_t local_tail;
	unsigned int batch_entries;
	/* The last batch, kept past its submit so a scenario can wait
	 * for exactly its slots; ends are cumulative SQ entries. */
	int batch_slots[40];
	unsigned int batch_ends[40];
	unsigned int batch_nr;
	bool batch_open;
	bool batch_lossy;
	bool disabled;
	bool skip_used;		/* drain is refused from here on */
	bool files_registered;
	bool buffers_registered;
	int personality;
	int registered_index;	/* task registered-ring index, or -1 */
	bool use_registered;
	uint32_t dropped_seen;	/* cq_overflow: CQEs dropped, not listed */
	bool overflow_seen;	/* IORING_SQ_CQ_OVERFLOW, counted once */
	struct iou_buf_group groups[IOU_NR_BGIDS];
	struct iou_pbuf pbufs[IOU_NR_BGIDS];
};

enum iou_adopt {
	IOU_ADOPT_NONE,
	IOU_ADOPT_RES,		/* cqe->res is a normal fd */
	IOU_ADOPT_PIPE,		/* two fds in the slot's data */
	IOU_ADOPT_SCM,		/* SCM_RIGHTS in the slot's control */
};

struct iou_slot {
	unsigned int ring;
	int res;
	bool res_seen;
	enum iou_adopt adopt;
	int close_index;	/* held-fd a normal CLOSE names, or -1 */
	unsigned int bgid;	/* buffer-select group, or 0 */
	bool cancel;
	bool cancel_all;
	bool expect_msg;
	int32_t msg_res;
	unsigned int pattern_len;
	uint8_t pattern_seed;
	/* Submission accounting: published to the SQ tail, then
	 * counted submitted only once the kernel's head passes sq_end
	 * (or SQ_REWIND's enter return covers it). */
	uint32_t sq_end;
	unsigned int sq_entries;
	bool published;
	bool accounted;
	/* Determined NOP oracles: an injected result, CQE32 extras. */
	bool expect_res;
	int32_t want_res;
	bool expect_extra;
	uint64_t extra1, extra2;
};

struct iou_ctx {
	struct iou_plan plan;
	struct timespec start;
	uint16_t generation;
	uint32_t variant;
	struct iou_ledger ledger;
	struct iou_slot slots[IOU_MAX_SLOTS];
	struct iou_ring rings[IOU_NR_RINGS];
	unsigned int nr_rings;
	char *arena;		/* slot memory, then provided buffers */
	size_t arena_sz;
	char *regbuf;		/* a few pages: locked_vm is per-user */
	size_t regbuf_sz;
	char *advice;		/* MADVISE's own range */
	size_t advice_sz;
	int fds[IOU_MAX_FDS];	/* every sacrificial fd, rings apart */
	unsigned int nr_fds;
	unsigned int nr_adopted;
	unsigned int batches;
	unsigned int batch_budget;
	unsigned int sqes;	/* entries built, against the budget */
	unsigned int sqe_budget;
	unsigned int submitted;	/* entries the kernel consumed */
	unsigned long direct_calls;
	bool data_path;
	bool teardown;		/* the budget no longer gates batches */
	bool quiet;		/* the WAITID helper: not the op's counters */
	bool recycle_child;	/* an fd or helper this child cannot contain */
	char prefix[64];
	char scratch[PATH_MAX + 32];	/* absolute: SETXATTR knows no dirfd */
	struct sockaddr_storage tcp_addr;
	socklen_t tcp_addrlen;
	struct sockaddr_storage unix_addr;
	socklen_t unix_addrlen;
	pid_t helper;
	bool helper_reaped;
	/* The scenario's subset, -1 for what it did not make.  All are
	 * in fds[] too, which is what closes them. */
	int dirfd, file, tmpfile, memfd, direct;
	int pipe_fds[2], pipe2_fds[2], pair[2];
	int park_fds[2];	/* never written: a poll on it stays parked */
	int unix_listener, unix_client;
	int tcp_listener, tcp_client, tcp_peer;
	int eventfd, timerfd, epoll;
};

/* ctx in scope at every site, NULL only before one is made.  The
 * helper's private ring is quiet: its CQEs are never read, so its
 * rings and SQEs in the totals would price work nobody judged. */
#define IOU_BUMP(field, n)						\
	do {								\
		if (!(ctx && ctx->quiet))				\
			__atomic_add_fetch(				\
				&shm->stats.io_uring_churn.field, (n),	\
				__ATOMIC_RELAXED);			\
	} while (0)

/* io-uring-churn-ring.c: rings, batches, CQEs and the scratch hooks. */
extern bool iou_scratch_created;
bool iou_ring_create(struct iou_ctx *ctx, unsigned int idx,
		     uint32_t flags, unsigned int entries,
		     unsigned int cq_entries, int wq_fd);
long iou_register(struct iou_ctx *ctx, struct iou_ring *ring,
		  unsigned int opcode, void *arg, unsigned int nr_args);
bool iou_batch_begin(struct iou_ctx *ctx, struct iou_ring *ring,
		     bool lossy);
struct iou_sqe *iou_add(struct iou_ctx *ctx, struct iou_ring *ring,
			unsigned int opcode, enum iou_fd_effect effect,
			uint8_t sqe_flags, int *slot);
bool iou_batch_submit(struct iou_ctx *ctx, struct iou_ring *ring);
bool iou_ring_room(struct iou_ctx *ctx, struct iou_ring *ring,
		   unsigned int opcode, unsigned int reserve);
unsigned int iou_reap(struct iou_ctx *ctx, struct iou_ring *ring);
unsigned int iou_reap_all(struct iou_ctx *ctx);
void iou_reconcile_all(struct iou_ctx *ctx);
unsigned int iou_cq_unreaped(struct iou_ring *ring);
unsigned int iou_sq_unconsumed(struct iou_ring *ring);
bool iou_ring_overflowed(struct iou_ctx *ctx, struct iou_ring *ring);
/* Waits name what they are for -- slots, a CQE count, an SQ head --
 * and return as soon as it lands; parked work beside it costs
 * nothing.  Every one is clamped to the invocation deadline. */
void iou_wait_slots(struct iou_ctx *ctx, const int *slots, unsigned int nr,
		    unsigned int ms);
void iou_wait_batch(struct iou_ctx *ctx, struct iou_ring *ring,
		    unsigned int ms);
unsigned int iou_wait_cqes(struct iou_ctx *ctx, unsigned int want,
			   unsigned int ms);
void iou_wait_sq_empty(struct iou_ctx *ctx, struct iou_ring *ring,
		       unsigned int ms);
bool iou_wait_overflow(struct iou_ctx *ctx, struct iou_ring *ring,
		       unsigned int ms);
void iou_sleep_ms(struct iou_ctx *ctx, unsigned int ms);
long iou_remaining_ms(struct iou_ctx *ctx);
void iou_settle(struct iou_ctx *ctx, unsigned int ms);
void iou_sync_cancel_all(struct iou_ctx *ctx, struct iou_ring *ring);
void iou_poke(struct iou_ctx *ctx);
bool iou_batch_publish_only(struct iou_ctx *ctx, struct iou_ring *ring);
uint32_t iou_poll_events(uint32_t events);
char *iou_slot_mem(struct iou_ctx *ctx, int slot);
uint32_t *iou_futex_word(struct iou_ctx *ctx, unsigned int which);
char *iou_pbuf_mem(struct iou_ctx *ctx, unsigned int ring,
		   unsigned int bgid, unsigned int bid);
int iou_hold_fd(struct iou_ctx *ctx, int fd);
void iou_pattern_fill(char *buf, unsigned int len, uint8_t pattern_seed);
uint64_t iou_cookie_of(struct iou_ctx *ctx, int slot);
int iou_aux_slot(struct iou_ctx *ctx, unsigned int ring);
bool iou_pbuf_add(struct iou_ctx *ctx, struct iou_ring *ring,
		  unsigned int bgid, unsigned int bid);
bool iou_pbuf_register(struct iou_ctx *ctx, struct iou_ring *ring,
		       unsigned int bgid, bool kernel_mmap);
bool iou_register_tables(struct iou_ctx *ctx, struct iou_ring *ring,
			 const int *files, unsigned int nr_files);
void iou_teardown(struct iou_ctx *ctx);

/* Builders the scenarios share, in io-uring-churn-core.c. */
int iou_add_nop(struct iou_ctx *ctx, struct iou_ring *ring,
		uint8_t sqe_flags);
int iou_add_timeout(struct iou_ctx *ctx, struct iou_ring *ring,
		    uint8_t sqe_flags, uint64_t ns, uint32_t timeout_flags,
		    uint32_t off);
int iou_add_poll(struct iou_ctx *ctx, struct iou_ring *ring,
		 uint8_t sqe_flags, int fd, uint32_t events, bool multi);
int iou_add_cancel(struct iou_ctx *ctx, struct iou_ring *ring,
		   uint32_t cancel_flags, uint64_t user_data, int fd,
		   unsigned int opcode);
int iou_add_write(struct iou_ctx *ctx, struct iou_ring *ring,
		  uint8_t sqe_flags, int fd, uint64_t off,
		  unsigned int len, uint8_t pattern_seed);
int iou_add_read_pattern(struct iou_ctx *ctx, struct iou_ring *ring,
			 uint8_t sqe_flags, int fd, uint64_t off,
			 unsigned int len, uint8_t pattern_seed);
int iou_add_invalid(struct iou_ctx *ctx, struct iou_ring *ring);

void iou_scenario_core(struct iou_ctx *ctx);
void iou_scenario_fs(struct iou_ctx *ctx);
void iou_scenario_net(struct iou_ctx *ctx);
void iou_scenario_reg(struct iou_ctx *ctx);
void iou_scenario_odd(struct iou_ctx *ctx);
void iou_scenario_waitid(struct iou_ctx *ctx);
bool iou_helper_fork(struct iou_ctx *ctx);
void iou_helper_reap(struct iou_ctx *ctx);
