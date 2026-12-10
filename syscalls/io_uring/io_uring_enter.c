/*
 *   SYSCALL_DEFINE6(io_uring_enter, unsigned int, fd, u32, to_submit, u32, min_complete, u32, flags, const sigset_t __user *, sig, size_t, sigsz)
 *
 * A call submits only on the published ring, whose SQEs the sanitiser
 * builds, and never from a child with a protected fd below
 * PROTECTED_FD_HIGH_BASE, final slots included (vet_final_io_uring_enter()).
 */
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "arch.h"
#include "fd.h"
#include "objects.h"
#include "random.h"
#include "rnd.h"
#include "sanitise.h"
#include "shm.h"
#include "utils-macros.h"

#include "kernel/io_uring.h"

#ifndef IORING_ENTER_EXT_ARG_REG
#define IORING_ENTER_EXT_ARG_REG	(1U << 6)
#endif
#ifndef IORING_ENTER_NO_IOWAIT
#define IORING_ENTER_NO_IOWAIT		(1U << 7)
#endif

static unsigned long io_uring_enter_flags[] = {
	IORING_ENTER_GETEVENTS, IORING_ENTER_SQ_WAKEUP,
	IORING_ENTER_SQ_WAIT, IORING_ENTER_EXT_ARG,
	IORING_ENTER_REGISTERED_RING, IORING_ENTER_ABS_TIMER,
	IORING_ENTER_EXT_ARG_REG, IORING_ENTER_NO_IOWAIT,
};

/* io_uring SQE layout — 64 bytes. */
struct trinity_io_uring_sqe {
	unsigned char opcode;
	unsigned char flags;
	unsigned short ioprio;
	int fd;
	unsigned long long off;
	unsigned long long addr;
	unsigned int len;
	unsigned int op_flags;
	unsigned long long user_data;
	unsigned short buf_index;
	unsigned short personality;
	int splice_fd_in;
	unsigned long long addr3;
	unsigned long long __pad2;
};

/* IORING_OP_TIMEOUT op_flags bit added in Linux v7.1 merge window. */
#ifndef IORING_TIMEOUT_IMMEDIATE_ARG
#define IORING_TIMEOUT_IMMEDIATE_ARG	(1U << 7)
#endif

/*
 * The ops fill_sqe() builds.  Every child writes SQEs into the one SQ ring
 * they share, from the same head, and io_uring_enter() submits all that
 * lies between head and tail: the kernel runs SQEs another child built, in
 * the submitter's fd table and address space, and SQEs two children wrote
 * over each other, each field from either.  So each field must be harmless
 * beside any value any child writes to the others.  Left out: the path and
 * address ops (OPENAT*, STATX, the *AT and xattr ones, CONNECT, BIND), whose
 * name is whatever lies at sqe->addr; the ops that make, install or close
 * fds, CLOSE looking its number up when it runs, in io-wq for a file with
 * ->flush, as SPLICE and TEE look up their input fd; FTRUNCATE and
 * FALLOCATE, whose syscalls retire the cut file's mappings; the ops that
 * write through an address read from memory, a registered or provided
 * buffer, or sqe->off, a 32-bit number that lands in this non-PIE image's
 * data and heap (READV, RECVMSG, READ_FIXED, READV_FIXED, PROVIDE_BUFFERS,
 * ACCEPT, WAITID, GETXATTR); MADVISE, whose range runs on past sqe->addr's
 * memory; SENDMSG*, whose control data can pass any fd; EPOLL_CTL, whose
 * target fd is sqe->off; MSG_RING, which reaches the other rings, the
 * SQPOLL one among them; and URING_CMD, which is the driver's to define.
 */
static const unsigned char shared_ring_ops[] = {
	IORING_OP_NOP, IORING_OP_READ, IORING_OP_WRITE, IORING_OP_WRITEV,
	IORING_OP_WRITE_FIXED, IORING_OP_WRITEV_FIXED, IORING_OP_FSYNC,
	IORING_OP_SYNC_FILE_RANGE, IORING_OP_FADVISE, IORING_OP_POLL_ADD,
	IORING_OP_POLL_REMOVE, IORING_OP_TIMEOUT, IORING_OP_TIMEOUT_REMOVE,
	IORING_OP_ASYNC_CANCEL, IORING_OP_SEND, IORING_OP_SEND_ZC,
	IORING_OP_RECV, IORING_OP_SHUTDOWN, IORING_OP_LISTEN,
	IORING_OP_EPOLL_WAIT, IORING_OP_FUTEX_WAIT, IORING_OP_FUTEX_WAKE,
	IORING_OP_FUTEX_WAITV,
};

static unsigned int read_ring_u32(void *ring, unsigned int offset)
{
	return *(volatile unsigned int *)((char *)ring + offset);
}

static void write_ring_u32(void *ring, unsigned int offset, unsigned int val)
{
	*(volatile unsigned int *)((char *)ring + offset) = val;
}

/*
 * An fd for an SQE: one the registry does not protect here, and below
 * PROTECTED_FD_HIGH_BASE, where every child parks the fds it protects,
 * since the child that submits the SQE may not be the one that built it.
 * -1 once the rerolls run out.
 */
static int sqe_fd(void)
{
	unsigned int tries;

	for (tries = 0; tries < FAILED_FD_REROLL_LIMIT; tries++) {
		int fd = get_random_fd();

		if (fd >= 0 && (unsigned int) fd < PROTECTED_FD_HIGH_BASE &&
		    !fd_is_protected(fd))
			return fd;
	}
	return -1;
}

static void fill_sqe(const struct io_uringobj *ring,
		     struct trinity_io_uring_sqe *sqe)
{
	memset(sqe, 0, sizeof(*sqe));

	/* Mostly a listed op.  Garbage comes from the top half, which no op
	 * has reached: a low value is, or will be, an op nobody vetted. */
	if (ONE_IN(8))
		sqe->opcode = 0x80 | (rnd_u32() & 0x7f);
	else
		sqe->opcode = shared_ring_ops[rnd_modulo_u32(ARRAY_SIZE(shared_ring_ops))];

	/* SQE flags: random combination of valid bits, rarely garbage. */
	if (ONE_IN(10))
		sqe->flags = rnd_u32() & 0xff;
	else
		sqe->flags = rnd_u32() & 0x7f;	/* bits 0-6 are defined */
	/*
	 * Never DRAIN, LINK or HARDLINK: a request they hold back is issued
	 * from task work once the call has returned, and looks its fd number
	 * up then, among the files the child's own code has opened since, as
	 * get_taint() opens /proc/sys/kernel/tainted.  Never BUFFER_SELECT: a
	 * provided buffer is an address the child that provided it chose.
	 */
	sqe->flags &= ~(IOSQE_IO_DRAIN | IOSQE_IO_LINK | IOSQE_IO_HARDLINK |
			IOSQE_BUFFER_SELECT);

	/* IORING_RECVSEND_FIXED_BUF lands a RECV in a registered buffer: pages
	 * of the child that registered it, whose writable pool may have handed
	 * them to a later syscall's output by then. */
	sqe->ioprio = RAND_BOOL() ? 0 :
		      rnd_u32() & 0xffff & ~IORING_RECVSEND_FIXED_BUF;
	sqe->fd = sqe_fd();
	sqe->off = RAND_BOOL() ? 0 : rand32();

	/*
	 * sqe->addr is the op's buffer, which an op the kernel parks writes
	 * when it completes, after this call returned, and maybe in another
	 * child: keep it in the ring's SQE memory (see fds/io_uring.c), whose
	 * guard page stops a write run off its end.
	 */
	if (RAND_BOOL())
		sqe->addr = (unsigned long) ring->sqe_mem +
			    rnd_modulo_u32((unsigned int) ring->sqe_mem_sz);
	sqe->len = RAND_BOOL() ? (unsigned int)(rnd_modulo_u32(4096)) : rand32();
	sqe->user_data = rand32();

	/* op_flags: varies by opcode but we just fuzz it. */
	if (ONE_IN(4))
		sqe->op_flags = rand32();

	sqe->buf_index = rnd_u32() & 0xffff;
	sqe->personality = RAND_BOOL() ? 0 : rnd_u32() & 0xffff;

	/* sqe->splice_fd_in stays 0: no listed op takes an fd there, and as
	 * SEND's address length it would let sqe->off name the peer. */
}

static void sanitise_io_uring_enter(struct syscallrecord *rec)
{
	struct io_uringobj *ring;
	unsigned int mask, head, tail, idx, to_submit;
	unsigned int *cq_head, cq_seen, cq_tail;
	struct trinity_io_uring_sqe *sqes;
	unsigned int *sq_array;

	/*
	 * Submit nothing unless the SQEs below are built and their tail
	 * published: the count ARG_RANGE drew would submit whatever lies
	 * past the head of the ring a1 names, none of it built here.
	 */
	rec->a2 = 0;

	/*
	 * A child that could not park a protected fd at or above
	 * PROTECTED_FD_HIGH_BASE (its soft RLIMIT_NOFILE not above it) holds
	 * it where an fd another child put in an SQE can name it.  It submits
	 * nothing, and so builds no SQEs.  The ring still holds those of
	 * children that did park theirs, should a rewrite after this
	 * sanitiser make the count nonzero again, so
	 * vet_final_io_uring_enter() holds the rule on the final slots.
	 */
	if (lowest_protected_fd_in_range(STDERR_FILENO + 1,
					 PROTECTED_FD_HIGH_BASE - 1) >= 0)
		return;

	ring = get_io_uring_ring();
	/*
	 * Guard every pointer/field we are about to dereference.  The obj
	 * comes from alloc_object() in the private tracked heap, and its
	 * sq_ring/sqes pointers and sq_entries count carry no validity
	 * guarantee of their own:
	 *
	 *   - A ring whose mmap failed during open_io_uring_fd_config() is
	 *     never published, but a freed obj chunk comes back zeroed
	 *     (release_obj zeroes before deferred-free) and may be
	 *     republished by the next setup; until that setup completes
	 *     its field stores a reader sees sqes==NULL or sq_entries==0.
	 *   - read_ring_u32() at line below dereferences sq_ring at off_mask;
	 *     if sq_ring is NULL (first SIGSEGV cluster, +0xd4e46) we fault.
	 *   - fill_sqe() at line below memsets sqes[sqe_idx]; if sqes is
	 *     NULL (second SIGSEGV cluster, +0xd5002) we fault before any
	 *     of the per-field stores run.
	 *   - sq_entries == 0 makes RAND_RANGE(1, 0) collapse and the slot
	 *     write below walks a zero-length sqe mapping.
	 *
	 * On any of these, bail before the deref.  The syscall still fires,
	 * with the fd and min_complete the framework drew and nothing to
	 * submit, for its wait and flag paths.
	 *
	 * The post-fork visibility hole (rings whose sq_ring/sqes are mapped
	 * only in the regen-caller's VA) is closed at the publication site:
	 * shm->mapped_ring is published only from init_io_uring_fds(), before
	 * fork, so post-fork regen rings never reach this load.
	 */
	if (ring == NULL || ring->sq_ring == NULL || ring->sqes == NULL ||
	    ring->sq_entries == 0 || ring->sqe_mem == NULL)
		return;

	/*
	 * Nothing else reads the CQ: move its head up to the tail, so that
	 * completions do not back up onto the kernel's overflow list.  The
	 * indices run free, hence the signed difference, and a compare-and-
	 * swap keeps a child whose read predates a sibling's reap from
	 * moving the head back.
	 */
	cq_head = (unsigned int *)((char *)ring->sq_ring + ring->off_cq_head);
	cq_seen = __atomic_load_n(cq_head, __ATOMIC_RELAXED);
	cq_tail = read_ring_u32(ring->sq_ring, ring->off_cq_tail);
	if ((int) (cq_tail - cq_seen) > 0)
		__atomic_compare_exchange_n(cq_head, &cq_seen, cq_tail, false,
					    __ATOMIC_RELEASE, __ATOMIC_RELAXED);

	/* Use the mapped ring's fd so the SQEs actually matter. */
	rec->a1 = ring->fd;

	mask = read_ring_u32(ring->sq_ring, ring->off_mask);
	head = read_ring_u32(ring->sq_ring, ring->off_head);
	tail = head;	/* start fresh from head */

	sqes = (struct trinity_io_uring_sqe *)ring->sqes;
	sq_array = (unsigned int *)((char *)ring->sq_ring + ring->off_array);

	to_submit = RAND_RANGE(1U, ring->sq_entries);
	if (to_submit > 4)
		to_submit = RAND_RANGE(1, 4);	/* usually small batches */

	for (idx = 0; idx < to_submit; idx++) {
		unsigned int sqe_idx = (tail + idx) & mask;

		/*
		 * mask lives in kernel-shared SQ ring memory, set once by
		 * the kernel at io_uring_setup time and otherwise read-only
		 * from userspace.  But "otherwise read-only" only holds if
		 * no other code in this process has stomped on the SQ ring
		 * header -- a fuzzed write/recv/sendmsg whose buffer pointer
		 * landed inside the SQ ring rewrites mask to whatever bytes
		 * happened to be in the source.  An over-large mask
		 * (UINT_MAX in the worst case) makes (tail + idx) & mask
		 * walk past the actual SQE allocation, and the fill_sqe
		 * memset below faults on the first unmapped page.
		 *
		 * Bound against ring->sq_entries which we cached in our
		 * private state at setup and never re-read from kernel
		 * memory.  Bail on the first out-of-bounds slot rather than
		 * skipping individual iterations -- once the mask is bogus
		 * the rest of the batch is unreliable too.
		 */
		if (sqe_idx >= ring->sq_entries) {
			__atomic_add_fetch(&shm->stats.diag.iouring_enter_mask_corrupt,
					   1, __ATOMIC_RELAXED);
			return;
		}

		fill_sqe(ring, &sqes[sqe_idx]);
		sq_array[sqe_idx] = sqe_idx;
	}

	/* Publish the new tail. */
	__sync_synchronize();
	write_ring_u32(ring->sq_ring, ring->off_tail, tail + to_submit);

	rec->a2 = to_submit;
}

/*
 * The sanitiser builds SQEs on the published ring alone, but the call
 * submits what lies past the head of whichever ring the kernel resolves
 * a1 to.  The pool also hands out the rings the provider did not
 * publish, an early return leaves a1 as the pool drew it, and chain
 * substitution can rewrite the fd, the count or the flags after the
 * sanitiser.  Another ring's SQEs are whatever a child, or getrandom()
 * into a fuzzed mmap() of its fd, last wrote there; the IOPOLL ring takes
 * READV, which writes wherever the iovecs at its address point, trinity's
 * own state included.  So the count is zeroed unless the final slots name
 * the published ring, the call not refused, so the enter still runs its
 * wait and flag paths.  Under IORING_ENTER_REGISTERED_RING the kernel
 * reads a1 as an index into the task's registered rings
 * (io_uring_ctx_get_file()), which io_uring_register() fills with any
 * ring's fd, so a1 then says nothing of the ring.  A child holding a
 * protected fd below PROTECTED_FD_HIGH_BASE submits nothing at all, by
 * the sanitiser's test: the published ring holds SQEs built by children
 * that parked theirs, whose fds below the base can name its own.  Nor
 * does the number alone name the published ring: a child that frees it,
 * as close_range() can, gets it back from an io_uring_setup() of its own,
 * so the file has to be the one the provider recorded, which on a kernel
 * that gives every io_uring file the one anon inode passes any ring.  Each
 * slot is read once, the fd and the flags as the 32 bits the kernel
 * reads.
 */
static int vet_final_io_uring_enter(struct syscallrecord *rec,
				    const struct syscallentry *entry __unused__)
{
	const struct io_uringobj *ring = get_io_uring_ring();
	unsigned int fd = (unsigned int) rec->a1;
	unsigned int flags = (unsigned int) rec->a4;
	struct stat st;

	if (ring == NULL || fd != (unsigned int) ring->fd ||
	    (flags & IORING_ENTER_REGISTERED_RING) ||
	    lowest_protected_fd_in_range(STDERR_FILENO + 1,
					 PROTECTED_FD_HIGH_BASE - 1) >= 0 ||
	    fstat((int) fd, &st) != 0 ||
	    st.st_dev != ring->dev || st.st_ino != ring->ino)
		rec->a2 = 0;
	return 0;
}

struct syscallentry syscall_io_uring_enter = {
	.name = "io_uring_enter",
	.group = GROUP_IO_URING,
	.num_args = 6,
	.argtype = { [0] = ARG_FD_IO_URING, [1] = ARG_RANGE, [2] = ARG_RANGE, [3] = ARG_LIST, [4] = ARG_ADDRESS, [5] = ARG_LEN },
	.argname = { [0] = "fd", [1] = "to_submit", [2] = "min_complete", [3] = "flags", [4] = "sig", [5] = "sigsz" },
	.arg_params[1].range.low = 1,
	.arg_params[1].range.hi = 128,
	.arg_params[2].range.low = 1,
	.arg_params[2].range.hi = 128,
	.arg_params[3].list = ARGLIST(io_uring_enter_flags),
	/* Not REEXEC_SANITISE_OK: advances SQ ring tail in kernel-visible shared mmap; re-exec double-advances. */
	.flags = NEED_ALARM | KCOV_REMOTE_HEAVY,
	.sanitise = sanitise_io_uring_enter,
	.vet_final = vet_final_io_uring_enter,
	.bound_arg = 2,
};
