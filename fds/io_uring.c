/* io_uring FD provider. */

#include <errno.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <string.h>
#include <unistd.h>

#include "fd.h"
#include "syscall-gate.h"
#include "objects.h"
#include "rnd.h"
#include "sanitise.h"
#include "shm.h"
#include "trinity.h"
#include "utils.h"

#include "kernel/io_uring.h"

/* Offsets within the mmap'd SQ ring where key fields live. */
struct trinity_sqring_offsets {
	unsigned int head;
	unsigned int tail;
	unsigned int ring_mask;
	unsigned int ring_entries;
	unsigned int flags;
	unsigned int dropped;
	unsigned int array;
	unsigned int resv1;
	unsigned long long user_addr;
};

/* Offsets within the mmap'd CQ ring, which IORING_FEAT_SINGLE_MMAP puts in
 * the SQ ring's mapping. */
struct trinity_cqring_offsets {
	unsigned int head;
	unsigned int tail;
	unsigned int ring_mask;
	unsigned int ring_entries;
	unsigned int overflow;
	unsigned int cqes;
	unsigned int flags;
	unsigned int resv1;
	unsigned long long user_addr;
};

/* Full io_uring_params including the output fields we need. */
struct trinity_io_uring_params {
	unsigned int sq_entries;
	unsigned int cq_entries;
	unsigned int flags;
	unsigned int sq_thread_cpu;
	unsigned int sq_thread_idle;
	unsigned int features;
	unsigned int wq_fd;
	unsigned int resv[3];
	struct trinity_sqring_offsets sq_off;
	struct trinity_cqring_offsets cq_off;
};

/* Ring topologies to create at startup.  Varied flags exercise different
 * kernel submission/completion paths.  Failures are silently skipped —
 * IOPOLL requires hardware that may not be present.  @publish marks the
 * rings the children may submit to: see open_io_uring_fd_config().
 *
 * No SQPOLL ring: its SQ thread would submit whatever a child writes into
 * it, with the creds the parent made it with and in the parent's fd table
 * and address space.  Every child can write it, as it inherits the
 * mappings and a fuzzed mmap() of the pooled fd maps them again, for
 * getrandom() and the like to fill.  A child's own io_uring_setup() still
 * reaches SQPOLL, with its own creds, files and mm. */
static const struct {
	unsigned int entries;
	unsigned int flags;
	bool publish;
} ring_configs[] = {
	{ 4,  0, true },
	{ 16, IORING_SETUP_CLAMP, true },
	{ 32, IORING_SETUP_CQSIZE, true },
	{ 4,  IORING_SETUP_IOPOLL, false },
	{ 8,  IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN, false },
};

/*
 * What the SQEs io_uring_enter builds point at.  An op the kernel parks, a
 * READ of an empty pipe or a RECV, writes its buffer when it completes,
 * after the syscall returned; the writable pool may by then hold a later
 * syscall's output, which its post handler reads back and acts on (pipe's
 * fd pair is pooled, then closed as it leaves the pool).  Nothing reads
 * this memory.  Made before fork, it lies at the same address in every
 * child, so an SQE one child built is as harmless run in another.
 */
#define SQE_MEM_BYTES	(64 * 1024)
static void *sqe_mem;

/* Child-side read of mapped_ring: ACQUIRE pairs with the parent-side RELEASE
 * store in open_io_uring_fd_config().  No lock needed — mapped_ring is a
 * single pointer published once at init and not freed while rings are live. */
struct io_uringobj *get_io_uring_ring(void)
{
	return __atomic_load_n(&shm->mapped_ring, __ATOMIC_ACQUIRE);
}

static void io_uring_destructor(struct object *obj)
{
	struct io_uringobj *ring = &obj->io_uringobj;
	struct io_uringobj *expected = ring;

	if (ring->sqes) {
		untrack_shared_region((unsigned long)ring->sqes, ring->sqes_sz);
		munmap(ring->sqes, ring->sqes_sz);
	}
	if (ring->sq_ring) {
		untrack_shared_region((unsigned long)ring->sq_ring,
				      ring->sq_ring_sz);
		munmap(ring->sq_ring, ring->sq_ring_sz);
	}

	/* Lockless clear: pairs with the ACQUIRE load in get_io_uring_ring()
	 * and the RELEASE store in open_io_uring_fd_config().  The destructor
	 * is reachable from child context via pool_typed_fd() destroying the
	 * oldest OBJ_LOCAL OBJ_FD_IO_URING entry (post_io_uring_setup adds
	 * those, and the destructor is inherited from the OBJ_GLOBAL provider).
	 * Taking shm->objlock from a child would risk deadlocking the parent
	 * if the child was killed mid-lock — same class as e4e32ff0. */
	__atomic_compare_exchange_n(&shm->mapped_ring, &expected, NULL,
				    false, __ATOMIC_RELEASE, __ATOMIC_RELAXED);

	close(ring->fd);
}

static void io_uring_dump(struct object *obj, enum obj_scope scope)
{
	struct io_uringobj *ring = &obj->io_uringobj;

	output(2, "io_uring fd:%d sq_entries:%u flags:0x%x mapped:%s scope:%d\n",
		ring->fd, ring->sq_entries, ring->setup_flags,
		ring->sq_ring ? "yes" : "no", scope);
}

static int open_io_uring_fd_config(unsigned int entries, unsigned int flags,
				   bool publish)
{
#ifdef __NR_io_uring_setup
	struct trinity_io_uring_params params;
	struct object *obj;
	struct io_uringobj *ring;
	size_t sq_ring_sz, sqes_sz;
	void *sq_ring, *sqes;
	struct stat st;
	int fd;

	memset(&params, 0, sizeof(params));
	params.flags = flags;
	/* IORING_SETUP_CQSIZE: supply a CQ twice the SQ depth */
	if (flags & IORING_SETUP_CQSIZE)
		params.cq_entries = entries * 2;

	fd = trinity_raw_syscall(__NR_io_uring_setup, entries, &params);
	if (fd < 0)
		return false;

	/* io_uring_enter reaps the CQ through its head in the SQ ring's
	 * mapping, where IORING_FEAT_SINGLE_MMAP (5.4) puts it.  The
	 * published ring is told apart from another under its number by
	 * its file, so a ring whose file cannot be read is not made. */
	if (!(params.features & IORING_FEAT_SINGLE_MMAP) ||
	    fstat(fd, &st) != 0) {
		close(fd);
		return false;
	}

	/* mmap the SQ ring. Size is sq_off.array + sq_entries * sizeof(u32).
	 * Guard against integer overflow from kernel-controlled values.
	 */
	if (__builtin_mul_overflow((size_t)params.sq_entries, sizeof(unsigned int), &sq_ring_sz) ||
	    __builtin_add_overflow(sq_ring_sz, (size_t)params.sq_off.array, &sq_ring_sz)) {
		close(fd);
		return false;
	}
	sq_ring = mmap(NULL, sq_ring_sz, PROT_READ | PROT_WRITE,
		       MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_SQ_RING);
	if (sq_ring == MAP_FAILED) {
		close(fd);
		return false;
	}
	track_shared_region((unsigned long)sq_ring, sq_ring_sz);

	/* mmap the SQE array — sizeof(struct io_uring_sqe) == 64. */
	if (__builtin_mul_overflow((size_t)params.sq_entries, (size_t)64, &sqes_sz)) {
		untrack_shared_region((unsigned long)sq_ring, sq_ring_sz);
		munmap(sq_ring, sq_ring_sz);
		close(fd);
		return false;
	}
	sqes = mmap(NULL, sqes_sz, PROT_READ | PROT_WRITE,
		    MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_SQES);
	if (sqes == MAP_FAILED) {
		untrack_shared_region((unsigned long)sq_ring, sq_ring_sz);
		munmap(sq_ring, sq_ring_sz);
		close(fd);
		return false;
	}
	track_shared_region((unsigned long)sqes, sqes_sz);

	obj = alloc_object();
	if (obj == NULL) {
		untrack_shared_region((unsigned long)sqes, sqes_sz);
		munmap(sqes, sqes_sz);
		untrack_shared_region((unsigned long)sq_ring, sq_ring_sz);
		munmap(sq_ring, sq_ring_sz);
		close(fd);
		return false;
	}
	ring = &obj->io_uringobj;
	ring->fd = fd;
	ring->dev = st.st_dev;
	ring->ino = st.st_ino;
	ring->setup_flags = flags;
	ring->sq_ring = sq_ring;
	ring->sq_ring_sz = sq_ring_sz;
	ring->sqes = sqes;
	ring->sqes_sz = sqes_sz;
	ring->sq_entries = params.sq_entries;
	ring->off_head = params.sq_off.head;
	ring->off_tail = params.sq_off.tail;
	ring->off_mask = params.sq_off.ring_mask;
	ring->off_array = params.sq_off.array;
	ring->off_cq_head = params.cq_off.head;
	ring->off_cq_tail = params.cq_off.tail;
	ring->sqe_mem = sqe_mem;
	ring->sqe_mem_sz = SQE_MEM_BYTES;

	add_object(obj, OBJ_GLOBAL, OBJ_FD_IO_URING);

	/*
	 * Publish the ring the children submit to and register on.  Its
	 * mappings, made here before fork, lie at the same address in every
	 * child, which sanitise_io_uring_enter() needs; a ring made after
	 * fork must never be published.  Only a ring every child may submit
	 * to qualifies: a SINGLE_ISSUER ring answers every task but the
	 * parent with -EEXIST, submitting or registering (io_uring/tctx.c,
	 * register.c); an IOPOLL one takes polled O_DIRECT I/O alone.  Of
	 * those that qualify the last made wins, the CQSIZE ring with the
	 * deepest CQ.  The parent registers no personality on it: an SQE
	 * naming one would run with the parent's creds.  RELEASE pairs with
	 * the child-side ACQUIRE in get_io_uring_ring().
	 */
	if (publish)
		__atomic_store_n(&shm->mapped_ring, ring, __ATOMIC_RELEASE);

	return true;
#else
	(void)entries; (void)flags; (void)publish;
	return false;
#endif
}

static int init_io_uring_fds(void)
{
	struct objhead *head;
	unsigned int i, count = 0;

	head = get_objhead(OBJ_GLOBAL, OBJ_FD_IO_URING);
	head->destroy = &io_uring_destructor;
	head->dump = &io_uring_dump;
	/*
	 * The io_uringobj struct lives in the OBJ_GLOBAL pool, populated
	 * pre-fork and inherited by children via fork/COW.  Its mmap'd
	 * pointers (sq_ring, sqes) are kernel-backed mappings obtained via
	 * mmap(MAP_SHARED) on the io_uring fd, not heap allocations.
	 * Pre-fork mappings inherited via fork() are visible at the same VA
	 * in every child, which is what sanitise_io_uring_enter (reading
	 * sq_off_mask via ring->sq_ring) requires.  Pool is populated once
	 * pre-fork and not regenerated post-fork; if a ring's fd is
	 * destroyed, the pool shrinks until the session ends.
	 */
	sqe_mem = map_guarded_pool(SQE_MEM_BYTES, 0, __func__);

	for (i = 0; i < ARRAY_SIZE(ring_configs); i++)
		count += open_io_uring_fd_config(ring_configs[i].entries,
						 ring_configs[i].flags,
						 ring_configs[i].publish);
	return count > 0;
}

static int get_rand_io_uring_fd(void)
{
	if (objects_empty(OBJ_FD_IO_URING) == true)
		return -1;

	/*
	 * Versioned slot pick + objpool_check() before the
	 * obj->io_uringobj.fd deref.  A version-validated object-slot read
	 * guards the lockless reader against a recycled object
	 * (cf. get_rand_socketinfo in fds/sockets.c).  Same OBJ_GLOBAL
	 * lockless-reader UAF window:
	 * between the lockless slot pick and the consumer's read of
	 * the io_uring fd handed to io_uring_setup/enter/register via the fd_provider .get callback,
	 * the parent can destroy the obj; release_obj() zeroes the chunk
	 * and routes it through deferred-free, so the stale slot pointer
	 * can read a zeroed or recycled chunk.
	 */
	for (int i = 0; i < 1000; i++) {
		struct object *obj;
		int fd;

		obj = get_random_object(OBJ_FD_IO_URING, OBJ_GLOBAL);
		if (!objpool_check(obj, OBJ_FD_IO_URING))
			continue;

		fd = obj->io_uringobj.fd;
		if (fd < 0)
			continue;

		return fd;
	}

	return -1;
}

static const struct fd_provider io_uring_fd_provider = {
	.name = "io_uring",
	.objtype = OBJ_FD_IO_URING,
	.enabled = true,
	.init = &init_io_uring_fds,
	.get = &get_rand_io_uring_fd,
	/*
	 * io_uring_poll() waits for completion-queue activity; an idle ring
	 * with no submitted SQEs leaves ep_item_poll spinning on the CQ
	 * waitqueue indefinitely.  Bar from epoll/select/poll watch sets.
	 */
	.poll_can_block = true,
};

REG_FD_PROV(io_uring_fd_provider);
