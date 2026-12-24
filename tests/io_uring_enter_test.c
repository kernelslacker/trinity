/*
 * Self-check for the io_uring ring the children submit to: the provider's
 * init (fds/io_uring.c) publishes one, io_uring_enter's sanitiser
 * (syscalls/io_uring/io_uring_enter.c) builds SQEs on it, and its
 * .vet_final hook lets a call submit on no other.  io_uring_setup()
 * goes to a model through fake_syscall, a memfd at the kernel's mmap
 * offsets standing in for each ring, so the SQEs land where the test reads
 * them.  The object pool is a fake.
 */

#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "arg_coupling.h"	/* validate_arg_coupling */
#include "child.h"		/* struct childdata */
#include "debug.h"		/* BUG */
#include "fake_objects.h"	/* fake_get_objhead, fake_{alloc,add}_object */
#include "fd.h"			/* PROTECTED_FD_HIGH_BASE */
#include "fds/fds-internal.h"	/* fd_providers */
#include "kernel/io_uring.h"	/* IORING_OP_*, the ops newer headers name */
#include "objects.h"		/* struct io_uringobj, get_io_uring_ring */
#include "syscall.h"		/* struct syscallrecord */
#include "syscalls/syscalls.h"	/* syscall_io_uring_enter */
#include "utils-macros.h"	/* ARRAY_SIZE */

extern bool (*fake_syscall)(long number, const unsigned long a[6],
			    long *ret);	/* landlock_test.c */
extern int fake_random_fd;		/* fake_stubs.c */
extern bool fake_random_fd_empty;	/* fake_stubs.c */
extern struct childdata *fake_this_child;	/* fake_shm.c */

/* Where the model puts the ring fields, about where struct io_rings has
 * them; the SQ index array follows the CQEs, as in the kernel. */
#define MODEL_SQ_HEAD	0
#define MODEL_SQ_TAIL	64
#define MODEL_CQ_HEAD	128
#define MODEL_CQ_TAIL	192
#define MODEL_SQ_MASK	256
#define MODEL_CQES	320

/* Sanitiser runs per check: every SQE field draw shows up in a few. */
#define ROUNDS		2048

/* A pool fd nothing protects. */
#define POOL_FD		9

/* Ops no SQE on the shared ring may carry: each acts on a name, an fd
 * number or memory that one SQE's fields cannot be trusted to agree on
 * (the list in io_uring_enter.c says why). */
static const unsigned char unsafe_ops[] = {
	IORING_OP_READV, IORING_OP_READ_FIXED, IORING_OP_SENDMSG,
	IORING_OP_RECVMSG, IORING_OP_ACCEPT, IORING_OP_CONNECT,
	IORING_OP_FALLOCATE, IORING_OP_OPENAT, IORING_OP_CLOSE,
	IORING_OP_FILES_UPDATE, IORING_OP_STATX, IORING_OP_MADVISE,
	IORING_OP_OPENAT2, IORING_OP_EPOLL_CTL, IORING_OP_SPLICE,
	IORING_OP_PROVIDE_BUFFERS, IORING_OP_TEE, IORING_OP_RENAMEAT,
	IORING_OP_UNLINKAT, IORING_OP_MKDIRAT, IORING_OP_SYMLINKAT,
	IORING_OP_LINKAT, IORING_OP_MSG_RING, IORING_OP_FSETXATTR,
	IORING_OP_SETXATTR, IORING_OP_FGETXATTR, IORING_OP_GETXATTR,
	IORING_OP_SOCKET, IORING_OP_URING_CMD, IORING_OP_SENDMSG_ZC,
	IORING_OP_WAITID, IORING_OP_FIXED_FD_INSTALL, IORING_OP_FTRUNCATE,
	IORING_OP_BIND, IORING_OP_READV_FIXED, IORING_OP_PIPE,
};

/* Flags that put off a request's issue past the call, or name a buffer by
 * the address another child provided. */
#define DEFERRING_FLAGS	(IOSQE_IO_DRAIN | IOSQE_IO_LINK | \
			 IOSQE_IO_HARDLINK | IOSQE_BUFFER_SELECT)

static struct objhead head;
static struct object objs[8];
static unsigned int nr_objs;
static unsigned int model_features = IORING_FEAT_SINGLE_MMAP;

/* Setup flags of a ring a task other than the children owns the
 * submissions of, or that takes only polled I/O. */
#define UNSHARED_RING_FLAGS	(IORING_SETUP_SQPOLL | IORING_SETUP_IOPOLL | \
				 IORING_SETUP_SINGLE_ISSUER | \
				 IORING_SETUP_DEFER_TASKRUN)

/* The rings the model refuses, as a kernel that cannot make them would. */
static enum {
	REFUSE_NONE,
	REFUSE_CQSIZE,
	REFUSE_SHAREABLE,
} model_refuses;

/* The setup flags of every ring the provider asked the model for. */
static unsigned int model_asked;

/* io_uring_setup() as far as the provider looks: the counts and offsets it
 * writes back, and a memfd it maps at IORING_OFF_SQ_RING and
 * IORING_OFF_SQES, holding the SQ ring mask the sanitiser reads. */
static bool model_io_uring_setup(long number, const unsigned long a[6],
				 long *ret)
{
	struct io_uring_params *p = (struct io_uring_params *) a[1];
	unsigned int entries = (unsigned int) a[0];
	unsigned int mask = entries - 1;
	int fd;

	if (number != __NR_io_uring_setup)
		return false;
	model_asked |= p->flags;
	if ((model_refuses == REFUSE_CQSIZE &&
	     (p->flags & IORING_SETUP_CQSIZE)) ||
	    (model_refuses == REFUSE_SHAREABLE &&
	     !(p->flags & UNSHARED_RING_FLAGS))) {
		*ret = -EINVAL;
		return true;
	}
	if (!(p->flags & IORING_SETUP_CQSIZE))
		p->cq_entries = 2 * entries;
	p->sq_entries = entries;
	p->features = model_features;
	p->sq_off.head = MODEL_SQ_HEAD;
	p->sq_off.tail = MODEL_SQ_TAIL;
	p->sq_off.ring_mask = MODEL_SQ_MASK;
	p->sq_off.array = MODEL_CQES +
			  p->cq_entries * sizeof(struct io_uring_cqe);
	p->cq_off.head = MODEL_CQ_HEAD;
	p->cq_off.tail = MODEL_CQ_TAIL;
	p->cq_off.cqes = MODEL_CQES;

	fd = memfd_create("io_uring-model", MFD_CLOEXEC);
	if (fd < 0 ||
	    ftruncate(fd, IORING_OFF_SQES +
			  entries * sizeof(struct io_uring_sqe)) != 0 ||
	    pwrite(fd, &mask, sizeof(mask), MODEL_SQ_MASK) != sizeof(mask))
		BUG("io_uring_enter: the model could not make a ring");
	*ret = fd;
	return true;
}

static struct objhead *head_hook(enum obj_scope scope, enum objecttype type)
{
	if (scope != OBJ_GLOBAL || type != OBJ_FD_IO_URING)
		BUG("io_uring_enter: the provider asked for another pool");
	return &head;
}

static struct object *alloc_hook(void)
{
	if (nr_objs == ARRAY_SIZE(objs))
		BUG("io_uring_enter: the provider made more rings than expected");
	memset(&objs[nr_objs], 0, sizeof(objs[nr_objs]));
	return &objs[nr_objs++];
}

static bool add_hook(struct object *obj, enum obj_scope scope,
		     enum objecttype type)
{
	(void) obj;
	if (scope != OBJ_GLOBAL || type != OBJ_FD_IO_URING)
		BUG("io_uring_enter: the provider pooled into another pool");
	return true;
}

/* Run the provider's init as open_fds() does, against the model; its
 * answer is the count of rings it made. */
static int run_init(void)
{
	int (*init)(void) = NULL;
	struct list_head *node;
	int ret;

	list_for_each(node, &fd_providers->list) {
		struct fd_provider *prov = (struct fd_provider *) node;

		if (strcmp(prov->name, "io_uring") == 0)
			init = prov->init;
	}
	if (init == NULL)
		BUG("io_uring_enter: the io_uring provider is not registered");

	fake_syscall = model_io_uring_setup;
	fake_get_objhead = head_hook;
	fake_alloc_object = alloc_hook;
	fake_add_object = add_hook;
	ret = init();
	fake_syscall = NULL;
	fake_get_objhead = NULL;
	fake_alloc_object = NULL;
	fake_add_object = NULL;
	return ret;
}

/* The CQ head io_uring_enter reaps lies in the SQ ring's mapping only with
 * IORING_FEAT_SINGLE_MMAP: a kernel without it gets no ring. */
static void check_split_cq(void)
{
	model_features = 0;
	if (run_init() != 0 || nr_objs != 0 || get_io_uring_ring() != NULL)
		BUG("io_uring_enter: a ring whose CQ is mapped apart was made");
	model_features = IORING_FEAT_SINGLE_MMAP;
}

static void make_rings(void)
{
	if (run_init() == 0)
		BUG("io_uring_enter: the provider's init made no ring");
}

/* Tear the rings down through the destructor init installed, which also
 * unpublishes the published one, so no later suite sees it. */
static void destroy_rings(void)
{
	unsigned int i;

	for (i = 0; i < nr_objs; i++)
		head.destroy(&objs[i]);
	nr_objs = 0;
	if (get_io_uring_ring() != NULL)
		BUG("io_uring_enter: a destroyed ring stayed published");
}

/*
 * The provider publishes a ring every child may submit to: the CQSIZE
 * one, whose CQ is the deepest, when the kernel makes them all; without
 * it the next; and none when the kernel makes only rings whose
 * submissions the parent, or an SQ thread running as the parent, owns.
 */
/*
 * The provider makes no SQPOLL ring: its SQ thread would submit whatever a
 * child writes into the ring, with the creds the parent made it with and
 * in the parent's fd table and address space.
 */
static void check_no_sqpoll(void)
{
	model_asked = 0;
	make_rings();
	if (model_asked & IORING_SETUP_SQPOLL)
		BUG("io_uring_enter: the provider makes an SQPOLL ring the children can fill");
	destroy_rings();
}

static void check_published(void)
{
	const struct io_uringobj *ring;

	make_rings();
	ring = get_io_uring_ring();
	if (ring == NULL || ring->setup_flags != IORING_SETUP_CQSIZE)
		BUG("io_uring_enter: the published ring is not the CQSIZE one");
	destroy_rings();

	model_refuses = REFUSE_CQSIZE;
	make_rings();
	ring = get_io_uring_ring();
	if (ring == NULL || ring->setup_flags != IORING_SETUP_CLAMP)
		BUG("io_uring_enter: without a CQSIZE ring the CLAMP one is not published");
	destroy_rings();

	model_refuses = REFUSE_SHAREABLE;
	make_rings();
	if (get_io_uring_ring() != NULL)
		BUG("io_uring_enter: a ring the children cannot submit to was published");
	destroy_rings();
	model_refuses = REFUSE_NONE;
}

/*
 * A ring leaves the published slot only when it is the published one that
 * goes: the others the provider makes, and the rings a child makes for
 * itself, are destroyed under it.
 */
static void check_destroy_keeps_the_published_ring(void)
{
	const struct io_uringobj *pub;
	unsigned int i, published;

	make_rings();
	pub = get_io_uring_ring();
	if (pub == NULL)
		BUG("io_uring_enter: no ring was published");
	published = nr_objs;
	for (i = 0; i < nr_objs; i++) {
		if (&objs[i].io_uringobj == pub) {
			published = i;
			continue;
		}
		head.destroy(&objs[i]);
		if (get_io_uring_ring() != pub)
			BUG("io_uring_enter: destroying another ring unpublished the published one");
	}
	if (published == nr_objs)
		BUG("io_uring_enter: the published ring is not one the provider made");
	head.destroy(&objs[published]);
	if (get_io_uring_ring() != NULL)
		BUG("io_uring_enter: a destroyed ring stayed published");
	nr_objs = 0;
}

/*
 * With no ring published, as on a kernel that makes only the rings the
 * children cannot share, the pool still hands out those rings' fds: a
 * call submits nothing on one, whether the count is the one ARG_RANGE
 * drew or one a rewrite after the sanitiser put back.
 */
static void check_no_ring(void)
{
	struct syscallrecord rec;

	model_refuses = REFUSE_SHAREABLE;
	make_rings();
	memset(&rec, 0, sizeof(rec));
	rec.a1 = (unsigned long) objs[0].io_uringobj.fd;
	rec.a2 = 4;
	syscall_io_uring_enter.sanitise(&rec);
	if (rec.a2 != 0)
		BUG("io_uring_enter: with no ring published the call submits");

	rec.a2 = 4;
	if (validate_arg_coupling(&rec, &syscall_io_uring_enter) != 0 ||
	    rec.a2 != 0)
		BUG("io_uring_enter: with no ring published a rewritten count submits");
	destroy_rings();
	model_refuses = REFUSE_NONE;
}

/* What one SQE must hold, whichever child built it: an op safe beside
 * any field another SQE could lend it, none newer than IORING_OP_PIPE,
 * the last there was when the list was drawn up, or garbage no kernel
 * takes for an op; @fd, the only fd it may name; and a buffer in the
 * ring's SQE memory, which nothing reads, or none.  @garbage counts the
 * garbage ops. */
static void check_sqe(const struct io_uringobj *ring,
		      const struct io_uring_sqe *sqe, int fd,
		      unsigned int *garbage, unsigned int *in_mem)
{
	unsigned long base = (unsigned long) ring->sqe_mem;
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(unsafe_ops); i++) {
		if (sqe->opcode == unsafe_ops[i])
			BUG("io_uring_enter: an SQE carries an op unsafe on a shared ring");
	}
	if (sqe->opcode >= 0x80)
		(*garbage)++;
	else if (sqe->opcode > IORING_OP_PIPE)
		BUG("io_uring_enter: an SQE carries an op newer than the list");
	if (sqe->flags & DEFERRING_FLAGS)
		BUG("io_uring_enter: an SQE defers its issue or selects a provided buffer");
	if (sqe->ioprio & IORING_RECVSEND_FIXED_BUF)
		BUG("io_uring_enter: an SQE may land a RECV in a registered buffer");
	if (sqe->fd != fd || sqe->splice_fd_in != 0)
		BUG("io_uring_enter: an SQE names an fd it must not");
	if (sqe->addr == 0)
		return;
	if (sqe->addr < base || sqe->addr - base >= ring->sqe_mem_sz)
		BUG("io_uring_enter: an SQE points outside the ring's SQE memory");
	(*in_mem)++;
}

/* Run the sanitiser with the fd pool handing out @drawn, of which an SQE
 * must carry @fd. */
static void build_sqes(int drawn, int fd)
{
	const struct io_uringobj *ring = get_io_uring_ring();
	const struct io_uring_sqe *sqes;
	unsigned int i, j, garbage = 0, in_mem = 0;

	if (ring == NULL)
		BUG("io_uring_enter: the provider published no ring");
	if (ring->sqe_mem == NULL || ring->sqe_mem_sz == 0)
		BUG("io_uring_enter: the published ring has no SQE memory");
	sqes = ring->sqes;

	/* Nothing consumes the model's SQ, so each call fills from slot 0. */
	fake_random_fd = drawn;
	for (i = 0; i < ROUNDS; i++) {
		struct syscallrecord rec;

		memset(&rec, 0, sizeof(rec));
		syscall_io_uring_enter.sanitise(&rec);
		if (rec.a1 != (unsigned long) ring->fd || rec.a2 == 0 ||
		    rec.a2 > ring->sq_entries)
			BUG("io_uring_enter: the call does not submit to the published ring");
		for (j = 0; j < rec.a2; j++)
			check_sqe(ring, &sqes[j], fd, &garbage, &in_mem);
	}
	fake_random_fd = -1;
	if (in_mem == 0)
		BUG("io_uring_enter: no SQE points at the ring's SQE memory");
	if (garbage == 0)
		BUG("io_uring_enter: no SQE carries a garbage op");
}

/*
 * A mask a stray write corrupted stops the sanitiser before it publishes
 * the tail, with nothing of its own on the ring to submit: the call
 * submits nothing.
 */
static void check_corrupt_mask(void)
{
	struct io_uringobj *ring = get_io_uring_ring();
	unsigned int *sq_mask = (unsigned int *)
				((char *) ring->sq_ring + ring->off_mask);
	unsigned int *sq_head = (unsigned int *)
				((char *) ring->sq_ring + ring->off_head);
	unsigned int *sq_tail = (unsigned int *)
				((char *) ring->sq_ring + ring->off_tail);
	unsigned int saved = *sq_mask;
	struct syscallrecord rec;

	/* From the head on, every slot the mask names lies past the SQEs. */
	*sq_mask = UINT_MAX;
	*sq_head = *sq_tail = ring->sq_entries;
	memset(&rec, 0, sizeof(rec));
	rec.a2 = 4;
	syscall_io_uring_enter.sanitise(&rec);
	if (*sq_tail != ring->sq_entries)
		BUG("io_uring_enter: a corrupt mask did not stop the sanitiser");
	if (rec.a2 != 0)
		BUG("io_uring_enter: a call the corrupt mask stopped submits");
	*sq_mask = saved;
	*sq_head = *sq_tail = 0;
}

/*
 * The final slots submit on the published ring alone, whose SQEs the
 * sanitiser builds: not on another ring the pool or a rewrite put in a1,
 * nor through IORING_ENTER_REGISTERED_RING, under which a1 indexes the
 * task's registered rings.  The count is repaired, the call not refused.
 * The kernel reads the fd as an unsigned int.
 */
static void check_final_slots(void)
{
	const struct io_uringobj *ring = get_io_uring_ring();
	struct syscallrecord rec;
	unsigned int i;

	for (i = 0; i < nr_objs; i++) {
		if (&objs[i].io_uringobj == ring)
			continue;
		memset(&rec, 0, sizeof(rec));
		rec.a1 = (unsigned long) objs[i].io_uringobj.fd;
		rec.a2 = 4;
		rec.a4 = IORING_ENTER_GETEVENTS;
		if (validate_arg_coupling(&rec, &syscall_io_uring_enter) != 0 ||
		    rec.a2 != 0)
			BUG("io_uring_enter: a call on a ring with no SQE of ours submits");
	}

	memset(&rec, 0, sizeof(rec));
	rec.a1 = (unsigned long) ring->fd;
	rec.a2 = 4;
	rec.a4 = IORING_ENTER_GETEVENTS | IORING_ENTER_REGISTERED_RING;
	if (validate_arg_coupling(&rec, &syscall_io_uring_enter) != 0 ||
	    rec.a2 != 0)
		BUG("io_uring_enter: a call through a registered ring submits");

	memset(&rec, 0, sizeof(rec));
	rec.a1 = (1UL << 32) | (unsigned long) ring->fd;
	rec.a2 = 4;
	rec.a4 = IORING_ENTER_GETEVENTS;
	if (validate_arg_coupling(&rec, &syscall_io_uring_enter) != 0 ||
	    rec.a2 != 4)
		BUG("io_uring_enter: a call on the published ring lost its count");
}

/*
 * A child that frees the published ring's number, as close_range() can,
 * gets it back from an io_uring_setup() of its own, which takes the lowest
 * free fd: the number then names that ring, whose SQEs the sanitiser did
 * not build, and the call submits nothing.  Put back, the published ring
 * keeps its count.
 */
static void check_reused_number(void)
{
	const struct io_uringobj *ring = get_io_uring_ring();
	struct syscallrecord rec;
	int saved, other;

	saved = dup(ring->fd);
	other = memfd_create("io_uring-other", MFD_CLOEXEC);
	if (saved < 0 || other < 0 || dup2(other, ring->fd) != ring->fd)
		BUG("io_uring_enter: cannot stand another ring in at the published number");

	memset(&rec, 0, sizeof(rec));
	rec.a1 = (unsigned long) ring->fd;
	rec.a2 = 4;
	if (validate_arg_coupling(&rec, &syscall_io_uring_enter) != 0 ||
	    rec.a2 != 0)
		BUG("io_uring_enter: a call on another ring under the published number submits");

	if (dup2(saved, ring->fd) != ring->fd)
		BUG("io_uring_enter: cannot put the published ring back");
	close(saved);
	close(other);
	rec.a2 = 4;
	if (validate_arg_coupling(&rec, &syscall_io_uring_enter) != 0 ||
	    rec.a2 != 4)
		BUG("io_uring_enter: the published ring, put back, lost its count");
}

/*
 * A child holding a protected fd below the base, where an fd another
 * child put in an SQE can name it, submits nothing, not even a count a
 * rewrite after the sanitiser puts back, and builds nothing; one that
 * parked its fds above the base submits, a rewritten count included.
 */
static void check_unparked_child(void)
{
	/* Below the base: the first number past stderr, the pool fd the
	 * SQEs carry, and the last. */
	static const int unparked[] = {
		STDERR_FILENO + 1, POOL_FD, PROTECTED_FD_HIGH_BASE - 1,
	};
	struct io_uringobj *ring = get_io_uring_ring();
	unsigned int *tail = (unsigned int *)
			     ((char *) ring->sq_ring + ring->off_tail);
	struct io_uring_sqe *sqes = ring->sqes;
	static struct childdata child;
	struct syscallrecord rec;
	unsigned int i;

	memset(&child, 0, sizeof(child));
	child.kcov.fd = POOL_FD;
	child.kcov.cmp_fd = -1;
	child.tainted_fd = -1;
	child.fail_nth_fd = -1;
	fake_this_child = &child;
	fake_random_fd = POOL_FD;

	*tail = 0;
	memset(sqes, 0, sizeof(*sqes));
	memset(&rec, 0, sizeof(rec));
	rec.a2 = 1;
	syscall_io_uring_enter.sanitise(&rec);
	if (rec.a2 != 0)
		BUG("io_uring_enter: a child with a protected fd below the base submits");
	if (*tail != 0 || sqes[0].user_data != 0 || sqes[0].opcode != 0)
		BUG("io_uring_enter: a child with a protected fd below the base builds SQEs");

	/* On the published ring, which holds the SQEs of children that
	 * parked theirs. */
	for (i = 0; i < ARRAY_SIZE(unparked); i++) {
		child.kcov.fd = unparked[i];
		rec.a1 = (unsigned long) ring->fd;
		rec.a2 = 1;
		if (validate_arg_coupling(&rec, &syscall_io_uring_enter) != 0 ||
		    rec.a2 != 0)
			BUG("io_uring_enter: a child with a protected fd below the base submits a rewritten count");
	}

	/* The first number fd_relocate_high() parks an fd at. */
	child.kcov.fd = PROTECTED_FD_HIGH_BASE;
	memset(&rec, 0, sizeof(rec));
	syscall_io_uring_enter.sanitise(&rec);
	if (rec.a2 == 0)
		BUG("io_uring_enter: a child that parked its protected fds submits nothing");

	rec.a2 = 3;
	if (validate_arg_coupling(&rec, &syscall_io_uring_enter) != 0 ||
	    rec.a2 != 3)
		BUG("io_uring_enter: a child that parked its protected fds lost a rewritten count");

	fake_random_fd = -1;
	fake_this_child = NULL;
}

/* The sanitiser moves the CQ head up to the tail, across the wrap, and
 * never back past a reap a sibling made since its read. */
static void check_reap(void)
{
	struct io_uringobj *ring = get_io_uring_ring();
	unsigned int *cq_head = (unsigned int *)
				((char *) ring->sq_ring + ring->off_cq_head);
	unsigned int *cq_tail = (unsigned int *)
				((char *) ring->sq_ring + ring->off_cq_tail);
	struct syscallrecord rec;

	if (ring->off_cq_head != MODEL_CQ_HEAD ||
	    ring->off_cq_tail != MODEL_CQ_TAIL)
		BUG("io_uring_enter: the ring does not know where its CQ head and tail are");

	*cq_head = 0xfffffffeU;
	*cq_tail = 3;
	memset(&rec, 0, sizeof(rec));
	syscall_io_uring_enter.sanitise(&rec);
	if (*cq_head != 3)
		BUG("io_uring_enter: the CQ was not reaped");

	*cq_head = 7;
	*cq_tail = 5;
	memset(&rec, 0, sizeof(rec));
	syscall_io_uring_enter.sanitise(&rec);
	if (*cq_head != 7)
		BUG("io_uring_enter: a reap moved the CQ head back");
	*cq_head = *cq_tail = 0;
}

void io_uring_enter_self_check(void);
void io_uring_enter_self_check(void)
{
	/* The canary pool's directory stays open once its suite has run,
	 * below the base under a soft RLIMIT_NOFILE that is not above it. */
	if (lowest_protected_fd_in_range(STDERR_FILENO + 1,
					 PROTECTED_FD_HIGH_BASE - 1) >= 0)
		BUG("io_uring_enter: an earlier suite left a protected fd below the base");

	check_split_cq();
	check_published();
	check_destroy_keeps_the_published_ring();
	check_no_sqpoll();
	check_no_ring();
	make_rings();
	build_sqes(POOL_FD, POOL_FD);
	/* Protected here, and another child's: where children park theirs. */
	build_sqes(STDERR_FILENO, -1);
	build_sqes(PROTECTED_FD_HIGH_BASE + 1, -1);
	check_corrupt_mask();
	check_final_slots();
	check_reused_number();
	check_unparked_child();
	fake_random_fd_empty = true;
	check_reap();
	fake_random_fd_empty = false;
	destroy_rings();
}
