/*
 * Self-check for the io_uring ring the children submit to: the provider's
 * init (fds/io_uring.c) publishes one, and io_uring_enter's sanitiser
 * (syscalls/io_uring/io_uring_enter.c) builds SQEs on it.  io_uring_setup()
 * goes to a model through fake_syscall, a memfd at the kernel's mmap
 * offsets standing in for each ring, so the SQEs land where the test reads
 * them.  The object pool is a fake.
 */

#include <linux/io_uring.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "debug.h"		/* BUG */
#include "fake_objects.h"	/* fake_get_objhead, fake_{alloc,add}_object */
#include "fd.h"			/* PROTECTED_FD_HIGH_BASE */
#include "fds/fds-internal.h"	/* fd_providers */
#include "objects.h"		/* struct io_uringobj, get_io_uring_ring */
#include "syscall.h"		/* struct syscallrecord */
#include "syscalls/syscalls.h"	/* syscall_io_uring_enter */
#include "utils-macros.h"	/* ARRAY_SIZE */

extern bool (*fake_syscall)(long number, const unsigned long a[6],
			    long *ret);	/* landlock_test.c */
extern int fake_random_fd;		/* fake_stubs.c */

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

static struct objhead head;
static struct object objs[8];
static unsigned int nr_objs;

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
	if (!(p->flags & IORING_SETUP_CQSIZE))
		p->cq_entries = 2 * entries;
	p->sq_entries = entries;
	p->features = IORING_FEAT_SINGLE_MMAP;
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

static void add_hook(struct object *obj, enum obj_scope scope,
		     enum objecttype type)
{
	(void) obj;
	if (scope != OBJ_GLOBAL || type != OBJ_FD_IO_URING)
		BUG("io_uring_enter: the provider pooled into another pool");
}

/* Run the provider's init as open_fds() does, against the model. */
static void make_rings(void)
{
	int (*init)(void) = NULL;
	struct list_head *node;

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
	if (!init())
		BUG("io_uring_enter: the provider's init made no ring");
	fake_syscall = NULL;
	fake_get_objhead = NULL;
	fake_alloc_object = NULL;
	fake_add_object = NULL;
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

/* What one SQE must hold, whichever child built it: @fd, the only one it
 * may name, and a buffer in the ring's SQE memory, which nothing reads, or
 * none. */
static void check_sqe(const struct io_uringobj *ring,
		      const struct io_uring_sqe *sqe, int fd,
		      unsigned int *in_mem)
{
	unsigned long base = (unsigned long) ring->sqe_mem;

	if (sqe->fd != fd ||
	    (sqe->splice_fd_in != 0 && sqe->splice_fd_in != fd))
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
	unsigned int i, j, in_mem = 0;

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
			check_sqe(ring, &sqes[j], fd, &in_mem);
	}
	fake_random_fd = -1;
	if (in_mem == 0)
		BUG("io_uring_enter: no SQE points at the ring's SQE memory");
}

void io_uring_enter_self_check(void);
void io_uring_enter_self_check(void)
{
	make_rings();
	build_sqes(POOL_FD, POOL_FD);
	/* Protected here, and another child's: where children park theirs. */
	build_sqes(STDERR_FILENO, -1);
	build_sqes(PROTECTED_FD_HIGH_BASE + 1, -1);
	destroy_rings();
}
