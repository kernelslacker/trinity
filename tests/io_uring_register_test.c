/*
 * Self-check for io_uring_register's sanitiser
 * (syscalls/io_uring/io_uring_register.c): its picker reaches every
 * opcode the descriptor lists, and, since the kernel masks the
 * registered-ring modifier off the opcode before it dispatches, a draw
 * carrying the modifier gets its base opcode's payload.  A payload's
 * nr_args is the one the kernel checks for before the handler runs.
 */

#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "debug.h"		/* BUG */
#include "kernel/io_uring.h"	/* IORING_REGISTER_* */
#include "sanitise.h"		/* writable pool */
#include "syscall.h"		/* struct syscallrecord */
#include "syscalls/syscalls.h"	/* syscall_io_uring_register */
#include "utils-macros.h"	/* ARRAY_SIZE */

extern bool fake_random_fd_empty;	/* fake_stubs.c */
extern int fake_dmabuf_fd;		/* fake_fds.c */

/* The dma-buf the test's picker hands out, as the pool fds/dmabuf.c makes
 * at init would. */
#define FAKE_DMABUF_FD	66

/* Draws, all of which miss a 1-in-160 opcode one time in about 10^11. */
#define DRAWS	4096

/* Run the sanitiser until it draws @opcode.  The payloads of the opcodes
 * drawn on the way pick their fds from an empty pool. */
static bool draw(struct syscallrecord *rec, unsigned long opcode)
{
	unsigned int i;

	fake_random_fd_empty = true;
	for (i = 0; i < DRAWS; i++) {
		memset(rec, 0, sizeof(*rec));
		syscall_io_uring_register.sanitise(rec);
		if (rec->a2 == opcode)
			break;
		free((void *) rec->post_state);
	}
	fake_random_fd_empty = false;
	return i < DRAWS;
}

/* Draws of FILES_UPDATE, of one to eight fds each, about 140 fds. */
#define FILES_UPDATE_DRAWS	32

/* Draws of BUFFERS_UPDATE: the extended format comes in half of them,
 * and with one to eight descriptors each about 2000 descriptors in all. */
#define UPDATE_DRAWS	512

/* What io_sqe_buffer_register() takes of an extended descriptor: a type
 * it knows, no flags or reserved words, no address or size beside a
 * dma-buf, and no fd without one. */
static bool desc_registers(const struct trinity_io_uring_regbuf_desc *d)
{
	unsigned int i;

	if (d->type >= TRINITY_IO_REGBUF_TYPE_MAX || d->flags != 0)
		return false;
	for (i = 0; i < ARRAY_SIZE(d->__resv); i++) {
		if (d->__resv[i] != 0)
			return false;
	}
	if (d->type == TRINITY_IO_REGBUF_TYPE_DMABUF)
		return d->uaddr == 0 && d->size == 0;
	if (d->dmabuf_fd != 0 || d->target_fd != 0)
		return false;
	if (d->type == TRINITY_IO_REGBUF_TYPE_EMPTY)
		return d->uaddr == 0 && d->size == 0;
	return d->uaddr != 0 && d->size != 0;
}

/* BUFFERS_UPDATE sends iovecs, or with IORING_RSRC_UPDATE_EXTENDED in the
 * update's flags descriptors, nearly all of which the kernel takes, of
 * every type, each DMABUF one naming a pooled dma-buf; FILES_UPDATE2
 * refuses any flag, and its fd array skips a slot now and then, a tag
 * here and there beside one. */
static void rsrc_update_cases(void)
{
	const struct trinity_io_uring_regbuf_desc *descs;
	const struct trinity_io_uring_rsrc_update2 *up;
	unsigned int iovecs = 0, extended = 0, n_descs = 0, taken = 0;
	unsigned int types = 0, i, j;
	unsigned int skips = 0, tagged = 0;
	bool dmabuf_seen = false;
	struct syscallrecord rec;

	for (i = 0; i < UPDATE_DRAWS; i++) {
		if (!draw(&rec, IORING_REGISTER_BUFFERS_UPDATE))
			BUG("io_uring_register: BUFFERS_UPDATE was never drawn");
		free((void *) rec.post_state);
		up = (const struct trinity_io_uring_rsrc_update2 *) rec.a3;
		if (up == NULL)
			continue;
		if (up->flags == 0) {
			iovecs++;
			continue;
		}
		if (up->flags != TRINITY_IORING_RSRC_UPDATE_EXTENDED)
			BUG("io_uring_register: BUFFERS_UPDATE carries a flag the kernel refuses");
		extended++;
		descs = (const struct trinity_io_uring_regbuf_desc *)
			(unsigned long) up->data;
		for (j = 0; j < up->nr; j++) {
			n_descs++;
			if (!desc_registers(&descs[j]))
				continue;
			taken++;
			types |= 1U << descs[j].type;
			if (descs[j].type != TRINITY_IO_REGBUF_TYPE_DMABUF)
				continue;
			if (descs[j].dmabuf_fd != FAKE_DMABUF_FD)
				BUG("io_uring_register: a DMABUF descriptor names another fd than the pooled dma-buf");
			dmabuf_seen = true;
		}
	}
	if (iovecs == 0 || extended == 0)
		BUG("io_uring_register: BUFFERS_UPDATE sends iovecs or descriptors, not both");
	if (taken * 10 < n_descs * 8 || taken == n_descs)
		BUG("io_uring_register: BUFFERS_UPDATE's descriptors are not mostly ones the kernel takes");
	if (types != (1U << TRINITY_IO_REGBUF_TYPE_MAX) - 1 || !dmabuf_seen)
		BUG("io_uring_register: BUFFERS_UPDATE leaves out a descriptor type");

	for (i = 0; i < UPDATE_DRAWS / 8; i++) {
		if (!draw(&rec, IORING_REGISTER_FILES_UPDATE2))
			BUG("io_uring_register: FILES_UPDATE2 was never drawn");
		free((void *) rec.post_state);
		up = (const struct trinity_io_uring_rsrc_update2 *) rec.a3;
		if (up == NULL)
			continue;
		if (up->flags != 0)
			BUG("io_uring_register: FILES_UPDATE2 carries a flag");
		for (j = 0; j < up->nr; j++) {
			const int *fds = (const int *)(unsigned long) up->data;
			const __u64 *tags = (const __u64 *)(unsigned long) up->tags;

			if (fds != NULL && fds[j] == IORING_REGISTER_FILES_SKIP)
				skips++;
			else if (fds != NULL && fds[j] < -1)
				BUG("io_uring_register: FILES_UPDATE2's fd array holds a stray value");
			if (tags != NULL && tags[j] != 0)
				tagged++;
		}
	}
	if (skips == 0)
		BUG("io_uring_register: FILES_UPDATE2 never skips a slot");
	if (tagged == 0)
		BUG("io_uring_register: FILES_UPDATE2 never tags a slot");
}

/* ZCRX_CTRL draws, about three in sixteen of them ADD_AREA, half of whose
 * areas name a dma-buf. */
#define ZCRX_DRAWS	256

/* A zcrx area that names a dma-buf names a pooled one. */
static void zcrx_area_cases(void)
{
	const struct trinity_io_uring_zcrx_area_reg *a;
	const struct trinity_io_uring_zcrx_ctrl *z;
	struct syscallrecord rec;
	unsigned int i, named = 0;

	for (i = 0; i < ZCRX_DRAWS; i++) {
		if (!draw(&rec, IORING_REGISTER_ZCRX_CTRL))
			BUG("io_uring_register: ZCRX_CTRL was never drawn");
		free((void *) rec.post_state);
		z = (const struct trinity_io_uring_zcrx_ctrl *) rec.a3;
		if (z == NULL || z->op != TRINITY_ZCRX_CTRL_ADD_AREA)
			continue;
		a = (const struct trinity_io_uring_zcrx_area_reg *)
			(unsigned long) z->body.zc_area.area_ptr;
		if (a == NULL || a->dmabuf_fd == 0)
			continue;
		if (a->dmabuf_fd != FAKE_DMABUF_FD)
			BUG("io_uring_register: a zcrx area names another fd than the pooled dma-buf");
		named++;
	}
	if (named == 0)
		BUG("io_uring_register: no zcrx area names a dma-buf");
}

/* The nr_args __io_uring_register() insists on for each, or io_query()
 * and io_zcrx_ctrl() for the two it hands the count. */
static const struct {
	unsigned long opcode;
	unsigned long nr_args;
} counts[] = {
	{ IORING_REGISTER_NAPI, 1 },
	{ IORING_UNREGISTER_NAPI, 1 },
	{ IORING_REGISTER_RESIZE_RINGS, 1 },
	{ IORING_REGISTER_QUERY, 0 },
	{ IORING_REGISTER_ZCRX_CTRL, 0 },
};

void io_uring_register_self_check(void);
void io_uring_register_self_check(void)
{
	const struct arglist *ops = &syscall_io_uring_register.arg_params[1].list;
	const struct io_uring_rsrc_update *up;
	struct syscallrecord rec;
	unsigned int i, n, skips = 0;

	/* The pool is made once per process: take it as an earlier suite
	 * left it. */
	if (get_writable_address(1) == NULL)
		writable_pool_init();

	/* PERSONALITY takes no arg and no count (__io_uring_register()). */
	if (!draw(&rec, IORING_REGISTER_PERSONALITY |
			IORING_REGISTER_USE_REGISTERED_RING))
		BUG("io_uring_register: no PERSONALITY draw carried the modifier");
	free((void *) rec.post_state);
	if (rec.a3 != 0 || rec.a4 != 0)
		BUG("io_uring_register: a modifier draw of PERSONALITY got another opcode's payload");

	/* UNREGISTER_PERSONALITY names the id in nr_args, with no arg; the
	 * personalities xarray is XA_FLAGS_ALLOC1, so ids start at 1, and
	 * io_register_personality() allocates no higher than USHRT_MAX. */
	if (!draw(&rec, IORING_UNREGISTER_PERSONALITY))
		BUG("io_uring_register: UNREGISTER_PERSONALITY was never drawn");
	free((void *) rec.post_state);
	if (rec.a3 != 0 || rec.a4 == 0 || rec.a4 > USHRT_MAX)
		BUG("io_uring_register: UNREGISTER_PERSONALITY names an id the kernel never hands out");

	/* FILES_UPDATE's arg is a struct io_uring_rsrc_update whose data
	 * holds the nr_args fds __io_sqe_files_update() swaps in, and whose
	 * resv it reads as the update's flags, which must be 0.  Now and then
	 * an fd is IORING_REGISTER_FILES_SKIP, which leaves its slot be. */
	for (n = 0; n < FILES_UPDATE_DRAWS; n++) {
		if (!draw(&rec, IORING_REGISTER_FILES_UPDATE))
			BUG("io_uring_register: FILES_UPDATE was never drawn");
		free((void *) rec.post_state);
		up = (const struct io_uring_rsrc_update *) rec.a3;
		if (up == NULL || up->resv != 0 || up->data == 0 || rec.a4 == 0)
			BUG("io_uring_register: FILES_UPDATE got no update of an fd array");
		for (i = 0; i < rec.a4; i++) {
			int fd = ((const int *)(unsigned long) up->data)[i];

			if (fd == IORING_REGISTER_FILES_SKIP)
				skips++;
			else if (fd < -1)
				BUG("io_uring_register: FILES_UPDATE's fd array holds a stray value");
		}
	}
	if (skips == 0)
		BUG("io_uring_register: FILES_UPDATE never skips a slot");

	/* The picker, not only a chain substitution onto the opcode slot,
	 * reaches each opcode the slot lists. */
	for (i = 0; i < ops->num; i++) {
		if (!draw(&rec, ops->values[i])) {
			fprintf(stderr, "opcode %#lx never drawn\n", ops->values[i]);
			BUG("io_uring_register: the picker leaves out a listed opcode");
		}
		free((void *) rec.post_state);
	}

	fake_dmabuf_fd = FAKE_DMABUF_FD;
	rsrc_update_cases();
	zcrx_area_cases();
	fake_dmabuf_fd = -1;

	for (i = 0; i < ARRAY_SIZE(counts); i++) {
		if (!draw(&rec, counts[i].opcode))
			BUG("io_uring_register: an opcode with a fixed count was never drawn");
		free((void *) rec.post_state);
		if (rec.a4 != counts[i].nr_args) {
			fprintf(stderr, "opcode %#lx: nr_args %lu, the kernel takes %lu\n",
				counts[i].opcode, rec.a4, counts[i].nr_args);
			BUG("io_uring_register: a payload hands nr_args the kernel refuses");
		}
	}
}
