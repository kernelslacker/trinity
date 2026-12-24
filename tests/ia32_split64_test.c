/*
 * Self-check for the i386 table's descriptors of the calls whose ia32
 * entry takes each 64-bit argument as two 32-bit halves, low first
 * (arch/x86/kernel/sys_ia32.c, and fanotify_mark's SC_ARG64 form): each
 * sanitiser draws what the native one does and leaves every half in a
 * slot of its own, where the kernel reads it, and the slots the
 * generator fills alone; fanotify_mark's post handler undoes a mark it
 * added with the mask put back together.
 */

#include <fcntl.h>
#include <linux/fs.h>	/* SYNC_FILE_RANGE_* */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "arch.h"		/* page_size */
#include "child.h"		/* struct childdata */
#include "debug.h"		/* BUG */
#include "kernel/fanotify.h"	/* FAN_* */
#include "syscall.h"		/* struct syscallrecord */
#include "syscalls/syscalls.h"	/* syscall_ia32_* */
#include "utils.h"		/* ARRAY_SIZE */

extern struct childdata *fake_this_child;	/* fake_shm.c */
extern bool (*fake_syscall)(long number, const unsigned long a[6],
			    long *ret);	/* landlock_test.c */

/* What a slot the sanitiser leaves to the generator still holds. */
#define UNTOUCHED	0x5eed5eedUL

/* The record the dispatcher would build @entry's call in, with @fd in
 * the fd slot and every other slot as the generator left it, after the
 * sanitiser ran. */
static struct syscallrecord *drawn(struct syscallentry *entry, int fd)
{
	static struct childdata child;
	struct syscallrecord *rec = &child.syscall;

	memset(rec, 0, sizeof(*rec));
	rec->entry = entry;
	rec->a1 = (unsigned long) fd;
	rec->a2 = rec->a3 = rec->a4 = rec->a5 = rec->a6 = UNTOUCHED;
	fake_this_child = &child;
	entry->sanitise(rec);
	fake_this_child = NULL;
	return rec;
}

/* The 64-bit value the kernel puts together from two slots, each of
 * which it reads as 32 bits. */
static uint64_t halves(const char *name, unsigned long lo, unsigned long hi)
{
	if (lo > UINT32_MAX || hi > UINT32_MAX) {
		fprintf(stderr, "ia32 %s: halves %#lx, %#lx\n", name, lo, hi);
		BUG("ia32: a half the kernel reads as 32 bits holds more");
	}
	return (uint64_t) hi << 32 | lo;
}

/* fallocate's offset and len, [0, 1 GiB] and [1, 64 MiB]. */
static void fallocate_halves(int fd)
{
	unsigned int i;

	for (i = 0; i < 1000; i++) {
		struct syscallrecord *r = drawn(&syscall_ia32_fallocate, fd);
		uint64_t offset = halves("fallocate offset", r->a3, r->a4);
		uint64_t len = halves("fallocate len", r->a5, r->a6);

		if (offset > 1ULL << 30 || len == 0 || len > 64ULL << 20)
			BUG("ia32: fallocate's offset or len is not one the native sanitiser draws");
	}
}

/* readahead's offset, from the 63-bit draw of a file it cannot size, and
 * a count the kernel reads as its 32-bit size_t. */
static void readahead_halves(void)
{
	unsigned int i, high = 0;

	for (i = 0; i < 1000; i++) {
		struct syscallrecord *r = drawn(&syscall_ia32_readahead, -1);
		uint64_t off = halves("readahead offset", r->a2, r->a3);

		if ((int64_t) off < 0 || r->a4 > UINT32_MAX)
			BUG("ia32: readahead's offset or count is not one the kernel takes");
		if (off > UINT32_MAX)
			high++;
	}
	if (high == 0)
		BUG("ia32: no readahead offset reached its high half");
}

/* fadvise64's offset, 31 bits for a file it cannot size, a len the kernel
 * reads as its 32-bit size_t, and the advice the generator draws. */
static void fadvise64_halves(void)
{
	unsigned int i;

	for (i = 0; i < 1000; i++) {
		struct syscallrecord *r = drawn(&syscall_ia32_fadvise64, -1);

		if (halves("fadvise64 offset", r->a2, r->a3) > 0x7fffffffUL ||
		    r->a4 > UINT32_MAX || r->a5 != UNTOUCHED)
			BUG("ia32: fadvise64's offset, len or advice is not where the kernel reads it");
	}
}

/* fadvise64_64's offset and len, the len from a 64-bit draw, and the
 * advice the generator draws. */
static void fadvise64_64_halves(void)
{
	unsigned int i, high = 0;

	for (i = 0; i < 1000; i++) {
		struct syscallrecord *r = drawn(&syscall_ia32_fadvise64_64, -1);

		if (halves("fadvise64_64 offset", r->a2, r->a3) > 0x7fffffffUL ||
		    r->a6 != UNTOUCHED)
			BUG("ia32: fadvise64_64's offset or advice is not where the kernel reads it");
		if (halves("fadvise64_64 len", r->a4, r->a5) > UINT32_MAX)
			high++;
	}
	if (high == 0)
		BUG("ia32: no fadvise64_64 len reached its high half");
}

/* sync_file_range's offset and nbytes, 60-bit draws whose sum does not
 * wrap, with the offset below 2^44, and the flags the native sanitiser
 * picks. */
static void sync_file_range_halves(void)
{
	const unsigned long valid = SYNC_FILE_RANGE_WAIT_BEFORE |
				    SYNC_FILE_RANGE_WRITE |
				    SYNC_FILE_RANGE_WAIT_AFTER;
	unsigned int i, high_off = 0, high_nbytes = 0;

	for (i = 0; i < 1000; i++) {
		struct syscallrecord *r = drawn(&syscall_ia32_sync_file_range, -1);
		uint64_t off = halves("sync_file_range offset", r->a2, r->a3);
		uint64_t nbytes = halves("sync_file_range nbytes", r->a4, r->a5);

		if (off >= 1ULL << 44 || nbytes > 0x0fffffffffffffffULL ||
		    ((r->a6 & ~valid) != 0 && !(r->a6 & 0x80000000UL)))
			BUG("ia32: sync_file_range's range or flags are not ones the native sanitiser draws");
		if (off > UINT32_MAX)
			high_off++;
		if (nbytes > UINT32_MAX)
			high_nbytes++;
	}
	if (high_off == 0 || high_nbytes == 0)
		BUG("ia32: no sync_file_range offset or nbytes reached its high half");
}

/* pread64's and pwrite64's position, from the 63-bit draw of the native
 * sanitisers, and the count they leave where the kernel reads it. */
static void pos_halves(struct syscallentry *entry, const char *name, int fd)
{
	unsigned int i, high = 0;

	for (i = 0; i < 1000; i++) {
		struct syscallrecord *r = drawn(entry, fd);
		uint64_t pos = halves(name, r->a4, r->a5);

		if ((int64_t) pos < 0 || r->a3 >= page_size) {
			fprintf(stderr, "ia32 %s: pos %#lx, count %#lx\n",
				name, (unsigned long) pos, r->a3);
			BUG("ia32: a position or count is not one the native sanitiser draws");
		}
		if (pos > UINT32_MAX)
			high++;
		while (r->owned_count > 0)
			free(r->owned[--r->owned_count]);
	}
	if (high == 0)
		BUG("ia32: no pread64 or pwrite64 position reached its high half");
}

/* truncate64's and ftruncate64's length, which the generator draws whole
 * into the low half's slot: the kernel puts each one back together. */
static void length_halves(struct syscallentry *entry, const char *name,
			  unsigned long first)
{
	static const unsigned long lengths[] = {
		0, 1, 0xffffffffUL, 0x100000000UL, 0x123456789abcdef0UL,
		0x7fffffffffffffffUL, 0xffffffffffffffffUL,
	};
	static struct childdata child;
	struct syscallrecord *r = &child.syscall;
	unsigned int i, j;

	for (i = 0; i < ARRAY_SIZE(lengths); i++) {
		for (j = 0; j < 64; j++) {
			memset(r, 0, sizeof(*r));
			r->entry = entry;
			r->a1 = first;
			r->a2 = lengths[i];
			r->a3 = UNTOUCHED;
			fake_this_child = &child;
			entry->sanitise(r);
			fake_this_child = NULL;
			if (halves(name, r->a2, r->a3) != lengths[i]) {
				fprintf(stderr, "ia32 %s: drew %#lx\n", name,
					lengths[i]);
				BUG("ia32: a length is not the one the generator drew");
			}
			/* truncate's testfile path and the snapshot naming it. */
			if (r->a1 != first)
				free((void *) r->a1);
			free((void *) r->post_state);
		}
	}
}

#define MARK_DFD	0x23UL
#define MARK_PATH	0x10000UL

/* The REMOVE the post handler issued: its flags, mask, dfd and path. */
static unsigned int removes;
static unsigned long removed[4];

static bool catch_remove(long number, const unsigned long a[6], long *ret)
{
	if (number != __NR_fanotify_mark)
		return false;
	removes++;
	memcpy(removed, &a[1], sizeof(removed));
	*ret = 0;
	return true;
}

/* fanotify_mark's mask, whose bits all lie in its low half, the dfd and
 * pathname the generator draws, and the REMOVE that undoes a mark the
 * call added, made with the 64-bit kernel's single mask. */
static void fanotify_mark_halves(void)
{
	static struct childdata child;
	struct syscallrecord *r = &child.syscall;
	unsigned int i;

	for (i = 0; i < 1000; i++) {
		memset(r, 0, sizeof(*r));
		r->entry = &syscall_ia32_fanotify_mark;
		r->a1 = (unsigned long) -1;
		r->a2 = FAN_MARK_ADD;
		r->a3 = FAN_MODIFY;
		r->a4 = UNTOUCHED;
		r->a5 = MARK_DFD;
		r->a6 = MARK_PATH;
		fake_this_child = &child;
		syscall_ia32_fanotify_mark.sanitise(r);
		fake_this_child = NULL;
		if (r->a3 > UINT32_MAX || r->a4 != 0 ||
		    r->a5 != MARK_DFD || r->a6 != MARK_PATH)
			BUG("ia32: fanotify_mark's mask, dfd or pathname is not where the kernel reads it");
	}

#ifdef __x86_64__
	r->a2 = FAN_MARK_ADD | FAN_MARK_MOUNT;
	r->a3 = FAN_MODIFY;
	r->a4 = 0;
	r->retval = 0;
	removes = 0;
	fake_syscall = catch_remove;
	syscall_ia32_fanotify_mark.post(r);
	fake_syscall = NULL;
	if (removes != 1 || removed[0] != (FAN_MARK_REMOVE | FAN_MARK_MOUNT) ||
	    removed[1] != FAN_MODIFY || removed[2] != MARK_DFD ||
	    removed[3] != MARK_PATH)
		BUG("ia32: fanotify_mark's post handler removed another mark than the call added");
#endif
}

void ia32_split64_self_check(void);
void ia32_split64_self_check(void)
{
	int fd = open("/dev/null", O_RDWR);

	if (fd < 0)
		BUG("ia32: no fd to draw fallocate on");
	fallocate_halves(fd);
	pos_halves(&syscall_ia32_pread64, "pread64 pos", fd);
	pos_halves(&syscall_ia32_pwrite64, "pwrite64 pos", fd);
	length_halves(&syscall_ia32_ftruncate64, "ftruncate64 length",
		      (unsigned long) fd);
	close(fd);
	length_halves(&syscall_ia32_truncate64, "truncate64 length",
		      (unsigned long) "/dev/null");
	readahead_halves();
	fadvise64_halves();
	fadvise64_64_halves();
	sync_file_range_halves();
	fanotify_mark_halves();
}
