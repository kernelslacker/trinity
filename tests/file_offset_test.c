/*
 * Self-check for the file offsets the fallocate, copy_file_range,
 * sendfile and splice sanitisers draw through rand_file_offset()
 * (fds/files.c): against a regular file most land block-aligned inside
 * it, where the call has bytes to move or extents to shift, and against
 * anything else anywhere in the first GiB; copy_file_range sometimes
 * passes no offset, for the file position to stand in.  A fallocate
 * COLLAPSE_RANGE mostly stops short of the file's end, which the kernel
 * requires of it.
 */

#include <fcntl.h>
#include <linux/falloc.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#include "child.h"		/* struct childdata */
#include "debug.h"		/* BUG */
#include "files.h"		/* rand_file_offset */
#include "syscall.h"		/* struct syscallrecord */
#include "syscalls/syscalls.h"	/* syscall_fallocate, ... */

extern struct childdata *fake_this_child;	/* fake_shm.c */
extern int fake_pagecache_fd;	/* arg_coupling_test.c */

/* The file's length, six blocks. */
#define FILE_BYTES	(6 * 4096)
#define DRAWS		4000

/* The file the page-cache pools hand out, which a call's fd slot names
 * after the sanitiser's bias picked it, and what the slots start as. */
static int file_fd, other_fd;

/* Whether the offset @slot points at lies on a block boundary inside the
 * file, tallied into @in and @all when @fd, the slot's fd after the
 * sanitiser, is the file. */
static void tally(unsigned long slot, unsigned long fd, unsigned int *in,
		  unsigned int *all)
{
	int64_t off;

	if (slot == 0 || (int) fd != file_fd)
		return;
	off = *(int64_t *) slot;
	*in += off >= 0 && off < FILE_BYTES && off % 4096 == 0;
	(*all)++;
}

/* At least three in four of @all offsets landed inside the file on a
 * block boundary. */
static void mostly_inside(const char *what, unsigned int in, unsigned int all)
{
	if (all < 500 || in * 4 < all * 3) {
		fprintf(stderr, "file offset: %s: %u of %u inside the file\n",
			what, in, all);
		BUG("file offset: a call's offsets mostly missed the file it names");
	}
}

/* @entry's sanitiser run on a record whose fd slots name another file
 * than the one the page-cache pools hand out. */
static struct syscallrecord *drawn(struct syscallentry *entry)
{
	static struct childdata child;
	struct syscallrecord *rec = &child.syscall;

	memset(rec, 0, sizeof(*rec));
	rec->entry = entry;
	rec->a1 = rec->a2 = rec->a3 = (unsigned long) other_fd;
	fake_this_child = &child;
	entry->sanitise(rec);
	fake_this_child = NULL;
	return rec;
}

/* Each sanitiser draws an offset against the fd its call ends up with,
 * so one whose fd the bias swapped for the file lands inside it. */
static void offsets_land_in_file(void)
{
	unsigned int i, in = 0, all = 0, null_in = 0, null_out = 0;

	fake_pagecache_fd = file_fd;

	for (i = 0; i < DRAWS; i++) {
		struct syscallrecord *r = drawn(&syscall_fallocate);
		int64_t off = (int64_t) r->a3;

		if ((int) r->a1 != file_fd)
			continue;
		in += off >= 0 && off < FILE_BYTES && off % 4096 == 0;
		all++;
	}
	mostly_inside("fallocate", in, all);

	in = all = 0;
	for (i = 0; i < DRAWS; i++) {
		struct syscallrecord *r = drawn(&syscall_copy_file_range);

		null_in += r->a2 == 0;
		null_out += r->a4 == 0;
		tally(r->a2, r->a1, &in, &all);
		tally(r->a4, r->a3, &in, &all);
	}
	mostly_inside("copy_file_range", in, all);
	if (null_in == 0 || null_out == 0 || null_in > DRAWS / 4 ||
	    null_out > DRAWS / 4)
		BUG("file offset: copy_file_range did not leave an offset to the file position now and then");

	in = all = 0;
	for (i = 0; i < DRAWS; i++) {
		struct syscallrecord *r = drawn(&syscall_sendfile);

		tally(r->a3, r->a2, &in, &all);
	}
	mostly_inside("sendfile", in, all);

	in = all = 0;
	for (i = 0; i < DRAWS; i++) {
		struct syscallrecord *r = drawn(&syscall_splice);

		tally(r->a2, r->a1, &in, &all);
		tally(r->a4, r->a3, &in, &all);
	}
	mostly_inside("splice", in, all);

	fake_pagecache_fd = -1;
}

/* What rand_file_offset() draws for the file, never an aligned offset at
 * its end, and for an fd it cannot size as one: an empty file, and one
 * that is no regular file. */
static void offsets_drawn(int empty, int devnull)
{
	const int others[] = { empty, devnull };
	unsigned int i, k, in = 0;

	for (i = 0; i < DRAWS; i++) {
		int64_t off = (int64_t) rand_file_offset(file_fd);

		if (off < 0 || off > 1LL << 30)
			BUG("file offset: an offset past the first GiB");
		if (off == FILE_BYTES)
			BUG("file offset: an offset at the file's end");
		in += off < FILE_BYTES && off % 4096 == 0;
	}
	mostly_inside("a regular file", in, DRAWS);

	for (k = 0; k < sizeof(others) / sizeof(others[0]); k++) {
		unsigned int past = 0;

		for (i = 0; i < DRAWS; i++) {
			int64_t off = (int64_t) rand_file_offset(others[k]);

			if (off < 0 || off > 1LL << 30)
				BUG("file offset: an offset past the first GiB");
			past += off >= FILE_BYTES;
		}
		if (past < DRAWS / 2)
			BUG("file offset: an fd with nothing to size drew offsets bunched at its start");
	}
}

/* COLLAPSE_RANGE refuses a range that reaches i_size (ext4, xfs): most
 * collapses of the file end, block-aligned, inside it, and none drawn to
 * fit it, starting inside the file and no longer than it, runs to its
 * end. */
static void collapses_stop_short(void)
{
	unsigned int i, short_of_end = 0, to_end = 0, all = 0;

	fake_pagecache_fd = file_fd;

	for (i = 0; i < DRAWS; i++) {
		struct syscallrecord *r = drawn(&syscall_fallocate);
		int64_t off = (int64_t) r->a3, len = (int64_t) r->a4;

		if ((int) r->a1 != file_fd || !(r->a2 & FALLOC_FL_COLLAPSE_RANGE))
			continue;
		short_of_end += len > 0 && len % 4096 == 0 && off >= 0 &&
				off + len < FILE_BYTES;
		to_end += off < FILE_BYTES && len <= FILE_BYTES &&
			  off + len >= FILE_BYTES;
		all++;
	}
	if (all < 50 || short_of_end * 5 < all * 2 || to_end != 0) {
		fprintf(stderr, "file offset: %u of %u collapses short of the end, %u to it\n",
			short_of_end, all, to_end);
		BUG("file offset: a collapse mostly reached the end of the file");
	}
}

void file_offset_self_check(void);
void file_offset_self_check(void)
{
	char path[] = "/tmp/trinity-file-offset-test.XXXXXX";
	char empty_path[] = "/tmp/trinity-file-offset-empty.XXXXXX";
	int empty = mkstemp(empty_path);
	int devnull = open("/dev/null", O_RDWR);

	file_fd = mkstemp(path);
	other_fd = devnull;
	if (file_fd < 0 || empty < 0 || devnull < 0)
		BUG("file offset: no file to draw offsets in");
	unlink(path);
	unlink(empty_path);
	if (ftruncate(file_fd, FILE_BYTES) != 0)
		BUG("file offset: the file could not be sized");

	offsets_drawn(empty, devnull);
	offsets_land_in_file();
	collapses_stop_short();
	close(devnull);
	close(empty);
	close(file_fd);
}
