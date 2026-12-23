/*
 * SYSCALL_DEFINE(readahead)(int fd, loff_t offset, size_t count)
 */
#include <sys/stat.h>
#include "arch.h"
#include "files.h"
#include "random.h"
#include "rnd.h"
#include "sanitise.h"

/*
 * Bucket (offset, count) against the fd's real extent.  A random
 * 0..2^63 offset overwhelmingly hits the EINVAL reject path before
 * the kernel ever walks the page cache, so cover the in-extent arm
 * explicitly: whole-file, first page, last page, a page-aligned
 * middle slice, at-EOF, past-EOF, and a one-byte unaligned variant
 * to exercise the round-up to page granularity inside the readahead
 * code path.  Keep a small random-shape bucket for reject coverage.
 */
static void readahead_draw(struct syscallrecord *rec, loff_t *offp,
			   unsigned long long *countp)
{
	struct stat st;
	unsigned long long size;
	unsigned long long pg = (unsigned long long) page_size;
	unsigned long long max_pages;
	unsigned long long off_pages;
	loff_t off;
	unsigned long long count;

	if (rnd_modulo_u32(100) < 25) {
		int fd = get_rand_pagecache_fd();
		if (fd >= 0)
			rec->a1 = fd;
	}

	if (fstat((int) rec->a1, &st) < 0 || !S_ISREG(st.st_mode) ||
	    st.st_size <= 0)
		goto random;

	size = (unsigned long long) st.st_size;

	/* ~15% random-shape baseline for the reject path. */
	if (rnd_modulo_u32(7) == 0)
		goto random;

	switch (rnd_modulo_u32(7)) {
	case 0:
		off = 0;
		count = size;
		goto out;
	case 1:
		off = 0;
		count = pg;
		goto out;
	case 2:
		if (size < pg)
			break;
		off = (loff_t) ((size - pg) & ~(pg - 1));
		count = pg;
		goto out;
	case 3:
		max_pages = size / pg;
		if (max_pages == 0)
			break;
		off_pages = rnd_modulo_u32((uint32_t) max_pages);
		off = (loff_t) (off_pages * pg);
		count = pg * (rnd_modulo_u32(16) + 1);
		goto out;
	case 4:
		off = (loff_t) size;
		count = pg;
		goto out;
	case 5:
		off = (loff_t) (size + pg);
		count = pg;
		goto out;
	case 6:
		/* off-by-one unaligned: forces the page-rounding path */
		max_pages = size / pg;
		if (max_pages == 0)
			break;
		off_pages = rnd_modulo_u32((uint32_t) max_pages);
		off = (loff_t) (off_pages * pg + 1);
		count = pg;
		goto out;
	}

random:
	/* Negative offsets produce EINVAL; mask to non-negative loff_t. */
	off = (loff_t) (rand64() & 0x7fffffffffffffffULL);
	count = (unsigned long long) rand64();

out:
	*offp = off;
	*countp = count;
}

static void sanitise_readahead(struct syscallrecord *rec)
{
	loff_t off;
	unsigned long long count;

	readahead_draw(rec, &off, &count);
	rec->a2 = (unsigned long) off;
	rec->a3 = (unsigned long) count;
}

/* ia32_readahead() (arch/x86/kernel/sys_ia32.c) takes the offset as
 * 32-bit halves, low first, and the count as its 32-bit size_t. */
static void sanitise_ia32_readahead(struct syscallrecord *rec)
{
	loff_t off;
	unsigned long long count;

	readahead_draw(rec, &off, &count);
	rec->a2 = (uint32_t) off;
	rec->a3 = (uint32_t) ((uint64_t) off >> 32);
	rec->a4 = (uint32_t) count;
}

struct syscallentry syscall_readahead = {
	.name = "readahead",
	.num_args = 3,
	.argtype = { [0] = ARG_FD, [2] = ARG_LEN },
	.argname = { [0] = "fd", [1] = "offset", [2] = "count" },
	.sanitise = sanitise_readahead,
	.rettype = RET_ZERO_SUCCESS,
	.flags = NEED_ALARM | REEXEC_SANITISE_OK,
	.group = GROUP_VFS_IO,
};

/*
 * The i386 table's readahead, sys_ia32_readahead(int fd,
 * unsigned int off_lo, unsigned int off_hi, size_t count).
 */
struct syscallentry syscall_ia32_readahead = {
	.name = "readahead",
	.num_args = 4,
	.argtype = { [0] = ARG_FD, [3] = ARG_LEN },
	.argname = { [0] = "fd", [1] = "off_lo", [2] = "off_hi", [3] = "count" },
	.sanitise = sanitise_ia32_readahead,
	.rettype = RET_ZERO_SUCCESS,
	.flags = NEED_ALARM | REEXEC_SANITISE_OK,
	.group = GROUP_VFS_IO,
};
