/*
 * SYSCALL_DEFINE(fallocate)(int fd, int mode, loff_t offset, loff_t len)
 *
 * fallocate() returns zero on success, and -1 on failure.
 */
#include <stdint.h>
#include <sys/stat.h>
#include "deferred-free.h"
#include "fd.h"
#include "files.h"
#include "maps.h"
#include "random.h"
#include "rnd.h"
#include "sanitise.h"
#include "utils.h"

#include "kernel/falloc.h"
#define FALLOC_FL_KEEP_SIZE	0x01
#define FALLOC_FL_PUNCH_HOLE	0x02
#define FALLOC_FL_NO_HIDE_STALE 0x04
#define FALLOC_FL_COLLAPSE_RANGE 0x08
#define FALLOC_FL_ZERO_RANGE 0x10
#define FALLOC_FL_INSERT_RANGE 0x20
#define FALLOC_FL_UNSHARE_RANGE 0x40

#ifndef FALLOC_FL_WRITE_ZEROES
#define FALLOC_FL_WRITE_ZEROES 0x80
#endif

#define FALLOCATE_BLOCK_ALIGN	4096ULL

static unsigned long fallocate_modes[] = {
	FALLOC_FL_KEEP_SIZE, FALLOC_FL_PUNCH_HOLE,
	FALLOC_FL_NO_HIDE_STALE, FALLOC_FL_COLLAPSE_RANGE,
	FALLOC_FL_ZERO_RANGE, FALLOC_FL_INSERT_RANGE,
	FALLOC_FL_UNSHARE_RANGE, FALLOC_FL_WRITE_ZEROES,
};

/*
 * fallocate(2) mode is not a freely combinable bitmask: the kernel
 * enforces a small set of legal mode combinations and rejects the
 * rest with EOPNOTSUPP before reaching the per-filesystem
 * fallocate_op.  The combos below are the ones the manpage and
 * fs/open.c's vfs_fallocate() validator actually accept:
 *
 *   - 0                                       default allocate
 *   - FALLOC_FL_KEEP_SIZE                     allocate without size bump
 *   - FALLOC_FL_PUNCH_HOLE | KEEP_SIZE        PUNCH_HOLE requires KEEP_SIZE
 *   - FALLOC_FL_ZERO_RANGE [| KEEP_SIZE]
 *   - FALLOC_FL_COLLAPSE_RANGE                exclusive with KEEP_SIZE
 *   - FALLOC_FL_INSERT_RANGE                  exclusive with KEEP_SIZE
 *   - FALLOC_FL_UNSHARE_RANGE [| KEEP_SIZE]
 *
 * Random bitmask draws over fallocate_modes[] generate the
 * COLLAPSE|KEEP_SIZE / INSERT|KEEP_SIZE / PUNCH_HOLE-without-KEEP_SIZE
 * shapes that the validator reject, so the actual filesystem path
 * almost never runs.  The combo table makes those legal mode shapes
 * the common case.
 */
static const unsigned long fallocate_valid_combos[] = {
	0,
	FALLOC_FL_KEEP_SIZE,
	FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
	FALLOC_FL_ZERO_RANGE,
	FALLOC_FL_ZERO_RANGE | FALLOC_FL_KEEP_SIZE,
	FALLOC_FL_COLLAPSE_RANGE,
	FALLOC_FL_INSERT_RANGE,
	FALLOC_FL_UNSHARE_RANGE,
	FALLOC_FL_UNSHARE_RANGE | FALLOC_FL_KEEP_SIZE,
	FALLOC_FL_WRITE_ZEROES,
};

/*
 * Unrelated bits to OR onto a valid combo for the "+1 garbage bit"
 * bucket.  Covers FALLOC_FL_NO_HIDE_STALE (legacy, accepted only on
 * very specific paths) plus a sprinkling of the next bits past the
 * defined set so the kernel's reserved-bit validator gets exercised.
 */
static const unsigned long fallocate_extra_bits[] = {
	FALLOC_FL_NO_HIDE_STALE,
	0x100, 0x200, 0x400, 0x800, 0x1000, 0x2000,
};

/*
 * The mode, offset and len of one call, for either slot layout: the
 * native one, or the halves ia32_fallocate() takes.  The fd in a1 is
 * picked first, as the offset is drawn against the file it names.
 */
static unsigned long fallocate_draw(struct syscallrecord *rec,
				    int64_t *offsetp, int64_t *lenp)
{
	uint32_t pick;
	unsigned long mode;
	int64_t offset, len;

	/*
	 * Bias the fd toward the writable pagecache pool 25% of the time
	 * so the in-extent allocate/punch/zero/collapse/insert arms actually
	 * land on a regular file backed by the page cache instead of falling
	 * through the fstat()+S_ISREG reject bucket on a pipe/socket draw.
	 * MUTATING syscall, so use the O_RDWR getter.  Pool-empty returns
	 * -1, in which case the swap is skipped and the existing pick
	 * stands.  Done BEFORE reroll_protected_fd_arg() so the protected-fd
	 * reroll still runs last.
	 */
	if (rnd_modulo_u32(100) < 25) {
		int fd = get_rand_writeable_pagecache_fd();
		if (fd >= 0)
			rec->a1 = fd;
	}

	/* Belt-and-suspenders: keep the stderr capture memfd (and other
	 * protected fds) out of rec->a1 so a fuzz-induced fallocate can't
	 * extend it to multi-GB and turn the next SIGABRT-handler bug-log
	 * drain into a host-swamping write. */
	reroll_protected_fd_arg(&rec->a1);

	pick = rnd_modulo_u32(100);
	if (pick < 75) {
		mode = RAND_ARRAY(fallocate_valid_combos);
	} else if (pick < 90) {
		mode = RAND_ARRAY(fallocate_valid_combos) |
		       RAND_ARRAY(fallocate_extra_bits);
	} else {
		mode = set_rand_bitmask(ARRAY_SIZE(fallocate_modes),
					fallocate_modes);
	}

	offset = rand_file_offset((int) rec->a1);
	len = RAND_RANGE(1ULL, 64ULL << 20);	/* [1, 64 MB] */

	/*
	 * COLLAPSE_RANGE and INSERT_RANGE require fs-block-aligned
	 * offset and length: the kernel returns EINVAL before reaching
	 * the per-filesystem op otherwise.  Most modern filesystems use
	 * a 4 KiB block, so floor-align to that and bump len up off
	 * zero if the mask wiped it.
	 */
	if (mode & (FALLOC_FL_COLLAPSE_RANGE | FALLOC_FL_INSERT_RANGE)) {
		offset &= ~(int64_t)(FALLOCATE_BLOCK_ALIGN - 1);
		len &= ~(int64_t)(FALLOCATE_BLOCK_ALIGN - 1);
		if (len == 0)
			len = FALLOCATE_BLOCK_ALIGN;
	}

	/*
	 * COLLAPSE_RANGE also refuses a range that reaches i_size
	 * (ext4_collapse_range(), xfs_falloc_collapse_range()), which a len
	 * of up to 64 MiB on a pool file of a few KiB to a few MiB nearly
	 * always does.  Three draws in four on a regular file take a
	 * block-aligned len that stops short of the end, when one fits.
	 */
	if ((mode & FALLOC_FL_COLLAPSE_RANGE) && !ONE_IN(4)) {
		struct stat st;

		if (fstat((int) rec->a1, &st) == 0 && S_ISREG(st.st_mode) &&
		    st.st_size > offset + (int64_t) FALLOCATE_BLOCK_ALIGN) {
			uint64_t blocks = (uint64_t) (st.st_size - 1 - offset) /
					  FALLOCATE_BLOCK_ALIGN;

			len = (int64_t) ((1 + rnd_modulo_u64(blocks)) *
					 FALLOCATE_BLOCK_ALIGN);
		}
	}

	/* Prevent offset+len from overflowing loff_t */
	if (len > INT64_MAX - offset)
		len = INT64_MAX - offset;

	*offsetp = offset;
	*lenp = len;
	return mode;
}

static void sanitise_fallocate(struct syscallrecord *rec)
{
	int64_t offset, len;

	rec->a2 = fallocate_draw(rec, &offset, &len);
	rec->a3 = (unsigned long) offset;
	rec->a4 = (unsigned long) len;
}

/* ia32_fallocate() (arch/x86/kernel/sys_ia32.c) takes offset and len as
 * 32-bit halves, low first. */
static void sanitise_ia32_fallocate(struct syscallrecord *rec)
{
	int64_t offset, len;

	rec->a2 = fallocate_draw(rec, &offset, &len);
	rec->a3 = (uint32_t) offset;
	rec->a4 = (uint32_t) ((uint64_t) offset >> 32);
	rec->a5 = (uint32_t) len;
	rec->a6 = (uint32_t) ((uint64_t) len >> 32);
}

/*
 * Modes that mutate or destroy existing file content.  After any of
 * these succeed, every OBJ_MMAP_FILE / OBJ_MMAP_TESTFILE entry whose
 * backing fd matches must be soft-invalidated: get_map_with_prot()
 * would otherwise hand the entry to a consumer that writes through it
 * and the per-page write loop would SIGBUS on the now-unbacked range.
 *
 * PUNCH_HOLE / ZERO_RANGE: zero content in place.
 * COLLAPSE_RANGE / INSERT_RANGE: shift surrounding content.
 *
 * Allocate-without-modify (mode 0 / KEEP_SIZE alone) and
 * UNSHARE_RANGE preserve user-visible content (UNSHARE is a COW
 * break that copies before mutation) and skip invalidation.
 * NO_HIDE_STALE is a legacy hint with no content effect.
 */
static bool fallocate_mode_destroys_content(unsigned long mode)
{
	return (mode & (FALLOC_FL_PUNCH_HOLE |
			FALLOC_FL_ZERO_RANGE |
			FALLOC_FL_COLLAPSE_RANGE |
			FALLOC_FL_INSERT_RANGE)) != 0;
}

/*
 * The fd and mode come from the slots the kernel was handed, shadowed at
 * dispatch: chain substitution or a RedQueen pin can rewrite either after
 * the sanitiser drew its own, and invalidating the mappings of a file the
 * call never cut leaves the cut one's live.
 */
static void post_fallocate(struct syscallrecord *rec)
{
	if (rec->retval != 0)
		return;

	if (!fallocate_mode_destroys_content(get_arg_snapshot(rec, 2)))
		return;

	invalidate_obj_mmap_by_fd((int) get_arg_snapshot(rec, 1));
}

struct syscallentry syscall_fallocate = {
	.name = "fallocate",
	.num_args = 4,
	.argtype = { [0] = ARG_FD, [1] = ARG_LIST, [2] = ARG_LEN, [3] = ARG_LEN },
	.argname = { [0] = "fd", [1] = "mode", [2] = "offset", [3] = "len" },
	.arg_params[1].list = ARGLIST(fallocate_modes),
	.sanitise = sanitise_fallocate,
	.post = post_fallocate,
	/* fd (a1) and mode (a2): the mappings invalidated are those of the
	 * file the kernel cut. */
	.arg_snapshot_mask = (1u << 0) | (1u << 1),
	.rettype = RET_ZERO_SUCCESS,
	.flags = NEED_ALARM | REEXEC_SANITISE_OK,
	.group = GROUP_VFS_IO,
};

/*
 * The i386 table's fallocate, sys_ia32_fallocate(int fd, int mode,
 * unsigned int offset_lo, unsigned int offset_hi, unsigned int len_lo,
 * unsigned int len_hi).  fd and mode sit where the native call has them,
 * so the post handler and its snapshot serve both.
 */
struct syscallentry syscall_ia32_fallocate = {
	.name = "fallocate",
	.num_args = 6,
	.argtype = { [0] = ARG_FD, [1] = ARG_LIST, [2] = ARG_LEN, [4] = ARG_LEN },
	.argname = { [0] = "fd", [1] = "mode", [2] = "offset_lo", [3] = "offset_hi",
		     [4] = "len_lo", [5] = "len_hi" },
	.arg_params[1].list = ARGLIST(fallocate_modes),
	.sanitise = sanitise_ia32_fallocate,
	.post = post_fallocate,
	.arg_snapshot_mask = (1u << 0) | (1u << 1),
	.rettype = RET_ZERO_SUCCESS,
	.flags = NEED_ALARM | REEXEC_SANITISE_OK,
	.group = GROUP_VFS_IO,
};
