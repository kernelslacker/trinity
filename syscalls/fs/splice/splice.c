/*
 * SYSCALL_DEFINE6(splice, int, fd_in, loff_t __user *, off_in,
	int, fd_out, loff_t __user *, off_out,
	size_t, len, unsigned int, flags)
 */
#include <stdbool.h>
#include <fcntl.h>
#include "files.h"
#include "random.h"
#include "rnd.h"
#include "sanitise.h"
#include "trinity.h"
#include "utils.h"

#include "kernel/splice.h"
static unsigned long splice_flags[] = {
	SPLICE_F_MOVE, SPLICE_F_NONBLOCK, SPLICE_F_MORE, SPLICE_F_GIFT,
};

/*
 * splice_flags[] is still wired up to ARG_LIST so the argument
 * generator has a default to publish; sanitise_splice overrides
 * rec->a6 below with an explicit bucket draw.  ARG_LIST's bitmask-OR
 * draw still misses the zero-flags arm and the 11 multi-bit subsets
 * of {MOVE,NONBLOCK,MORE,GIFT}, or the invalid-high-bit reject path.
 * splice_check_flags() in fs/splice.c rejects any bit >= 0x10 with
 * -EINVAL; all 16 subsets of the valid bits are legal.
 */
static unsigned long sanitise_splice_flags(void)
{
	unsigned int pick = rnd_modulo_u32(20);

	switch (pick) {
	case 0 ... 3:
		/* (a) 20%: zero-flag arm. */
		return 0;
	case 4 ... 6:
		/* (b) 15%: NONBLOCK alone. */
		return SPLICE_F_NONBLOCK;
	case 7 ... 8:
		/* (c) 10%: MORE alone. */
		return SPLICE_F_MORE;
	case 9 ... 11:
		/* (d) 15%: NONBLOCK | MORE canonical pair. */
		return SPLICE_F_NONBLOCK | SPLICE_F_MORE;
	case 12:
		/* (e) 5%: MOVE alone. */
		return SPLICE_F_MOVE;
	case 13:
		/* (f) 5%: GIFT alone. */
		return SPLICE_F_GIFT;
	case 14 ... 15:
		/* (g) 10%: random subset of the four valid bits. */
		return set_rand_bitmask(ARRAY_SIZE(splice_flags), splice_flags);
	case 16:
		/* (h) 5%: all four bits set. */
		return SPLICE_F_MOVE | SPLICE_F_NONBLOCK |
		       SPLICE_F_MORE | SPLICE_F_GIFT;
	case 17 ... 18:
		/* (i) 10%: preserve ARG_LIST-style bitmask-OR draw. */
		return splice_flags[rnd_modulo_u32(ARRAY_SIZE(splice_flags))];
	default: {
		/* (j) 5%: invalid high bit -- kernel reject path. */
		static const unsigned long invalid[] = {
			0x10UL, 0x100UL, 0x80000000UL,
		};
		return invalid[rnd_modulo_u32(ARRAY_SIZE(invalid))];
	}
	}
}

/* The offset @slot points the kernel at, drawn against @fd. */
static void install_offset(unsigned long *slot, int fd)
{
	loff_t *off = (loff_t *) get_writable_address(sizeof(loff_t));

	if (off == NULL)
		return;

	*off = rand_file_offset(fd);
	*slot = (unsigned long) off;
	avoid_shared_buffer_inout(slot, sizeof(loff_t));
}

static void sanitise_splice(struct syscallrecord *rec)
{
	bool in_is_pipe = true;
	bool out_is_pipe = true;

	/*
	 * ~25% of the time, replace fd_in with a page-cache-backed fd so
	 * we exercise splice_read_to_pipe() against real backing pages
	 * instead of the default pipe-to-pipe shuffle.  argtype stays
	 * ARG_FD_PIPE so the natural pipe→pipe coverage is preserved on
	 * the other 75%.  A -1 from get_rand_pagecache_fd() (provider
	 * disabled or pool empty) leaves rec->a1 untouched.
	 */
	if ((rnd_modulo_u32(100)) < 25) {
		int fd = get_rand_pagecache_fd();

		if (fd >= 0) {
			rec->a1 = fd;
			in_is_pipe = false;
		}
	}

	/* ~20%: regular-file fd_out routes through iter_file_splice_write. */
	if ((rnd_modulo_u32(100)) < 20) {
		int fd = get_rand_writeable_pagecache_fd();

		if (fd >= 0) {
			rec->a3 = fd;
			out_is_pipe = false;
		}
	}

	/* ~5%: same-fd terminal override -- kernel rejects overlap EINVAL. */
	if ((rnd_modulo_u32(100)) < 5) {
		rec->a3 = rec->a1;
		out_is_pipe = in_is_pipe;
	}

	/*
	 * Final gate: re-roll fd_out off the protected/reserved fd set so
	 * we never splice into a worker's stderr-memfd or another reserved
	 * fd.  Mirrors the protection on the direct fd-size-changing
	 * syscalls and must come AFTER the same-fd override above so the
	 * final a3 value is the one inspected.  If reroll swaps the slot,
	 * we no longer know the replacement's type; assume pipe so we
	 * don't hand it a non-NULL offset and earn ESPIPE.
	 */
	{
		unsigned long pre = rec->a3;

		reroll_protected_fd_arg(&rec->a3);
		if (rec->a3 != pre)
			out_is_pipe = true;
	}

	/*
	 * Offset selection.  The kernel rejects splice with a non-NULL
	 * offset against a pipe endpoint with -ESPIPE, so always installing
	 * both offsets (the historical sanitiser) burned the vast majority
	 * of runs on the default pipe->pipe path.  Hand a non-NULL offset
	 * only when the endpoint is a regular (seekable) file; keep a small
	 * pipe+offset bucket so the ESPIPE validator path is still hit.
	 */
	rec->a2 = 0;
	rec->a4 = 0;

	if (!in_is_pipe || rnd_modulo_u32(100) < 5)
		install_offset(&rec->a2, (int) rec->a1);

	if (!out_is_pipe || rnd_modulo_u32(100) < 5)
		install_offset(&rec->a4, (int) rec->a3);

	rec->a6 = sanitise_splice_flags();
}

struct syscallentry syscall_splice = {
	.name = "splice",
	.num_args = 6,
	.argtype = { [0] = ARG_FD_PIPE, [1] = ARG_ADDRESS, [2] = ARG_FD_PIPE, [3] = ARG_ADDRESS, [4] = ARG_LEN, [5] = ARG_LIST },
	.argname = { [0] = "fd_in", [1] = "off_in", [2] = "fd_out", [3] = "off_out", [4] = "len", [5] = "flags" },
	.arg_params[5].list = ARGLIST(splice_flags),
	.sanitise = sanitise_splice,
	.flags = NEED_ALARM | REEXEC_SANITISE_OK,
	.group = GROUP_VFS_IO,
	.rettype = RET_NUM_BYTES,
	.bound_arg = 5,
};
