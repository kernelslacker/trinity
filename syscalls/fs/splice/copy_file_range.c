/*
 * SYSCALL_DEFINE6(copy_file_range, int, fd_in, loff_t __user *, off_in,
 * int, fd_out, loff_t __user *, off_out,
 * size_t, len, unsigned int, flags)
 */
#include <linux/fs.h>
#include "arch.h"
#include "fd.h"
#include "files.h"
#include "random.h"
#include "rnd.h"
#include "sanitise.h"
#include "shm.h"
#include "tables.h"
#include "trinity.h"
#include "utils.h"

static unsigned long copy_file_range_flags[] = {
	0,	// so far, no flags, MBZ.
};

/*
 * The offset @slot points the kernel at, drawn against @fd.  One time in
 * eight it is NULL instead, for the call to use and move @fd's own file
 * position.
 */
static void install_offset(unsigned long *slot, int fd)
{
	loff_t *off;

	if (ONE_IN(8)) {
		*slot = 0;
		return;
	}

	off = (loff_t *) get_writable_address(sizeof(loff_t));
	if (off == NULL)
		return;
	*off = rand_file_offset(fd);
	*slot = (unsigned long) off;
	avoid_shared_buffer_inout(slot, sizeof(loff_t));
}

static void sanitise_copy_file_range(struct syscallrecord *rec)
{
	/* Independent ~25% page-cache bias on each fd; cfr only works
	 * on regular files so ARG_FD's broader pool often misses. */
	if (rnd_modulo_u32(100) < 25) {
		int fd = get_rand_pagecache_fd();

		if (fd >= 0)
			rec->a1 = fd;
	}
	if (rnd_modulo_u32(100) < 25) {
		int fd = get_rand_writeable_pagecache_fd();

		if (fd >= 0)
			rec->a3 = fd;
	}

	/* Final gate: the output fd must never resolve to a protected fd
	 * (e.g. a worker's stderr-memfd). Mirrors the direct fd-size syscalls
	 * (write/ftruncate/fallocate/lseek/llseek) which reroll on a1. */
	reroll_protected_fd_arg(&rec->a3);

	/* After the fds settle: each offset is drawn against its file. */
	install_offset(&rec->a2, (int) rec->a1);
	install_offset(&rec->a4, (int) rec->a3);
}

struct syscallentry syscall_copy_file_range = {
	.name = "copy_file_range",
	.num_args = 6,
	.argtype = { [0] = ARG_FD, [1] = ARG_ADDRESS, [2] = ARG_FD, [3] = ARG_ADDRESS, [4] = ARG_LEN, [5] = ARG_LIST },
	.argname = { [0] = "fd_in", [1] = "off_in", [2] = "fd_out", [3] = "off_out", [4] = "len", [5] = "flags" },
	.arg_params[5].list = ARGLIST(copy_file_range_flags),
	.sanitise = sanitise_copy_file_range,
	.flags = NEED_ALARM | REEXEC_SANITISE_OK,
	.group = GROUP_VFS_IO,
	.rettype = RET_NUM_BYTES,
	.bound_arg = 5,
};
