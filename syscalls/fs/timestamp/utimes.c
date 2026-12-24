/*
 * SYSCALL_DEFINE2(utimes, char __user *, filename, struct timeval __user *, utimes)
 */
#include <stdio.h>
#include "pathnames.h"
#include "rnd.h"
#include "sanitise.h"
#include "trinity.h"

static void sanitise_utimes(struct syscallrecord *rec)
{
	char *path;

	/*
	 * ARG_PATHNAME plumbed a random pathname into rec->a1, but the
	 * random path is most often not a real file at all -- utimes
	 * returns ENOENT at the path walk before ever reaching
	 * notify_change / inode_operations->setattr and the per-fs
	 * timestamp-update path.  Same "high calls, low edges" cold-syscall
	 * shape the xattr, utime, utimensat, and chmod/chown families were
	 * in before their testfile-pin fixes.
	 *
	 * Half the draws now repoint at one of the trinity-testfile<N>
	 * absolute paths so the subsequent utimes lands on a real
	 * trinity-owned inode and penetrates the VFS path -- the
	 * permission check, notify_change, and the per-fs setattr that
	 * the i_rwsem guards.  The other half preserves the slot exactly
	 * as the generic draw left it, so the ENOENT reject arm stays
	 * exercised.
	 */
	if (rnd_modulo_u32(2) == 0) {
		path = get_testfile_path();
		if (path != NULL)
			rec->a1 = (unsigned long) path;
	}

	/* do_futimesat() refuses a tv_usec outside 0-999999 before it
	 * looks the path up, which random bytes at a2 seldom pass, so a2
	 * gets the pair futimesat's does. */
	fill_utimes_timevals(rec, &rec->a2);
}

struct syscallentry syscall_utimes = {
	.name = "utimes",
	.rettype = RET_ZERO_SUCCESS,
	.group = GROUP_TIME,
	.num_args = 2,
	.argtype = { [0] = ARG_PATHNAME, [1] = ARG_ADDRESS },
	.argname = { [0] = "filename", [1] = "utimes" },
	/*
	 * REEXEC_SANITISE_OK: the sanitiser picks a pathname and builds
	 * input in pool memory, as futimesat's does -- no nested pointer
	 * chains, no output buffers, no post_state oracle, nothing a re-run
	 * leaks -- so opt back in explicitly and preserve the re-exec
	 * coverage that the blanket sanitise-bearing exclusion in
	 * redqueen_reexec_step() would otherwise drop.
	 */
	.flags = REEXEC_SANITISE_OK,
	.sanitise = sanitise_utimes,
};
