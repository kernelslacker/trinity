/*
 *  SYSCALL_DEFINE2(fsopen, const char __user *, _fs_name, unsigned int, flags)
 */
#include <stdio.h>
#include <string.h>
#include "fstype.h"
#include "kernel/mount.h"
#include "objects.h"
#include "random.h"
#include "rnd.h"
#include "sanitise.h"

static unsigned long fsopen_flags[] = {
	FSOPEN_CLOEXEC
};

static void sanitise_fsopen(struct syscallrecord *rec)
{
	unsigned int flagpick;

	/*
	 * One call in eight names overlayfs, which the name pool draws about
	 * one call in thirty: fsconfig has overlay's own keys for such a
	 * context, and overlay is FS_USERNS_MOUNT, so a lane child can create
	 * one of its own.  The name goes in the pool's buffer, which a1 holds
	 * unless that could not be had.
	 */
	if (rec->a1 != 0 && ONE_IN(8))
		snprintf((char *) rec->a1, FSTYPE_NAME_BUFSZ, "overlay");

	/*
	 * Flags distribution:
	 *   70%  zero
	 *   25%  FSOPEN_CLOEXEC
	 *    5%  random bits (most reserved -- EINVAL gate)
	 */
	flagpick = rnd_modulo_u32(20);
	if (flagpick < 14)
		rec->a2 = 0;
	else if (flagpick < 19)
		rec->a2 = FSOPEN_CLOEXEC;
	else
		rec->a2 = rnd_u32();
}

/*
 * Pool the context as fspick's post does, and record in it the filesystem
 * type a1 named, so fsconfig can draw keys that type parses.  A success
 * means the kernel has just read the name there; the snapshot keeps a
 * sibling's stomp of the slot from repointing the read.
 */
static void post_fsopen(struct syscallrecord *rec)
{
	const char *name = (const char *) get_arg_snapshot(rec, 1);
	struct object *obj;
	size_t len;

	post_fs_ctx_fd(rec);
	if ((long) rec->retval < 0)
		return;
	obj = find_local_object_by_fd(OBJ_FD_FS_CTX, (int) rec->retval);
	if (obj == NULL)
		return;
	len = strnlen(name, sizeof(obj->fsctxobj.fstype) - 1);
	memcpy(obj->fsctxobj.fstype, name, len);
	obj->fsctxobj.fstype[len] = '\0';
}

struct syscallentry syscall_fsopen = {
	.name = "fsopen",
	.num_args = 2,
	.argtype = { [0] = ARG_FSTYPE_NAME, [1] = ARG_OP },
	.argname = { [0] = "_fs_name", [1] = "flags" },
	.arg_params[1].list = ARGLIST(fsopen_flags),
	.rettype = RET_FD,
	.ret_objtype = OBJ_FD_FS_CTX,
	.group = GROUP_VFS_MOUNT,
	.flags = NEEDS_ROOT | KCOV_REMOTE_HEAVY | REEXEC_SANITISE_OK,
	.sanitise = sanitise_fsopen,
	.post = post_fsopen,
	.arg_snapshot_mask = 1u << 0,
};
