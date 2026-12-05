/*
 *  SYSCALL_DEFINE5(fsconfig, int, fd, unsigned int, cmd, const char __user *, _key, const void __user *, _value, int, aux)
 */
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include "fd.h"
#include "object-types.h"
#include "objects.h"
#include "publish_resource.h"
#include "random.h"
#include "rnd.h"
#include "sanitise.h"
#include "sanitiser-fd.h"

extern char *pick_sacrificial_target(void);
extern int make_sacrificial_mount_paths(void);

#ifndef _LINUX_MOUNT_H
enum fsconfig_command {
    FSCONFIG_SET_FLAG       = 0,
    FSCONFIG_SET_STRING     = 1,
    FSCONFIG_SET_BINARY     = 2,
    FSCONFIG_SET_PATH       = 3,
    FSCONFIG_SET_PATH_EMPTY = 4,
    FSCONFIG_SET_FD         = 5,
    FSCONFIG_CMD_CREATE     = 6,
    FSCONFIG_CMD_RECONFIGURE = 7,
    FSCONFIG_CMD_CREATE_EXCL = 8,
};
#endif

static unsigned long fsconfig_ops[] = {
 FSCONFIG_SET_FLAG, FSCONFIG_SET_STRING, FSCONFIG_SET_BINARY, FSCONFIG_SET_PATH,
 FSCONFIG_SET_PATH_EMPTY, FSCONFIG_SET_FD, FSCONFIG_CMD_CREATE, FSCONFIG_CMD_RECONFIGURE,
 FSCONFIG_CMD_CREATE_EXCL,
};

/*
 * Keys recognised as flag-style options by most filesystems (no value
 * argument).  SET_FLAG with one of these has a chance of being accepted
 * by the fs_parser instead of bouncing at fs_lookup_key().
 */
static const char *flag_keys[] = {
	"ro", "rw", "sync", "async", "dirsync",
	"noatime", "atime", "relatime", "strictatime", "lazytime",
	"nosuid", "suid", "nodev", "dev", "noexec", "exec",
	"silent", "barrier", "nobarrier", "discard", "nodiscard",
};

/*
 * Keys that take a string value: a mix of universal (source, errors,
 * data) and per-fstype options (size= and mode= are tmpfs/ramfs,
 * uid=/gid= are tmpfs/fat/iso, commit= is ext*, max_inline_data= is
 * ext4).  fsconfig is per-mount so even unknown keys exercise the
 * fs_parser dispatch.
 */
static const char *string_keys[] = {
	"source", "errors", "data", "commit", "max_inline_data",
	"size", "nr_inodes", "mode", "uid", "gid",
	"fmask", "dmask", "iocharset", "huge", "mpol",
};

static const char *string_values[] = {
	"1", "0", "1M", "4096", "0755", "0700", "0", "65534",
	"continue", "remount-ro", "panic", "defaults",
	"/dev/sda1", "/dev/loop0", "tmpfs", "noinherit",
};

/*
 * overlayfs's keys (ovl_parameter_spec, fs/overlayfs/params.c), for a
 * context fsopen made for "overlay", whose ovl_parse_param() refuses
 * every other key the VFS does not take first.  The flags go by
 * SET_FLAG (override_creds is a fsparam_flag_no, so nooverride_creds
 * too), the enums by SET_STRING with one of their values.
 * ovl_fs_params_verify(), which FSCONFIG_CMD_CREATE runs before it
 * looks at a layer, refuses the conflicting combinations: metacopy=on
 * against an explicit redirect_dir short of on, nfs_export=on against
 * index=off, metacopy=on or data-only layers, userxattr against
 * metacopy=on or a redirect_dir of follow or on, and
 * redirect_dir=nofollow with data-only layers, followdata without them.
 */
static const char *ovl_flag_keys[] = {
	"default_permissions", "userxattr", "volatile",
	"override_creds", "nooverride_creds",
};

static const char *ovl_bool[] = { "on", "off" };
static const char *ovl_redirect_dir[] = {
	"off", "follow", "followdata", "nofollow", "on",
};
static const char *ovl_uuid[] = { "off", "null", "auto", "on" };
static const char *ovl_xino[] = { "off", "auto", "on" };
static const char *ovl_verity[] = { "off", "on", "require" };
static const char *ovl_fsync[] = { "volatile", "auto", "strict" };

static const struct {
	const char *key;
	const char **values;
	unsigned int nr_values;
} ovl_enum_keys[] = {
	{ "redirect_dir", ovl_redirect_dir, ARRAY_SIZE(ovl_redirect_dir) },
	{ "index", ovl_bool, ARRAY_SIZE(ovl_bool) },
	{ "uuid", ovl_uuid, ARRAY_SIZE(ovl_uuid) },
	{ "nfs_export", ovl_bool, ARRAY_SIZE(ovl_bool) },
	{ "xino", ovl_xino, ARRAY_SIZE(ovl_xino) },
	{ "metacopy", ovl_bool, ARRAY_SIZE(ovl_bool) },
	{ "verity", ovl_verity, ARRAY_SIZE(ovl_verity) },
	{ "fsync", ovl_fsync, ARRAY_SIZE(ovl_fsync) },
};

/*
 * A lower layer's key.  lowerdir+ and datadir+ take a directory by name
 * (SET_STRING) or by an open fd (SET_FD), as fsparam_file_or_string
 * does, which refuses SET_PATH; data-only layers have to follow the
 * regular ones.  lowerdir, the legacy colon-separated list, takes a
 * name alone, and comes rarely, as neither + key may follow it.
 */
static const char *ovl_layer_key(bool by_name)
{
	unsigned int r = rnd_modulo_u32(8);

	if (by_name && r == 0)
		return "lowerdir";
	return r < 3 ? "datadir+" : "lowerdir+";
}

static void fill_flag_key(char *buf, size_t n)
{
	const char *key = flag_keys[rnd_modulo_u32(ARRAY_SIZE(flag_keys))];
	strncpy(buf, key, n - 1);
	buf[n - 1] = '\0';
}

static void fill_string_key(char *buf, size_t n)
{
	const char *key = string_keys[rnd_modulo_u32(ARRAY_SIZE(string_keys))];
	strncpy(buf, key, n - 1);
	buf[n - 1] = '\0';
}

static void fill_string_value(char *buf, size_t n)
{
	const char *val = string_values[rnd_modulo_u32(ARRAY_SIZE(string_values))];
	strncpy(buf, val, n - 1);
	buf[n - 1] = '\0';
}

static void build_valid_payload(struct syscallrecord *rec, unsigned long cmd)
{
	char *key, *val;

	switch (cmd) {
	case FSCONFIG_SET_FLAG:
		key = (char *) get_writable_address(32);
		if (key == NULL)
			break;
		fill_flag_key(key, 32);
		rec->a3 = (unsigned long) key;
		rec->a4 = 0;
		rec->a5 = 0;
		break;

	case FSCONFIG_SET_STRING:
		key = (char *) get_writable_address(32);
		val = (char *) get_writable_address(64);
		if (key == NULL || val == NULL)
			break;
		fill_string_key(key, 32);
		fill_string_value(val, 64);
		rec->a3 = (unsigned long) key;
		rec->a4 = (unsigned long) val;
		rec->a5 = 0;
		break;

	case FSCONFIG_SET_BINARY:
		key = (char *) get_writable_address(32);
		val = (char *) get_writable_address(64);
		if (key == NULL || val == NULL)
			break;
		fill_string_key(key, 32);
		generate_rand_bytes((unsigned char *) val, 64);
		rec->a3 = (unsigned long) key;
		rec->a4 = (unsigned long) val;
		rec->a5 = 1 + (rnd_modulo_u32(64));	/* aux = length */
		break;

	case FSCONFIG_SET_PATH:
		key = (char *) get_writable_address(32);
		val = (char *) get_writable_address(32);
		if (key == NULL || val == NULL)
			break;
		fill_string_key(key, 32);
		strncpy(val, RAND_BOOL() ? "/tmp" : "/", 31);
		val[31] = '\0';
		rec->a3 = (unsigned long) key;
		rec->a4 = (unsigned long) val;
		rec->a5 = AT_FDCWD;
		break;

	case FSCONFIG_SET_PATH_EMPTY:
		key = (char *) get_writable_address(32);
		val = (char *) get_writable_address(8);
		if (key == NULL || val == NULL)
			break;
		fill_string_key(key, 32);
		val[0] = '\0';
		rec->a3 = (unsigned long) key;
		rec->a4 = (unsigned long) val;
		rec->a5 = get_random_fd();	/* aux = dirfd */
		break;

	case FSCONFIG_SET_FD:
		key = (char *) get_writable_address(32);
		if (key == NULL)
			break;
		fill_string_key(key, 32);
		rec->a3 = (unsigned long) key;
		rec->a4 = 0;
		rec->a5 = get_random_fd();	/* aux = fd */
		break;

	case FSCONFIG_CMD_CREATE:
	case FSCONFIG_CMD_RECONFIGURE:
	case FSCONFIG_CMD_CREATE_EXCL:
		rec->a3 = 0;
		rec->a4 = 0;
		rec->a5 = 0;
		/*
		 * Finalize scalar arm: a3/a4/a5 are all zero -- no key
		 * pointer, no value pointer, no aux buffer, no nested
		 * pointer chains, no INOUT / output buffers, no shared-
		 * buffer relocation.  The .ret_objtype_via_post hook
		 * post_fsconfig_record_fsctx_ready is idempotent under
		 * re-exec (find_local_object_by_fd short-circuits the
		 * duplicate publish, and the a1/a2 arg_snapshot keeps the
		 * fd/cmd it observes bound to THIS dispatch), so it does
		 * not disqualify REEXEC_OK.  Opt into the CMP RedQueen
		 * re-exec gate per-invocation -- see include/syscall.h
		 * REEXEC_OK.  The fsconfig syscall entry cannot carry the
		 * static REEXEC_SANITISE_OK because the SET_* arms above
		 * write key/value pointers into a3/a4 that fail the
		 * contract, and build_mismatched_payload attaches a stray
		 * key pointer to a3 for the same CMD_* finalize cmds --
		 * gate the bit on the valid-payload arm only.
		 */
		rec->flags |= REEXEC_OK;
		break;
	}
}

/*
 * A payload of overlayfs's keys for @cmd on an overlay context; false
 * leaves a cmd that takes none of them, or a draw that found no room or
 * no dir, to the generic payload.  The lower layers are the sacrificial
 * mount dirs, which an overlay with no upper layer only reads.  upperdir
 * and workdir are left out: FSCONFIG_CMD_CREATE makes work and index
 * dirs inside them, which a shared dir would collect.
 */
static bool build_overlay_payload(struct syscallrecord *rec, unsigned long cmd)
{
	unsigned int i;
	char *key, *val;
	int fd;

	if (cmd != FSCONFIG_SET_FLAG && cmd != FSCONFIG_SET_STRING &&
	    cmd != FSCONFIG_SET_FD)
		return false;
	key = (char *) get_writable_address(32);
	if (key == NULL)
		return false;

	switch (cmd) {
	case FSCONFIG_SET_FLAG:
		snprintf(key, 32, "%s", RAND_ARRAY(ovl_flag_keys));
		rec->a4 = 0;
		rec->a5 = 0;
		break;

	case FSCONFIG_SET_STRING:
		if (RAND_BOOL()) {
			i = rnd_modulo_u32(ARRAY_SIZE(ovl_enum_keys));
			val = (char *) get_writable_address(32);
			if (val == NULL)
				return false;
			snprintf(key, 32, "%s", ovl_enum_keys[i].key);
			snprintf(val, 32, "%s", ovl_enum_keys[i].values[
				 rnd_modulo_u32(ovl_enum_keys[i].nr_values)]);
		} else {
			val = pick_sacrificial_target();
			if (val == NULL)
				return false;
			snprintf(key, 32, "%s", ovl_layer_key(true));
		}
		rec->a4 = (unsigned long) val;
		rec->a5 = 0;
		break;

	default:	/* FSCONFIG_SET_FD */
		val = pick_sacrificial_target();
		if (val == NULL)
			return false;
		fd = open(val, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		if (fd < 0)
			return false;
		sanitiser_own_fd(rec, fd);
		snprintf(key, 32, "%s", ovl_layer_key(false));
		rec->a4 = 0;
		rec->a5 = (unsigned long) fd;
		break;
	}
	rec->a3 = (unsigned long) key;
	return true;
}

static void build_mismatched_payload(struct syscallrecord *rec, unsigned long cmd)
{
	char *key, *val;

	switch (cmd) {
	case FSCONFIG_SET_FLAG:
		/* SET_FLAG with a stray value attached -- fs_lookup_key warns. */
		key = (char *) get_writable_address(32);
		val = (char *) get_writable_address(32);
		if (key == NULL || val == NULL)
			break;
		fill_string_key(key, 32);
		fill_string_value(val, 32);
		rec->a3 = (unsigned long) key;
		rec->a4 = (unsigned long) val;
		rec->a5 = rnd_u32();
		break;

	case FSCONFIG_SET_STRING:
		/* SET_STRING with NULL value -- vfs_parse_fs_string -EINVAL. */
		key = (char *) get_writable_address(32);
		if (key == NULL)
			break;
		fill_string_key(key, 32);
		rec->a3 = (unsigned long) key;
		rec->a4 = 0;
		rec->a5 = 0;
		break;

	case FSCONFIG_SET_BINARY:
		/* SET_BINARY with aux=0 -- vfs_parse_fs_param length check. */
		key = (char *) get_writable_address(32);
		val = (char *) get_writable_address(64);
		if (key == NULL || val == NULL)
			break;
		fill_string_key(key, 32);
		rec->a3 = (unsigned long) key;
		rec->a4 = (unsigned long) val;
		rec->a5 = 0;
		break;

	case FSCONFIG_SET_PATH:
	case FSCONFIG_SET_PATH_EMPTY:
		/* PATH with NULL path -- copy_user_string -EFAULT. */
		key = (char *) get_writable_address(32);
		if (key == NULL)
			break;
		fill_string_key(key, 32);
		rec->a3 = (unsigned long) key;
		rec->a4 = 0;
		rec->a5 = AT_FDCWD;
		break;

	case FSCONFIG_SET_FD:
		/* SET_FD with a likely-invalid fd. */
		key = (char *) get_writable_address(32);
		if (key == NULL)
			break;
		fill_string_key(key, 32);
		rec->a3 = (unsigned long) key;
		rec->a4 = 0;
		rec->a5 = (int) rnd_u32();
		break;

	case FSCONFIG_CMD_CREATE:
	case FSCONFIG_CMD_RECONFIGURE:
	case FSCONFIG_CMD_CREATE_EXCL:
		/* finalize commands with stray key/value still attached. */
		key = (char *) get_writable_address(32);
		if (key == NULL)
			break;
		fill_string_key(key, 32);
		rec->a3 = (unsigned long) key;
		rec->a4 = 0;
		rec->a5 = 0;
		break;
	}
}

static void sanitise_fsconfig(struct syscallrecord *rec)
{
	struct object *ctx;
	unsigned long cmd;
	unsigned int pick;
	bool overlay;

	swap_in_own_fs_ctx(rec);
	/* Only a context of the child's own can be overlay's: init opens
	 * tmpfs, ramfs and proc ones. */
	ctx = find_local_object_by_fd(OBJ_FD_FS_CTX, (int) rec->a1);
	overlay = ctx != NULL &&
		  strncmp(ctx->fsctxobj.fstype, "overlay",
			  sizeof(ctx->fsctxobj.fstype)) == 0;

	/*
	 * Cmd / payload distribution:
	 *   70%  real cmd + matching payload (drives the per-cmd handlers)
	 *   20%  real cmd + intentionally-mismatched payload
	 *   10%  random cmd + random payload (existing rec->a2 from ARG_OP
	 *        plus whatever fields were left from generic_sanitise)
	 */
	pick = rnd_modulo_u32(10);

	if (pick < 7) {
		cmd = fsconfig_ops[rnd_modulo_u32(ARRAY_SIZE(fsconfig_ops))];
		rec->a2 = cmd;
		if (!overlay || !build_overlay_payload(rec, cmd))
			build_valid_payload(rec, cmd);
	} else if (pick < 9) {
		cmd = fsconfig_ops[rnd_modulo_u32(ARRAY_SIZE(fsconfig_ops))];
		rec->a2 = cmd;
		build_mismatched_payload(rec, cmd);
	} else {
		/*
		 * Pure random fallthrough: keep rec->a2 from ARG_OP (or
		 * scribble it) and leave a3/a4/a5 to generic_sanitise.
		 */
		if (ONE_IN(2))
			rec->a2 = rnd_u32();
	}
}

/*
 * Post-derived secondary-object registrar wired via
 * .ret_objtype_via_post.  fsconfig does not return a new object via
 * its retval -- the fs_context fd in rec->a1 was minted upstream by
 * fsopen / fspick (whose .ret_objtype = OBJ_FD_FS_CTX already
 * registered it).  What fsconfig changes is the fs_context's
 * lifecycle state: a successful FSCONFIG_CMD_CREATE /
 * FSCONFIG_CMD_CREATE_EXCL / FSCONFIG_CMD_RECONFIGURE transitions
 * the context to the mountable state ready for fsmount().
 *
 * The hook is a defensive backstop for the rare case where the
 * fs_context fd vanished from the local OBJ_FD_FS_CTX pool between
 * the original fsopen / fspick post path and this fsconfig dispatch
 * (parent destructor ran, fd recycling collided, scope migration).
 * Republishing keeps fsmount consumers finding it; the
 * find_local_object_by_fd() short-circuit keeps an fd that is still in
 * the pool from being enrolled twice.
 */
static void post_fsconfig_record_fsctx_ready(struct syscallrecord *rec)
{
	unsigned long cmd = get_arg_snapshot(rec, 2);
	int fd = (int) get_arg_snapshot(rec, 1);

	if ((long) rec->retval != 0)
		return;

	if (cmd != FSCONFIG_CMD_CREATE &&
	    cmd != FSCONFIG_CMD_CREATE_EXCL &&
	    cmd != FSCONFIG_CMD_RECONFIGURE)
		return;

	if (fd <= 2 || fd >= FD_NR_MAX)
		return;

	if (find_local_object_by_fd(OBJ_FD_FS_CTX, fd) != NULL)
		return;

	(void) publish_resource(OBJ_FD_FS_CTX, (unsigned long) fd, NULL);
}

struct syscallentry syscall_fsconfig = {
	.name = "fsconfig",
	.num_args = 5,
	.argtype = { [0] = ARG_FD_FS_CTX, [1] = ARG_OP },
	.argname = { [0] = "fd", [1] = "cmd", [2] = "_key", [3] = "_value", [4] = "aux" },
	.arg_params[1].list = ARGLIST(fsconfig_ops),
	.group = GROUP_VFS_MOUNT,
	.flags = NEEDS_ROOT | KCOV_REMOTE_HEAVY,
	.init = make_sacrificial_mount_paths,
	.sanitise = sanitise_fsconfig,
	.cleanup = cleanup_sanitiser_fd,
	.ret_objtype_via_post = post_fsconfig_record_fsctx_ready,
	.rettype = RET_ZERO_SUCCESS,
	/*
	 * Snapshot a1 (fd) and a2 (cmd) so the post handler republishes the
	 * fd that THIS syscall actually dispatched with, not whatever a
	 * sibling child has since stomped into the shared rec.  Without this,
	 * a stomp landing between dispatch and the post handler causes
	 * publish_resource(OBJ_FD_FS_CTX, ...) to register an fd this
	 * syscall never produced -- and the gating cmd check could likewise
	 * flip from skip-to-publish (or vice versa) on a stomped a2.
	 */
	.arg_snapshot_mask = (1u << 0) | (1u << 1),
};
