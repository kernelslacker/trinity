/*
 * SYSCALL_DEFINE5(keyctl, int, option, unsigned long, arg2, unsigned long, arg3,
	unsigned long, arg4, unsigned long, arg5)
 */
#include <stdbool.h>
#include <stdint.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>
#include <string.h>
#include "child-api.h"
#include "kernel/compat.h"
#include "kernel/keyctl.h"
#include "name-pool.h"
#include "objects.h"
#include "publish_resource.h"
#include "random.h"
#include "rnd.h"
#include "sanitise.h"
#include "trinity.h"

/*
 * OBJ_KEY_SERIAL pool: producer-side cache of live key serials returned
 * by add_key/request_key (and the keyctl subcommands that mint keys).
 * Consumed by keyctl/add_key/request_key argument generation so subsequent
 * fuzzed calls hit serials the kernel actually has on hand instead of
 * dead-on-arrival random integers.  Lives in the per-child OBJ_LOCAL pool,
 * which nothing prunes or tears down: the keys go when their keyrings do,
 * or expire (add_key.c).
 */
void register_key_serial(int32_t serial)
{
	if (serial <= 0)
		return;

	publish_resource(OBJ_KEY_SERIAL, (unsigned long)serial, NULL);
}

int32_t get_random_key_serial(void)
{
	struct object *obj;

	if (objects_pool_empty(OBJ_LOCAL, OBJ_KEY_SERIAL) == true)
		return (int32_t) (1 + (rnd_modulo_u32(1000)));

	obj = get_random_object(OBJ_KEY_SERIAL, OBJ_LOCAL);
	if (obj == NULL)
		return (int32_t) (1 + (rnd_modulo_u32(1000)));
	return obj->keyserialobj.serial;
}

/*
 * Whether this process's session keyring is trinity's own, made for it or
 * for the parent it was forked from.  Until a join goes through it is the
 * login's that started the run.
 */
static bool own_session_keyring;

/*
 * copy_creds() hands a forked child its parent's session keyring, so
 * without this every child shares the login's, keys a fuzzed call adds or
 * links there outlive the run, and a destructive cmd on it reaches the
 * operator's shell.  The parent joins an anonymous one before it forks
 * the fleet, and each child again at init, so the child's dies with it;
 * a child whose join fails keeps the parent's, which is still trinity's.
 * Bare syscall(): trinity_raw_syscall() honours -x, which must not skip
 * this.
 */
void join_own_session_keyring(void)
{
	if (syscall(SYS_keyctl, KEYCTL_JOIN_SESSION_KEYRING, NULL) >= 0)
		own_session_keyring = true;
}

static unsigned long keyctl_cmds[] = {
	KEYCTL_GET_KEYRING_ID, KEYCTL_JOIN_SESSION_KEYRING, KEYCTL_UPDATE, KEYCTL_REVOKE,
	KEYCTL_CHOWN, KEYCTL_SETPERM, KEYCTL_DESCRIBE, KEYCTL_CLEAR,
	KEYCTL_LINK, KEYCTL_UNLINK, KEYCTL_SEARCH, KEYCTL_READ,
	KEYCTL_INSTANTIATE, KEYCTL_NEGATE, KEYCTL_SET_REQKEY_KEYRING, KEYCTL_SET_TIMEOUT,
	KEYCTL_ASSUME_AUTHORITY, KEYCTL_GET_SECURITY, KEYCTL_SESSION_TO_PARENT, KEYCTL_REJECT,
	KEYCTL_INSTANTIATE_IOV, KEYCTL_INVALIDATE, KEYCTL_GET_PERSISTENT,
	KEYCTL_DH_COMPUTE,
	KEYCTL_PKEY_QUERY, KEYCTL_PKEY_ENCRYPT, KEYCTL_PKEY_DECRYPT,
	KEYCTL_PKEY_SIGN, KEYCTL_PKEY_VERIFY,
	KEYCTL_RESTRICT_KEYRING, KEYCTL_MOVE, KEYCTL_CAPABILITIES, KEYCTL_WATCH_KEY,
};

static long key_specs[] = {
	KEY_SPEC_THREAD_KEYRING, KEY_SPEC_PROCESS_KEYRING,
	KEY_SPEC_SESSION_KEYRING, KEY_SPEC_USER_KEYRING,
	KEY_SPEC_USER_SESSION_KEYRING, KEY_SPEC_GROUP_KEYRING,
	KEY_SPEC_REQKEY_AUTH_KEY, KEY_SPEC_REQUESTOR_KEYRING,
	KEY_SPEC_BPF_KEYRING, KEY_SPEC_DM_VERITY_KEYRING,
	KEY_SPEC_FS_VERITY_KEYRING,
};

static long random_key_id(void)
{
	/* Three-way mix:
	 *   ~1/2  special keyring constant (KEY_SPEC_*)
	 *   ~3/8  live serial from the OBJ_KEY_SERIAL producer pool
	 *         (falls back to a low random integer if the pool is empty,
	 *         see get_random_key_serial())
	 *   ~1/8  fully random low integer to keep input-validation paths
	 *         exercised independent of pool state
	 */
	switch (rnd_modulo_u32(8)) {
	case 0 ... 3:
		return key_specs[rnd_modulo_u32(ARRAY_SIZE(key_specs))];
	case 4 ... 6:
		return (long) get_random_key_serial();
	default:
		return 1 + (rnd_modulo_u32(1000));
	}
}

/*
 * Whether @id names a keyring that processes outside the run hold.  The
 * session keyring is the login's that started the run until a join gives
 * the process one of its own (join_own_session_keyring()), and the user
 * and user-session keyrings are every process's of the uid, but for a
 * child in the userns-admin lane: the kernel keeps them per user
 * namespace (look_up_user_keyrings()).  The requestor keyring is the
 * destination of another process's request_key(), and .bpf, .dm-verity
 * and .fs-verity are the kernel's own.  The kernel reads the id as a
 * key_serial_t.
 */
static bool keyring_is_shared(unsigned long id)
{
	switch ((int32_t) id) {
	case KEY_SPEC_SESSION_KEYRING:
		return !own_session_keyring;
	case KEY_SPEC_USER_KEYRING:
	case KEY_SPEC_USER_SESSION_KEYRING:
		return !child_userns_lane_is_active();
	case KEY_SPEC_REQUESTOR_KEYRING:
	case KEY_SPEC_BPF_KEYRING:
	case KEY_SPEC_DM_VERITY_KEYRING:
	case KEY_SPEC_FS_VERITY_KEYRING:
		return true;
	default:
		return false;
	}
}

/* What the kernel names the keyrings every process of a uid holds: the
 * user, user-session and persistent keyrings (security/keys/
 * process_keys.c, persistent.c). */
static const char *const per_uid_keyrings[] = {
	"_uid.", "_uid_ses.", "_persistent.",
};

static bool per_uid_keyring_name(const char *name)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(per_uid_keyrings); i++) {
		if (strncmp(name, per_uid_keyrings[i],
			    strlen(per_uid_keyrings[i])) == 0)
			return true;
	}
	return false;
}

/*
 * Whether the serial @id, not a KEY_SPEC_* id, is that of a keyring that
 * processes outside the run hold: a per-uid one, of any uid or user
 * namespace, which its owner may change by serial from any namespace, the
 * userns-admin lane's included; or the session keyring while it is the
 * login's.  Chain substitution of a GET_KEYRING_ID or GET_PERSISTENT
 * result, and a RedQueen pin of a serial key_lookup() compared on its walk
 * of the serial tree, put one in a slot after the sanitiser, and SEARCH
 * takes one from the pool.  The kernel is asked at vet time or by the
 * post handler, outside the KCOV window either way, by bare syscall() for
 * the reason join_own_session_keyring() gives.  A key the child may not
 * view is none of these, which their owner may.
 */
static bool serial_is_shared_keyring(int32_t id)
{
	char info[128];
	const char *desc = info;
	unsigned int fields;
	long len;

	if (!own_session_keyring &&
	    syscall(SYS_keyctl, KEYCTL_GET_KEYRING_ID,
		    KEY_SPEC_SESSION_KEYRING, 0) == id)
		return true;

	/* "type;uid;gid;perm;description" and its NUL, which the kernel
	 * copies only into a buffer that holds them all. */
	len = syscall(SYS_keyctl, KEYCTL_DESCRIBE, id, info, sizeof(info));
	if (len <= 0 || len > (long) sizeof(info))
		return false;
	info[len - 1] = '\0';
	if (strncmp(info, "keyring;", strlen("keyring;")) != 0)
		return false;
	for (fields = 0; fields < 4; fields++) {
		desc = strchr(desc, ';');
		if (desc == NULL)
			return false;
		desc++;
	}
	return per_uid_keyring_name(desc);
}

/*
 * random_key_id() for a slot whose keyring the call changes for every
 * holder of it: the key REVOKE, CLEAR, INVALIDATE, SET_TIMEOUT, SETPERM
 * and RESTRICT_KEYRING act on, and the keyring UNLINK and MOVE take a
 * link from.  Possession grants KEY_POS_ALL on a session keyring and the
 * owner's uid KEY_USR_ALL on the user keyrings, so the call would go
 * through for any child, root run or not.
 */
static long random_owned_key_id(void)
{
	long id;

	do {
		id = random_key_id();
	} while (keyring_is_shared((unsigned long) id));
	return id;
}

/*
 * Stratified cmd picker.  Uniform sampling across the full cmd list under-
 * exercises the rarer kernel paths (instantiate_iov/move/watch/restrict/
 * persistent/session_to_parent/perm-mgmt), because most of the cmds in
 * keyctl_cmds[] route into a small set of common key lookup/read paths.
 * Bias the picker so the common paths get ~50% and the named-rare paths
 * get ~40%.  Route the remaining ~10% through keyctl_cmds[] uniformly
 * (so every registered cmd -- including DH_COMPUTE, PKEY_*, ASSUME_-
 * AUTHORITY, GET_SECURITY, REJECT, INVALIDATE, CAPABILITIES, and the
 * rest -- stays reachable) with a small true-garbage tail to keep
 * out-of-table input-validation paths exercised.
 */
static const unsigned long keyctl_cmds_common[] = {
	KEYCTL_GET_KEYRING_ID, KEYCTL_REVOKE, KEYCTL_READ,
	KEYCTL_DESCRIBE, KEYCTL_LINK, KEYCTL_UNLINK,
};

static const unsigned long keyctl_cmds_rare[] = {
	KEYCTL_INSTANTIATE_IOV, KEYCTL_MOVE, KEYCTL_WATCH_KEY,
	KEYCTL_RESTRICT_KEYRING, KEYCTL_GET_PERSISTENT,
	KEYCTL_SESSION_TO_PARENT, KEYCTL_JOIN_SESSION_KEYRING,
	KEYCTL_SET_REQKEY_KEYRING, KEYCTL_CHOWN, KEYCTL_SETPERM,
};

static unsigned long pick_keyctl_cmd(void)
{
	unsigned int r = rnd_modulo_u32(100);

	if (r < 50)
		return keyctl_cmds_common[rnd_modulo_u32(ARRAY_SIZE(keyctl_cmds_common))];
	if (r < 90)
		return keyctl_cmds_rare[rnd_modulo_u32(ARRAY_SIZE(keyctl_cmds_rare))];
	if (r < 98)
		return keyctl_cmds[rnd_modulo_u32(ARRAY_SIZE(keyctl_cmds))];
	return (unsigned long) rnd_modulo_u32(10000);
}

static void sanitise_keyctl_get_keyring_id(struct syscallrecord *rec)
{
	/* arg2=key, arg3=create flag */
	rec->a2 = (unsigned long) random_key_id();
	rec->a3 = RAND_BOOL();

	/* Scalar-only arm: both slots are plain integers with no nested
	 * pointer chains, no INOUT / output buffers, no shared-buffer
	 * relocation, and no bespoke deferred-free / post_state oracle.
	 * Opt into the CMP RedQueen re-exec gate per-invocation -- see
	 * include/syscall.h REEXEC_OK and
	 * random_syscall/dispatch-step.c:redqueen_reexec_step().  The keyctl
	 * syscall entry cannot carry the static REEXEC_SANITISE_OK
	 * because other arms (update, read_like, search, instantiate,
	 * capabilities, watch_key, ...) have pointer / output / shared-
	 * buffer-relocation shape that fails the contract. */
	rec->flags |= REEXEC_OK;
}

static void sanitise_keyctl_join_session_keyring(struct syscallrecord *rec)
{
	char *buf;

	/* arg2=name (or NULL to join anonymous) */
	if (RAND_BOOL()) {
		rec->a2 = 0;
	} else {
		buf = (char *) get_writable_address(32);
		if (buf == NULL)
			return;
		if (ONE_IN(4)) {
			size_t got = name_pool_draw_mutated(NAME_KIND_KEY_DESC,
							    buf, 32);

			if (got > 0) {
				if (got >= 32)
					got = 31;
				buf[got] = '\0';
				if (!per_uid_keyring_name(buf))
					goto sess_done;
			}
			/* An empty pool, or a per-uid keyring's name, which
			 * vet_final_keyctl() refuses: the constant. */
		}
		strncpy(buf, "trinity_sess", 31);
		buf[31] = '\0';
		name_pool_record(NAME_KIND_KEY_DESC, buf,
				 strlen("trinity_sess"));
sess_done:
		rec->a2 = (unsigned long) buf;
	}

	/* String-payload arm: a2 is either NULL (anonymous join) or a
	 * pointer to a fresh per-child, stable, NUL-terminated key
	 * description in writable memory.  No nested pointer chains, no
	 * INOUT / output buffer, no shared-buffer relocation, and no
	 * bespoke deferred-free / post_state oracle -- fits REEXEC_OK's
	 * "string" scalar payload class.  See include/syscall.h. */
	rec->flags |= REEXEC_OK;
}

static void sanitise_keyctl_update(struct syscallrecord *rec)
{
	char *buf;

	/* arg2=key, arg3=payload, arg4=plen */
	rec->a2 = (unsigned long) random_key_id();
	buf = (char *) get_writable_address(64);
	if (buf == NULL)
		return;
	strncpy(buf, "test_payload", 63);
	buf[63] = '\0';
	rec->a3 = (unsigned long) buf;
	rec->a4 = strlen("test_payload");
}

static void sanitise_keyctl_key_only(struct syscallrecord *rec)
{
	/* arg2=key */
	rec->a2 = (unsigned long) random_owned_key_id();

	/* Scalar-only arm: single integer slot.  See REEXEC_OK contract
	 * in include/syscall.h.  Covers KEYCTL_REVOKE / KEYCTL_CLEAR /
	 * KEYCTL_INVALIDATE / KEYCTL_ASSUME_AUTHORITY. */
	rec->flags |= REEXEC_OK;
}

static void sanitise_keyctl_chown(struct syscallrecord *rec)
{
	/* arg2=key, arg3=uid, arg4=gid (-1 = no change) */
	rec->a2 = (unsigned long) random_key_id();
	rec->a3 = RAND_BOOL() ? (unsigned long) -1 : (unsigned long)(rnd_modulo_u32(65536));
	rec->a4 = RAND_BOOL() ? (unsigned long) -1 : (unsigned long)(rnd_modulo_u32(65536));

	/* Scalar-only arm: three integer slots.  See REEXEC_OK contract
	 * in include/syscall.h. */
	rec->flags |= REEXEC_OK;
}

static void sanitise_keyctl_setperm(struct syscallrecord *rec)
{
	/* arg2=key, arg3=perm mask */
	rec->a2 = (unsigned long) random_owned_key_id();
	rec->a3 = rand32();

	/* Scalar-only arm: two integer slots.  See REEXEC_OK contract
	 * in include/syscall.h. */
	rec->flags |= REEXEC_OK;
}

static void sanitise_keyctl_read_like(struct syscallrecord *rec)
{
	char *buf;

	/* arg2=key, arg3=buffer, arg4=buflen */
	rec->a2 = (unsigned long) random_key_id();
	buf = (char *) get_writable_address(256);
	if (buf == NULL)
		return;
	rec->a3 = (unsigned long) buf;
	rec->a4 = 256;
	avoid_shared_buffer_out(&rec->a3, rec->a4);
}

static void sanitise_keyctl_link(struct syscallrecord *rec)
{
	/* arg2=key, arg3=keyring: UNLINK takes the link out of it */
	rec->a2 = (unsigned long) random_key_id();
	rec->a3 = (unsigned long) (rec->a1 == KEYCTL_UNLINK ?
				   random_owned_key_id() : random_key_id());
}

static void sanitise_keyctl_search(struct syscallrecord *rec)
{
	char *buf;

	/* arg2=keyring, arg3=type, arg4=description, arg5=dest_keyring */
	rec->a2 = (unsigned long) random_key_id();
	buf = (char *) get_writable_address(32);
	if (buf == NULL)
		return;
	strncpy(buf, "user", 31);
	buf[31] = '\0';
	rec->a3 = (unsigned long) buf;
	buf = (char *) get_writable_address(32);
	if (buf == NULL)
		return;
	if (ONE_IN(4)) {
		size_t got = name_pool_draw_mutated(NAME_KIND_KEY_DESC,
						    buf, 32);

		if (got > 0) {
			if (got >= 32)
				got = 31;
			buf[got] = '\0';
			goto desc_done;
		}
		/* empty pool -- fall through to constant */
	}
	strncpy(buf, "trinity_key", 31);
	buf[31] = '\0';
desc_done:
	rec->a4 = (unsigned long) buf;
	rec->a5 = (unsigned long) random_key_id();
}

static void sanitise_keyctl_set_reqkey_keyring(struct syscallrecord *rec)
{
	/* arg2=reqkey destination */
	rec->a2 = rnd_modulo_u32(8);	/* KEY_REQKEY_DEFL_* range */

	/* Scalar-only arm: single integer slot.  See REEXEC_OK contract
	 * in include/syscall.h. */
	rec->flags |= REEXEC_OK;
}

static void sanitise_keyctl_set_timeout(struct syscallrecord *rec)
{
	/* arg2=key, arg3=timeout_secs */
	rec->a2 = (unsigned long) random_owned_key_id();
	rec->a3 = rnd_modulo_u32(3600);

	/* Scalar-only arm: two integer slots.  See REEXEC_OK contract
	 * in include/syscall.h. */
	rec->flags |= REEXEC_OK;
}

static void sanitise_keyctl_instantiate(struct syscallrecord *rec)
{
	char *buf;

	/* arg2=key, arg3=payload, arg4=plen, arg5=dest_keyring */
	rec->a2 = (unsigned long) random_key_id();
	buf = (char *) get_writable_address(64);
	rec->a3 = (unsigned long) buf;
	rec->a4 = 1 + (rnd_modulo_u32(63));
	rec->a5 = (unsigned long) random_key_id();
}

static void sanitise_keyctl_negate(struct syscallrecord *rec)
{
	/* arg2=key, arg3=timeout, arg4=dest_keyring */
	rec->a2 = (unsigned long) random_key_id();
	rec->a3 = rnd_modulo_u32(60);
	rec->a4 = (unsigned long) random_key_id();
}

static void sanitise_keyctl_reject(struct syscallrecord *rec)
{
	/* arg2=key, arg3=timeout, arg4=error, arg5=dest_keyring */
	rec->a2 = (unsigned long) random_key_id();
	rec->a3 = rnd_modulo_u32(60);
	rec->a4 = 1 + (rnd_modulo_u32(4095));	/* errno range: 1..MAX_ERRNO */
	rec->a5 = (unsigned long) random_key_id();
}

static void sanitise_keyctl_move(struct syscallrecord *rec)
{
	/* arg2=key, arg3=from_keyring, arg4=to_keyring, arg5=flags */
	rec->a2 = (unsigned long) random_key_id();
	rec->a3 = (unsigned long) random_owned_key_id();
	rec->a4 = (unsigned long) random_key_id();
	rec->a5 = RAND_BOOL() ? KEYCTL_MOVE_EXCL : 0;
}

static void sanitise_keyctl_get_persistent(struct syscallrecord *rec)
{
	/* arg2=uid, arg3=dest_keyring */
	rec->a2 = RAND_BOOL() ? (unsigned long) -1 : (unsigned long)(rnd_modulo_u32(65536));
	rec->a3 = (unsigned long) random_key_id();

	/* Scalar-only arm: two integer slots, and no deferred-free or
	 * post_state oracle behind them.  See REEXEC_OK contract in
	 * include/syscall.h. */
	rec->flags |= REEXEC_OK;
}

static void sanitise_keyctl_capabilities(struct syscallrecord *rec)
{
	char *buf;

	/* arg2=buffer, arg3=buflen */
	buf = (char *) get_writable_address(64);
	rec->a2 = (unsigned long) buf;
	rec->a3 = 64;
	avoid_shared_buffer_out(&rec->a2, rec->a3);
}

static void sanitise_keyctl_watch_key(struct syscallrecord *rec)
{
	/* arg2=key, arg3=watch_queue_fd, arg4=watch_id: -1 removes the
	 * watch, 0..0xff adds one, anything else is EINVAL before the key
	 * lookup. */
	int fd = -1;

	/*
	 * Same OBJ_GLOBAL lockless-reader UAF class that the
	 * fds/sockets.c get_rand_socketinfo() wireup defends against:
	 * the parent can destroy and recycle the OBJ_FD_WATCH_QUEUE slot
	 * between the lockless pick and our deref of obj->watch_queueobj.fd,
	 * leaving a stale or recycled obj pointer that would feed
	 * garbage into rec->a3 as the watch_queue fd argument to
	 * KEYCTL_WATCH_KEY.  Mirror the wireup shape used by
	 * get_rand_socketinfo() — versioned pick + slot-version
	 * handle re-validation immediately before the deref — but
	 * keep it inline since this is the only sanitise-hook
	 * consumer of obj->watch_queueobj.
	 */
	if (objects_empty(OBJ_FD_WATCH_QUEUE) == false) {
		for (int i = 0; i < 1000; i++) {
			struct object *obj;

			obj = get_random_object(OBJ_FD_WATCH_QUEUE, OBJ_GLOBAL);
			if (!objpool_check(obj, OBJ_FD_WATCH_QUEUE))
				continue;

			fd = obj->watch_queueobj.fd;
			break;
		}
	}
	rec->a2 = (unsigned long) random_key_id();
	rec->a3 = (unsigned long) fd;
	rec->a4 = ONE_IN(4) ? (unsigned long) -1L : RAND_RANGE(0U, 0xffU);
}

static void sanitise_keyctl_instantiate_iov(struct syscallrecord *rec)
{
	void *iov;
	char *buf;
	unsigned int nvec, i;

	/* arg2=key, arg3=iovec, arg4=iovcnt, arg5=dest_keyring */
	rec->a2 = (unsigned long) random_key_id();

	/* A compat call's kernel reads 8-byte struct compat_iovec entries. */
	nvec = 1 + rnd_modulo_u32(4);
	iov = get_writable_address(nvec * (rec->do32bit ?
					   sizeof(struct compat_iovec) :
					   sizeof(struct iovec)));
	if (iov == NULL)
		return;
	for (i = 0; i < nvec; i++) {
		buf = (char *) get_writable_address(64);
		iovec_set_entry(iov, i, (unsigned long) buf,
				buf ? (1 + rnd_modulo_u32(63)) : 0,
				rec->do32bit);
	}
	rec->a3 = (unsigned long) iov;
	rec->a4 = nvec;
	rec->a5 = (unsigned long) random_key_id();
}

static void sanitise_keyctl_restrict_keyring(struct syscallrecord *rec)
{
	char *buf;

	/* arg2=keyring, arg3=type (or NULL), arg4=restriction (or NULL) */
	rec->a2 = (unsigned long) random_owned_key_id();

	if (RAND_BOOL()) {
		rec->a3 = 0;
	} else {
		buf = (char *) get_writable_address(32);
		if (buf == NULL)
			return;
		strncpy(buf, "user", 31);
		buf[31] = '\0';
		rec->a3 = (unsigned long) buf;
	}

	if (RAND_BOOL()) {
		rec->a4 = 0;
	} else {
		buf = (char *) get_writable_address(64);
		if (buf == NULL)
			return;
		strncpy(buf, "restrict", 63);
		buf[63] = '\0';
		rec->a4 = (unsigned long) buf;
	}
}

static void sanitise_keyctl(struct syscallrecord *rec)
{
	unsigned long cmd;

	rec->a1 = pick_keyctl_cmd();
	cmd = rec->a1;

	switch (cmd) {
	case KEYCTL_GET_KEYRING_ID:
		sanitise_keyctl_get_keyring_id(rec);
		break;

	case KEYCTL_JOIN_SESSION_KEYRING:
		sanitise_keyctl_join_session_keyring(rec);
		break;

	case KEYCTL_UPDATE:
		sanitise_keyctl_update(rec);
		break;

	case KEYCTL_REVOKE:
	case KEYCTL_CLEAR:
	case KEYCTL_INVALIDATE:
	case KEYCTL_ASSUME_AUTHORITY:
		sanitise_keyctl_key_only(rec);
		break;

	case KEYCTL_CHOWN:
		sanitise_keyctl_chown(rec);
		break;

	case KEYCTL_SETPERM:
		sanitise_keyctl_setperm(rec);
		break;

	case KEYCTL_DESCRIBE:
	case KEYCTL_READ:
	case KEYCTL_GET_SECURITY:
		sanitise_keyctl_read_like(rec);
		break;

	case KEYCTL_LINK:
	case KEYCTL_UNLINK:
		sanitise_keyctl_link(rec);
		break;

	case KEYCTL_SEARCH:
		sanitise_keyctl_search(rec);
		break;

	case KEYCTL_SET_REQKEY_KEYRING:
		sanitise_keyctl_set_reqkey_keyring(rec);
		break;

	case KEYCTL_SET_TIMEOUT:
		sanitise_keyctl_set_timeout(rec);
		break;

	case KEYCTL_INSTANTIATE:
		sanitise_keyctl_instantiate(rec);
		break;

	case KEYCTL_INSTANTIATE_IOV:
		sanitise_keyctl_instantiate_iov(rec);
		break;

	case KEYCTL_RESTRICT_KEYRING:
		sanitise_keyctl_restrict_keyring(rec);
		break;

	case KEYCTL_NEGATE:
		sanitise_keyctl_negate(rec);
		break;

	case KEYCTL_REJECT:
		sanitise_keyctl_reject(rec);
		break;

	case KEYCTL_MOVE:
		sanitise_keyctl_move(rec);
		break;

	case KEYCTL_GET_PERSISTENT:
		sanitise_keyctl_get_persistent(rec);
		break;

	case KEYCTL_CAPABILITIES:
		sanitise_keyctl_capabilities(rec);
		break;

	case KEYCTL_WATCH_KEY:
		sanitise_keyctl_watch_key(rec);
		break;

	case KEYCTL_SESSION_TO_PARENT:
		/* no args */
		break;
	}
}

/*
 * Per-cmd producer wireup.  keyctl is multiplexed so the dispatcher's
 * generic .ret_objtype hook can't be used: only some subcommands return
 * a freshly minted key_serial_t in rec->retval, the rest return 0, a
 * bytes-written count, or -errno.  Funnel the producer subcommands
 * through register_key_serial() so the OBJ_KEY_SERIAL pool sees the
 * serials they mint, mirroring the .ret_objtype = OBJ_KEY_SERIAL
 * annotation that add_key/request_key already use.
 *
 * Producers wired here (all return key_serial_t > 0 on success):
 *   KEYCTL_GET_KEYRING_ID       - returns the resolved keyring's serial
 *   KEYCTL_JOIN_SESSION_KEYRING - returns the joined/created session keyring
 *   KEYCTL_SEARCH               - returns the found key's serial
 *
 * Not wired: KEYCTL_INSTANTIATE / KEYCTL_NEGATE / KEYCTL_REJECT /
 * KEYCTL_INSTANTIATE_IOV all return 0 on success — they operate on an
 * already-allocated key, they don't mint a new serial.
 *
 * Every cmd draws its keys from the pool three times in eight
 * (random_key_id()), REVOKE, CLEAR and INVALIDATE among them, so a
 * keyring the child does not own stays out of it.  GET_KEYRING_ID pools
 * only the thread and process keyrings, which die with the child
 * anyway: the session keyring is the child's own only if its join at
 * init went through (join_own_session_keyring()), else the parent's and
 * every sibling's, or the login's that started the run, and the user,
 * user-session and requestor keyrings are shared as well, all of them
 * reachable again through their KEY_SPEC_* ids.  Nor is a key SEARCH
 * finds in any keyring processes outside the run hold, by KEY_SPEC_* id
 * or by serial (keyring_is_shared(), serial_is_shared_keyring()), the
 * kernel's own .bpf, .dm-verity and .fs-verity keyrings among them: the
 * key is theirs, a credential the user keeps or one nothing re-creates,
 * and from the pool every cmd's to revoke, invalidate or re-permission,
 * as the vet holds only a shared keyring's own id and serial off those.
 * Nor is GET_PERSISTENT's keyring: the user's persistent keyring, shared
 * by every process of the uid (a krb5 KEYRING:persistent cache lives
 * there), which the child possesses once the call links it into one of
 * its keyrings, and whose possessor may write and search it.
 */
static void post_keyctl(struct syscallrecord *rec)
{
	long ret = (long) rec->retval;
	unsigned long id;

	if (ret <= 0 || ret > INT32_MAX)
		return;

	/* The kernel reads the id in a2 as a key_serial_t. */
	switch (get_arg_snapshot(rec, 1)) {
	case KEYCTL_GET_KEYRING_ID:
		switch ((int32_t) get_arg_snapshot(rec, 2)) {
		case KEY_SPEC_THREAD_KEYRING:
		case KEY_SPEC_PROCESS_KEYRING:
			register_key_serial((int32_t) ret);
			break;
		default:
			break;
		}
		break;
	case KEYCTL_SEARCH:
		id = get_arg_snapshot(rec, 2);
		if (!keyring_is_shared(id) &&
		    ((int32_t) id <= 0 || !serial_is_shared_keyring((int32_t) id)))
			register_key_serial((int32_t) ret);
		break;
	case KEYCTL_JOIN_SESSION_KEYRING:
		register_key_serial((int32_t) ret);
		break;
	default:
		break;
	}
}

/*
 * The sanitiser keeps the shared keyrings out of the slot a destructive
 * cmd changes, but a rewrite after it can put one back or turn the cmd
 * into one that changes what a slot already names: chain substitution
 * hands any slot a number, and a RedQueen pin of a REEXEC_OK arm can land
 * any of the KEY_SPEC_* cases lookup_user_key() switches on, which KCOV's
 * switch tracing hands it, or a shared keyring's own serial
 * (serial_is_shared_keyring()).  The kernel reads the cmd as an int.
 */
static int vet_final_keyctl(struct syscallrecord *rec,
			    const struct syscallentry *entry)
{
	unsigned long id;

	switch ((int) rec->a1) {
	case KEYCTL_REVOKE:
	case KEYCTL_CLEAR:
	case KEYCTL_INVALIDATE:
	case KEYCTL_SET_TIMEOUT:
	case KEYCTL_SETPERM:
	case KEYCTL_RESTRICT_KEYRING:
		id = rec->a2;
		break;
	case KEYCTL_UNLINK:
	case KEYCTL_MOVE:
		id = rec->a3;
		break;
	case KEYCTL_JOIN_SESSION_KEYRING: {
		/*
		 * find_keyring_by_name() hands a named join any keyring of
		 * that name whose owner may search it, the user and
		 * user-session keyrings among them (security/keys/keyring.c),
		 * and the session keyring is then that one, which no slot
		 * check reaches.  The name is read where the kernel reads it,
		 * a compat call's pointer being its low 32 bits; one that
		 * cannot be proved readable is no join.
		 */
		const char *name = (const char *) (rec->do32bit ?
			(unsigned long) (uint32_t) rec->a2 : rec->a2);
		char copy[32];

		if (name == NULL ||
		    !post_snapshot_str(copy, sizeof(copy), name) ||
		    !per_uid_keyring_name(copy))
			return 0;
		outputerr("arg-coupling: %s rejected: a join by the name of a per-uid keyring\n",
			  entry->name);
		return -1;
	}
	default:
		return 0;
	}
	if (!keyring_is_shared(id) &&
	    ((int32_t) id <= 0 || !serial_is_shared_keyring((int32_t) id)))
		return 0;
	outputerr("arg-coupling: %s rejected: cmd %d would change keyring %d, which processes outside the run hold\n",
		  entry->name, (int) rec->a1, (int32_t) id);
	return -1;
}

struct syscallentry syscall_keyctl = {
	.name = "keyctl",
	.num_args = 5,
	.argtype = { [0] = ARG_OP },
	.argname = { [0] = "cmd", [1] = "arg2", [2] = "arg3", [3] = "arg4", [4] = "arg5" },
	.arg_params[0].list = ARGLIST(keyctl_cmds),
	.group = GROUP_IPC,
	.sanitise = sanitise_keyctl,
	.vet_final = vet_final_keyctl,
	.post = post_keyctl,
	/* a1 (cmd) drives post_keyctl's switch -- it selects which
	 * KEYCTL_* class the retval bound check attributes to, and only
	 * the keyring/serial-minting commands feed register_key_serial().
	 * Shadow it so a sibling stomp between dispatch and post cannot
	 * swing the switch into a different case and either register a
	 * fabricated serial under the wrong cmd or skip a legitimate one;
	 * mismatch bumps arg_shadow_stomp from inside get_arg_snapshot()
	 * and the handler still dispatches against the cmd the kernel
	 * actually executed.  a2 is shadowed for the same reason: it says
	 * which keyring GET_KEYRING_ID resolved and whether SEARCH ran under
	 * a keyring processes outside the run hold, which decide whether the
	 * result may be pooled. */
	.arg_snapshot_mask = (1u << 0) | (1u << 1),
	/* sanitise_keyctl() draws the cmd itself and never reads a1, so the
	 * ARG_OP draw, and any CMP hint pulled into it, is always thrown
	 * away.  arg2..arg5 hold something different for every cmd, and an
	 * arm writes only the slots it uses (a cmd with no arm writes
	 * none), so they keep the generic fill and are not owned. */
	.sanitiser_owned_mask = (1u << 0),
	.rettype = RET_BORING,
};
