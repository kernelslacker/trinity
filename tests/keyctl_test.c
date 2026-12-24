/*
 * Self-check for keyctl's sanitiser (syscalls/keyctl/keyctl.c): a
 * KEYCTL_WATCH_KEY call carries a watch id keyctl_watch_key() takes, -1 to
 * remove a watch or 0..0xff to add one, which the kernel checks before it
 * looks the key up; a compat KEYCTL_INSTANTIATE_IOV call carries the
 * 8-byte struct compat_iovec its kernel reads; and a cmd that changes the
 * keyring a slot names for every holder of it never names one that
 * processes outside the run hold, the session keyring included until
 * join_own_session_keyring() has given the process one of its own, by
 * id or by serial, nor does a LINK hang one into a keyring, nor does a
 * join name a per-uid keyring, nor does a key
 * SEARCH finds in such a keyring join the pool.  add_key's
 * post handler arms an expiry on a key it linked into a user keyring,
 * which it reads off the ring id the kernel was handed.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>

#include "arg_coupling.h"	/* validate_arg_coupling */
#include "child.h"		/* struct childdata */
#include "debug.h"		/* BUG */
#include "fake_objects.h"	/* fake_get_objhead, fake_no_objhead */
#include "kernel/keyctl.h"	/* KEYCTL_*, KEY_SPEC_* */
#include "objects.h"		/* struct objhead */
#include "publish_resource.h"	/* struct resource_meta */
#include "sanitise.h"		/* iovec_entry_base, iovec_entry_len */
#include "syscall.h"		/* struct syscallrecord */
#include "syscalls/syscalls.h"	/* syscall_keyctl, syscall_add_key */
#include "utils-macros.h"	/* ARRAY_SIZE */

extern struct childdata *fake_this_child;	/* fake_shm.c */
extern bool fake_lane_active;	/* lane_socket_test.c */
extern bool (*fake_syscall)(long number, const unsigned long a[6],
			    long *ret);	/* landlock_test.c */
extern bool stomps_expected;	/* post_oracle_test.c */

/* keyctl on i386. */
#define NR_KEYCTL_32	288

/* The slot whose keyring @cmd changes for every holder of it: the key
 * REVOKE, CLEAR, INVALIDATE, SET_TIMEOUT, SETPERM and RESTRICT_KEYRING
 * act on, the keyring UNLINK and MOVE take a link from; and the key LINK
 * hangs into a keyring, held off the shared keyrings the same way, as a
 * SEARCH of that keyring would reach their keys.  0 for any other cmd. */
static unsigned int destructive_slot(unsigned long cmd)
{
	switch (cmd) {
	case KEYCTL_REVOKE:
	case KEYCTL_CLEAR:
	case KEYCTL_INVALIDATE:
	case KEYCTL_SET_TIMEOUT:
	case KEYCTL_SETPERM:
	case KEYCTL_RESTRICT_KEYRING:
	case KEYCTL_LINK:
		return 2;
	case KEYCTL_UNLINK:
	case KEYCTL_MOVE:
		return 3;
	default:
		return 0;
	}
}

/* The session keyring a child inherits is the login's, the user and
 * user-session keyrings every process's of the uid, the requestor keyring
 * the destination of another process's request_key(), and .bpf,
 * .dm-verity and .fs-verity the kernel's: a destructive slot names none
 * of them, but for the user keyrings of a child in the userns-admin lane,
 * whose user namespace has its own, and the session keyring once the
 * process has one of its own.  The other slots keep drawing the user
 * keyring. */
static void destructive_slots_skip_shared_keyrings(bool lane, bool own_session)
{
	unsigned int i, destructive = 0, user_kept = 0, user_elsewhere = 0;
	unsigned int session_kept = 0;

	fake_get_objhead = fake_no_objhead;
	fake_lane_active = lane;
	for (i = 0; i < 20000; i++) {
		struct syscallrecord rec;
		unsigned long id;
		unsigned int slot;

		memset(&rec, 0, sizeof(rec));
		syscall_keyctl.sanitise(&rec);
		if (rec.a1 == KEYCTL_LINK &&
		    (int32_t) rec.a3 == KEY_SPEC_USER_KEYRING)
			user_elsewhere++;
		slot = destructive_slot(rec.a1);
		if (slot == 0)
			continue;
		destructive++;
		id = slot == 2 ? rec.a2 : rec.a3;
		switch ((int32_t) id) {
		case KEY_SPEC_SESSION_KEYRING:
			if (!own_session)
				BUG("keyctl: a destructive cmd named the login's session keyring");
			session_kept++;
			break;
		case KEY_SPEC_REQUESTOR_KEYRING:
		case KEY_SPEC_BPF_KEYRING:
		case KEY_SPEC_DM_VERITY_KEYRING:
		case KEY_SPEC_FS_VERITY_KEYRING:
			BUG("keyctl: a destructive cmd named a keyring shared outside the run");
			break;
		case KEY_SPEC_USER_KEYRING:
		case KEY_SPEC_USER_SESSION_KEYRING:
			if (!lane)
				BUG("keyctl: a destructive cmd named the uid's user keyrings");
			user_kept++;
			break;
		default:
			break;
		}
	}
	fake_lane_active = false;
	fake_get_objhead = NULL;
	if (destructive < 1000)
		BUG("keyctl: too few destructive cmds drawn to judge");
	if (lane && user_kept == 0)
		BUG("keyctl: a lane child's destructive cmds never named its own user keyrings");
	if (own_session && session_kept == 0)
		BUG("keyctl: no destructive cmd named the process's own session keyring");
	if (user_elsewhere == 0)
		BUG("keyctl: LINK stopped drawing the user keyring");
}

/* The keys the KEYCTL_DESCRIBE stand-in knows, by serial: their
 * "type;uid;gid;perm;description", or NULL for one the child may not
 * view.  The GET_KEYRING_ID stand-in names SESSION_SERIAL the session
 * keyring.  The kernel has no other key. */
#define SESSION_SERIAL	0x1008

static const struct {
	int32_t serial;
	const char *info;
} described[] = {
	{ 0x1001, "keyring;1000;1000;3f3f0000;_uid.1000" },
	{ 0x1002, "keyring;1000;1000;3f3f0000;_uid_ses.1000" },
	{ 0x1003, "keyring;1000;1000;3f010000;_persistent.1000" },
	{ 0x1004, "keyring;1000;1000;3f3f0000;trinity_ring" },
	{ 0x1005, "user;1000;1000;3f010000;_uid.1000" },
	{ 0x1006, NULL },
	{ 0x1007, "keyring;1000;1000;3f3f0000;_uid.1000 and a description "
		  "longer than any buffer the vet holds it in, which the kernel "
		  "copies nowhere then" },
	{ SESSION_SERIAL, "keyring;1000;1000;3f1b0000;_ses" },
};

static bool answer_describe(long number, const unsigned long a[6], long *ret)
{
	unsigned int i;

	if (number != __NR_keyctl)
		return false;
	if (a[0] == KEYCTL_GET_KEYRING_ID &&
	    (int32_t) a[1] == KEY_SPEC_SESSION_KEYRING && a[2] == 0) {
		*ret = SESSION_SERIAL;
		return true;
	}
	if (a[0] != KEYCTL_DESCRIBE)
		return false;
	*ret = -ENOKEY;
	for (i = 0; i < ARRAY_SIZE(described); i++) {
		size_t len;

		if (described[i].serial != (int32_t) a[1])
			continue;
		if (described[i].info == NULL) {
			*ret = -EACCES;
			break;
		}
		len = strlen(described[i].info) + 1;
		if (a[2] != 0 && a[3] >= len)
			memcpy((void *) a[2], described[i].info, len);
		*ret = (long) len;
		break;
	}
	return true;
}

#define USER_RING	((unsigned long) KEY_SPEC_USER_KEYRING)
#define THREAD_RING	((unsigned long) KEY_SPEC_THREAD_KEYRING)

/* A rewrite after the sanitiser (chain substitution, a RedQueen pin) can
 * put a shared keyring back in a destructive slot, or turn the cmd into
 * one that changes a keyring a slot already names.  validate_arg_coupling()
 * refuses either, reading the cmd as the kernel's int and the id as its
 * key_serial_t, and passes the slots that change nothing. */
static void rewrites_kept_off_shared_keyrings(void)
{
	static const struct {
		const char *name;
		unsigned long cmd, a2, a3, a4;
		bool lane, refused;
	} cases[] = {
		{ "REVOKE(user)", KEYCTL_REVOKE, USER_RING, 0, 0, false, true },
		{ "REVOKE(user), high bits", KEYCTL_REVOKE, 0x1fffffffcUL,
		  0, 0, false, true },
		{ "REVOKE(user), cmd high bits", (1UL << 32) | KEYCTL_REVOKE,
		  USER_RING, 0, 0, false, true },
		{ "REVOKE(session)", KEYCTL_REVOKE,
		  (unsigned long) KEY_SPEC_SESSION_KEYRING, 0, 0, false, true },
		{ "REVOKE(thread)", KEYCTL_REVOKE, THREAD_RING, 0, 0, false, false },
		{ "CLEAR(user session)", KEYCTL_CLEAR,
		  (unsigned long) KEY_SPEC_USER_SESSION_KEYRING, 0, 0, false, true },
		{ "INVALIDATE(requestor)", KEYCTL_INVALIDATE,
		  (unsigned long) KEY_SPEC_REQUESTOR_KEYRING, 0, 0, false, true },
		{ "SET_TIMEOUT(bpf)", KEYCTL_SET_TIMEOUT,
		  (unsigned long) KEY_SPEC_BPF_KEYRING, 60, 0, false, true },
		{ "SETPERM(dm-verity)", KEYCTL_SETPERM,
		  (unsigned long) KEY_SPEC_DM_VERITY_KEYRING, 0, 0, false, true },
		{ "RESTRICT_KEYRING(fs-verity)", KEYCTL_RESTRICT_KEYRING,
		  (unsigned long) KEY_SPEC_FS_VERITY_KEYRING, 0, 0, false, true },
		{ "UNLINK(user from thread)", KEYCTL_UNLINK, USER_RING,
		  THREAD_RING, 0, false, false },
		{ "UNLINK(from user)", KEYCTL_UNLINK, THREAD_RING, USER_RING,
		  0, false, true },
		{ "MOVE(from user)", KEYCTL_MOVE, THREAD_RING, USER_RING,
		  THREAD_RING, false, true },
		{ "MOVE(to user)", KEYCTL_MOVE, THREAD_RING, THREAD_RING,
		  USER_RING, false, false },
		{ "LINK(into user)", KEYCTL_LINK, THREAD_RING, USER_RING, 0,
		  false, false },
		{ "LINK(user into thread)", KEYCTL_LINK, USER_RING, THREAD_RING,
		  0, false, true },
		{ "LINK(requestor into thread)", KEYCTL_LINK,
		  (unsigned long) KEY_SPEC_REQUESTOR_KEYRING, THREAD_RING, 0,
		  false, true },
		{ "lane LINK(user into thread)", KEYCTL_LINK, USER_RING,
		  THREAD_RING, 0, true, false },
		{ "DESCRIBE(user)", KEYCTL_DESCRIBE, USER_RING, 0, 0, false, false },
		{ "lane REVOKE(user)", KEYCTL_REVOKE, USER_RING, 0, 0, true, false },
		{ "lane CLEAR(user session)", KEYCTL_CLEAR,
		  (unsigned long) KEY_SPEC_USER_SESSION_KEYRING, 0, 0, true, false },
		{ "lane REVOKE(requestor)", KEYCTL_REVOKE,
		  (unsigned long) KEY_SPEC_REQUESTOR_KEYRING, 0, 0, true, true },
	};
	unsigned int i;

	/* A serial the sanitiser draws, which the vet asks the kernel about,
	 * names no key here. */
	fake_get_objhead = fake_no_objhead;
	fake_syscall = answer_describe;
	for (i = 0; i < 2000; i++) {
		struct syscallrecord rec;

		memset(&rec, 0, sizeof(rec));
		syscall_keyctl.sanitise(&rec);
		if (validate_arg_coupling(&rec, &syscall_keyctl) != 0)
			BUG("keyctl: a call the sanitiser drew was refused");
	}
	fake_syscall = NULL;
	fake_get_objhead = NULL;

	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		struct syscallrecord rec;

		memset(&rec, 0, sizeof(rec));
		rec.a1 = cases[i].cmd;
		rec.a2 = cases[i].a2;
		rec.a3 = cases[i].a3;
		rec.a4 = cases[i].a4;
		fake_lane_active = cases[i].lane;
		if ((validate_arg_coupling(&rec, &syscall_keyctl) != 0) !=
		    cases[i].refused) {
			fprintf(stderr, "keyctl: %s\n", cases[i].name);
			BUG(cases[i].refused ?
			    "keyctl: a rewrite onto a shared keyring was passed" :
			    "keyctl: a rewrite that changes no shared keyring was refused");
		}
	}
	fake_lane_active = false;
}

/* A shared keyring's own serial is refused in a destructive slot, as its
 * KEY_SPEC_* id is: the vet asks the kernel what a serial names.  The
 * per-uid keyrings go by the names the kernel gives them, whoever owns
 * them, in the lane too, and the session keyring by its serial while it
 * is the login's.  A key that is no keyring, a keyring of another name,
 * one the child may not view or whose description outruns the vet's
 * buffer, and one the kernel does not have pass, as does any serial in a
 * slot that changes nothing. */
static void shared_keyring_serials_refused(bool own_session)
{
	static const struct {
		const char *name;
		unsigned long cmd, a2, a3;
		bool lane, refused;
	} cases[] = {
		{ "REVOKE(user)", KEYCTL_REVOKE, 0x1001, 0, false, true },
		{ "REVOKE(user), high bits", KEYCTL_REVOKE, (1UL << 32) | 0x1001,
		  0, false, true },
		{ "CLEAR(user session)", KEYCTL_CLEAR, 0x1002, 0, false, true },
		{ "INVALIDATE(persistent)", KEYCTL_INVALIDATE, 0x1003, 0,
		  false, true },
		{ "SET_TIMEOUT(user)", KEYCTL_SET_TIMEOUT, 0x1001, 60, false, true },
		{ "SETPERM(persistent)", KEYCTL_SETPERM, 0x1003, 0, false, true },
		{ "RESTRICT_KEYRING(user session)", KEYCTL_RESTRICT_KEYRING,
		  0x1002, 0, false, true },
		{ "UNLINK(from user)", KEYCTL_UNLINK, 0x1004, 0x1001, false, true },
		{ "MOVE(from persistent)", KEYCTL_MOVE, 0x1004, 0x1003, false, true },
		{ "lane REVOKE(user)", KEYCTL_REVOKE, 0x1001, 0, true, true },
		{ "lane CLEAR(user session)", KEYCTL_CLEAR, 0x1002, 0, true, true },
		{ "REVOKE(a keyring of trinity's)", KEYCTL_REVOKE, 0x1004, 0,
		  false, false },
		{ "REVOKE(a key named for the user keyring)", KEYCTL_REVOKE,
		  0x1005, 0, false, false },
		{ "REVOKE(unviewable)", KEYCTL_REVOKE, 0x1006, 0, false, false },
		{ "REVOKE(long description)", KEYCTL_REVOKE, 0x1007, 0,
		  false, false },
		{ "REVOKE(no such key)", KEYCTL_REVOKE, 0x2000, 0, false, false },
		{ "UNLINK(user from a keyring of trinity's)", KEYCTL_UNLINK,
		  0x1001, 0x1004, false, false },
		{ "LINK(into user)", KEYCTL_LINK, 0x1004, 0x1001, false, false },
		{ "LINK(user into a keyring of trinity's)", KEYCTL_LINK, 0x1001,
		  0x1004, false, true },
		{ "DESCRIBE(user)", KEYCTL_DESCRIBE, 0x1001, 0, false, false },
	};
	struct syscallrecord rec;
	unsigned int i;

	fake_syscall = answer_describe;
	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		memset(&rec, 0, sizeof(rec));
		rec.a1 = cases[i].cmd;
		rec.a2 = cases[i].a2;
		rec.a3 = cases[i].a3;
		fake_lane_active = cases[i].lane;
		if ((validate_arg_coupling(&rec, &syscall_keyctl) != 0) !=
		    cases[i].refused) {
			fprintf(stderr, "keyctl: %s\n", cases[i].name);
			BUG(cases[i].refused ?
			    "keyctl: a destructive cmd on a shared keyring's serial was passed" :
			    "keyctl: a cmd on a serial that names no shared keyring was refused");
		}
	}
	fake_lane_active = false;

	memset(&rec, 0, sizeof(rec));
	rec.a1 = KEYCTL_REVOKE;
	rec.a2 = SESSION_SERIAL;
	if ((validate_arg_coupling(&rec, &syscall_keyctl) != 0) == own_session)
		BUG(own_session ?
		    "keyctl: a REVOKE of the process's own session keyring by serial was refused" :
		    "keyctl: a REVOKE of the login's session keyring by serial was passed");
	fake_syscall = NULL;
}

extern struct object *(*fake_publish_resource)(enum objecttype type,
					       unsigned long id,
					       const struct resource_meta *meta);	/* landlock_test.c */

static unsigned int serials_pooled;

static struct object *count_serial(enum objecttype type, unsigned long id,
				   const struct resource_meta *meta)
{
	(void) id;
	(void) meta;
	if (type == OBJ_KEY_SERIAL)
		serials_pooled++;
	return NULL;
}

/* A key SEARCH finds in a keyring processes outside the run hold is
 * theirs, so it stays out of the pool every cmd draws from, revoking
 * ones included: the keyring searched is judged by its KEY_SPEC_* id or
 * by its serial, as the vet judges a destructive cmd's, the session
 * keyring by either until the process has one of its own.  A keyring of
 * the child's, or the user keyring in the userns-admin lane, yields a
 * key the pool may hold. */
static void search_hits_pooled_off_shared_keyrings(bool own_session)
{
	static const struct {
		const char *name;
		unsigned long id;
		bool lane, pooled;
	} cases[] = {
		{ "thread", THREAD_RING, false, true },
		{ "user", USER_RING, false, false },
		{ "user session", (unsigned long) KEY_SPEC_USER_SESSION_KEYRING,
		  false, false },
		{ "requestor", (unsigned long) KEY_SPEC_REQUESTOR_KEYRING,
		  false, false },
		{ "bpf", (unsigned long) KEY_SPEC_BPF_KEYRING, false, false },
		{ "user by serial", 0x1001, false, false },
		{ "persistent by serial", 0x1003, false, false },
		{ "a keyring of trinity's", 0x1004, false, true },
		{ "lane user", USER_RING, true, true },
		{ "lane user by serial", 0x1001, true, false },
	};
	const unsigned long sessions[] = {
		(unsigned long) KEY_SPEC_SESSION_KEYRING, SESSION_SERIAL,
	};
	struct syscallrecord rec;
	unsigned int i;

	fake_syscall = answer_describe;
	fake_publish_resource = count_serial;
	for (i = 0; i < ARRAY_SIZE(cases) + ARRAY_SIZE(sessions); i++) {
		bool session = i >= ARRAY_SIZE(cases);
		unsigned long id = session ? sessions[i - ARRAY_SIZE(cases)] :
					     cases[i].id;
		bool pooled = session ? own_session : cases[i].pooled;

		memset(&rec, 0, sizeof(rec));
		rec.a1 = rec.arg_shadow[0] = KEYCTL_SEARCH;
		rec.a2 = rec.arg_shadow[1] = id;
		rec.arg_snapshot_mask = syscall_keyctl.arg_snapshot_mask;
		rec.retval = 0x3001;
		fake_lane_active = !session && cases[i].lane;
		serials_pooled = 0;
		syscall_keyctl.post(&rec);
		if ((serials_pooled != 0) != pooled) {
			fprintf(stderr, "keyctl: SEARCH(%s)\n",
				session ? "session" : cases[i].name);
			BUG(pooled ?
			    "keyctl: a key SEARCH found in a keyring of the child's was not pooled" :
			    "keyctl: a key SEARCH found in a shared keyring was pooled");
		}
	}
	fake_lane_active = false;

	/* The keyring searched is the one the kernel was handed, whatever a
	 * sibling has left in the slot since. */
	memset(&rec, 0, sizeof(rec));
	rec.a1 = rec.arg_shadow[0] = KEYCTL_SEARCH;
	rec.arg_shadow[1] = USER_RING;
	rec.a2 = THREAD_RING;
	rec.arg_snapshot_mask = syscall_keyctl.arg_snapshot_mask;
	rec.retval = 0x3001;
	serials_pooled = 0;
	stomps_expected = true;
	syscall_keyctl.post(&rec);
	stomps_expected = false;
	if (serials_pooled != 0)
		BUG("keyctl: a key SEARCH found was judged by the keyring a sibling left in the slot");
	fake_publish_resource = NULL;
	fake_syscall = NULL;
}

extern const char *fake_name_pool_name;	/* fake_objects.c */
extern bool fake_snapshot_str_copies;	/* arg_coupling_test.c */

/* The names the kernel gives the per-uid keyrings, of one uid. */
static const char *const per_uid_names[] = {
	"_uid.1000", "_uid_ses.1000", "_persistent.1000",
};

/* find_keyring_by_name() hands a join any keyring of the name whose owner
 * may search it, the user and user-session keyrings among them, so no
 * join names a per-uid keyring: not one the sanitiser draws from the name
 * pool, which still hands it other names, and not one a rewrite leaves,
 * read where the kernel reads it. */
static void joins_skip_per_uid_keyrings(void)
{
	static const char trinity_name[] = "trinity_pooled";
	unsigned int i, k, pooled;
	struct syscallrecord rec;

	fake_get_objhead = fake_no_objhead;
	for (k = 0; k <= ARRAY_SIZE(per_uid_names); k++) {
		fake_name_pool_name = k < ARRAY_SIZE(per_uid_names) ?
				      per_uid_names[k] : trinity_name;
		for (i = 0, pooled = 0; i < 20000; i++) {
			const char *name;

			memset(&rec, 0, sizeof(rec));
			syscall_keyctl.sanitise(&rec);
			if (rec.a1 != KEYCTL_JOIN_SESSION_KEYRING || rec.a2 == 0)
				continue;
			name = (const char *) rec.a2;
			if (strncmp(name, "_uid", 4) == 0 ||
			    strncmp(name, "_persistent", 11) == 0)
				BUG("keyctl: a join drew the name of a per-uid keyring");
			pooled += strcmp(name, trinity_name) == 0;
		}
		if (fake_name_pool_name == trinity_name && pooled == 0)
			BUG("keyctl: no join drew a name from the pool");
	}
	fake_name_pool_name = NULL;
	fake_get_objhead = NULL;

	fake_snapshot_str_copies = true;
	for (k = 0; k < ARRAY_SIZE(per_uid_names); k++) {
		memset(&rec, 0, sizeof(rec));
		rec.a1 = KEYCTL_JOIN_SESSION_KEYRING;
		rec.a2 = (unsigned long) per_uid_names[k];
		if (validate_arg_coupling(&rec, &syscall_keyctl) == 0)
			BUG("keyctl: a join by the name of a per-uid keyring was passed");
	}
	memset(&rec, 0, sizeof(rec));
	rec.a1 = KEYCTL_JOIN_SESSION_KEYRING;
	rec.a2 = (unsigned long) trinity_name;
	if (validate_arg_coupling(&rec, &syscall_keyctl) != 0)
		BUG("keyctl: a join by a name of trinity's was refused");
	rec.a2 = 0;
	if (validate_arg_coupling(&rec, &syscall_keyctl) != 0)
		BUG("keyctl: an anonymous join was refused");
#ifdef __x86_64__
	{
		/* A compat call's kernel reads the name at the low 32 bits
		 * of the slot. */
		char *low = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
				 MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);

		if (low == MAP_FAILED)
			BUG("keyctl: no low page for a compat join's name");
		strcpy(low, per_uid_names[0]);
		memset(&rec, 0, sizeof(rec));
		rec.do32bit = true;
		rec.a1 = KEYCTL_JOIN_SESSION_KEYRING;
		rec.a2 = (1UL << 32) | (unsigned long) low;
		if (validate_arg_coupling(&rec, &syscall_keyctl) == 0)
			BUG("keyctl: a compat join by the name of a per-uid keyring was passed");
		munmap(low, 4096);
	}
#endif
	fake_snapshot_str_copies = false;
	memset(&rec, 0, sizeof(rec));
	rec.a1 = KEYCTL_JOIN_SESSION_KEYRING;
	rec.a2 = (unsigned long) per_uid_names[0];
	if (validate_arg_coupling(&rec, &syscall_keyctl) != 0)
		BUG("keyctl: a join whose name cannot be read was refused");
}

/* What the join stand-in answers, a serial or -errno, and what it was
 * asked. */
static long join_answer;
static unsigned int joins;
static unsigned long join_name;

static bool answer_join(long number, const unsigned long a[6], long *ret)
{
	if (number != __NR_keyctl || a[0] != KEYCTL_JOIN_SESSION_KEYRING)
		return false;
	joins++;
	join_name = a[1];
	*ret = join_answer;
	return true;
}

/* join_own_session_keyring() asks for an anonymous session keyring.  One
 * that fails leaves the process the login's, which a destructive cmd
 * still may not name; one that goes through gives it its own, which a
 * destructive cmd then may name. */
static void session_keyring_named_once_own(void)
{
	struct syscallrecord rec;

	memset(&rec, 0, sizeof(rec));
	rec.a1 = KEYCTL_REVOKE;
	rec.a2 = (unsigned long) KEY_SPEC_SESSION_KEYRING;

	fake_syscall = answer_join;
	join_answer = -EDQUOT;
	join_own_session_keyring();
	fake_syscall = NULL;
	if (joins != 1 || join_name != 0)
		BUG("keyctl: the join asked for no anonymous session keyring");
	destructive_slots_skip_shared_keyrings(false, false);
	if (validate_arg_coupling(&rec, &syscall_keyctl) == 0)
		BUG("keyctl: a REVOKE of the login's session keyring was passed");

	fake_syscall = answer_join;
	join_answer = 0x1234567;
	join_own_session_keyring();
	fake_syscall = NULL;
	if (joins != 2)
		BUG("keyctl: the second join was not asked for");
	destructive_slots_skip_shared_keyrings(false, true);
	if (validate_arg_coupling(&rec, &syscall_keyctl) != 0)
		BUG("keyctl: a REVOKE of the process's own session keyring was refused");
}

/* The serial and timeout of the KEYCTL_SET_TIMEOUT the stand-in caught. */
static unsigned int timeouts;
static unsigned long timeout_serial;

static bool catch_set_timeout(long number, const unsigned long a[6],
			      long *ret)
{
	if (number != __NR_keyctl || a[0] != KEYCTL_SET_TIMEOUT)
		return false;
	timeouts++;
	timeout_serial = a[1];
	*ret = 0;
	return true;
}

/* A key add_key links into the user or user-session keyring outlives the
 * child, so the post handler arms an expiry on it.  It reads the ring id
 * the kernel was handed, as the kernel does, a key_serial_t: a pinned
 * 0xfffffffc names the user keyring, and so does a slot a sibling
 * rewrote after the call to name the thread keyring. */
static void add_key_expires_keys_on_user_keyrings(void)
{
	static const struct {
		const char *name;
		unsigned long kernel_ring, live_ring;
		bool expires;
	} cases[] = {
		{ "user", USER_RING, USER_RING, true },
		{ "user, 32 bits", 0xfffffffcUL, 0xfffffffcUL, true },
		{ "user session",
		  (unsigned long) KEY_SPEC_USER_SESSION_KEYRING,
		  (unsigned long) KEY_SPEC_USER_SESSION_KEYRING, true },
		{ "user, rewritten after the call", USER_RING, THREAD_RING, true },
		{ "thread", THREAD_RING, THREAD_RING, false },
		{ "session", (unsigned long) KEY_SPEC_SESSION_KEYRING,
		  (unsigned long) KEY_SPEC_SESSION_KEYRING, false },
	};
	const int serial = 0x2468;
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		struct syscallrecord rec;

		memset(&rec, 0, sizeof(rec));
		rec.a5 = cases[i].live_ring;
		rec.arg_shadow[4] = cases[i].kernel_ring;
		rec.arg_snapshot_mask = syscall_add_key.arg_snapshot_mask;
		rec.retval = (unsigned long) serial;
		timeouts = 0;
		timeout_serial = 0;
		fake_syscall = catch_set_timeout;
		stomps_expected = cases[i].live_ring != cases[i].kernel_ring;
		syscall_add_key.post(&rec);
		stomps_expected = false;
		fake_syscall = NULL;
		if ((timeouts == 1 && timeout_serial == (unsigned long) serial) !=
		    cases[i].expires) {
			fprintf(stderr, "add_key: %s\n", cases[i].name);
			BUG(cases[i].expires ?
			    "add_key: a key linked into a user keyring got no expiry" :
			    "add_key: a key on a keyring that dies with the child got an expiry");
		}
	}
}

void keyctl_self_check(void);
void keyctl_self_check(void)
{
	static struct childdata compat;
	unsigned int i, watches = 0, removes = 0, iovs;

	/* No key serial or watch queue pool: the sanitiser draws without
	 * them. */
	fake_get_objhead = fake_no_objhead;
	for (i = 0; i < 10000; i++) {
		struct syscallrecord rec;
		int id;

		memset(&rec, 0, sizeof(rec));
		syscall_keyctl.sanitise(&rec);
		if (rec.a1 != KEYCTL_WATCH_KEY)
			continue;
		id = (int) rec.a4;
		if (id < -1 || id > 0xff)
			BUG("keyctl: a WATCH_KEY call carried a watch id the kernel refuses");
		watches++;
		if (id == -1)
			removes++;
	}
	if (watches == 0 || removes == 0)
		BUG("keyctl: no WATCH_KEY call removed a watch");

	/* A sanitiser builds the call in this_child()'s record, whose
	 * being compat sends its buffers to the low pool. */
	fake_this_child = &compat;
	for (i = 0, iovs = 0; i < 10000 && iovs < 64; i++) {
		struct syscallrecord *crec = &compat.syscall;
		unsigned long n;

		memset(crec, 0, sizeof(*crec));
		crec->do32bit = true;
		crec->nr = NR_KEYCTL_32;
		syscall_keyctl.sanitise(crec);
		if (crec->a1 != KEYCTL_INSTANTIATE_IOV || crec->a3 == 0)
			continue;
		iovs++;
		for (n = 0; n < crec->a4; n++) {
			if (iovec_entry_base((void *) crec->a3, n, true) == 0 ||
			    iovec_entry_len((void *) crec->a3, n, true) == 0)
				BUG("keyctl: a compat INSTANTIATE_IOV entry read as no payload");
		}
	}
	fake_this_child = NULL;
	fake_get_objhead = NULL;
	if (iovs == 0)
		BUG("keyctl: no compat INSTANTIATE_IOV call was built");

	destructive_slots_skip_shared_keyrings(false, false);
	destructive_slots_skip_shared_keyrings(true, false);
	rewrites_kept_off_shared_keyrings();
	shared_keyring_serials_refused(false);
	search_hits_pooled_off_shared_keyrings(false);
	joins_skip_per_uid_keyrings();
	add_key_expires_keys_on_user_keyrings();
	/* Last: the process keeps the session keyring it joins. */
	session_keyring_named_once_own();
	shared_keyring_serials_refused(true);
	search_hits_pooled_off_shared_keyrings(true);
}
