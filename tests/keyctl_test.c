/*
 * Self-check for keyctl's sanitiser (syscalls/keyctl/keyctl.c): a
 * KEYCTL_WATCH_KEY call carries a watch id keyctl_watch_key() takes, -1 to
 * remove a watch or 0..0xff to add one, which the kernel checks before it
 * looks the key up; a compat KEYCTL_INSTANTIATE_IOV call carries the
 * 8-byte struct compat_iovec its kernel reads; and a cmd that changes the
 * keyring a slot names for every holder of it never names one that
 * processes outside the run hold, the session keyring included until
 * join_own_session_keyring() has given the process one of its own.
 * add_key's post handler arms an expiry on a key it linked into a user
 * keyring, which it reads off the ring id the kernel was handed.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>

#include "arg_coupling.h"	/* validate_arg_coupling */
#include "child.h"		/* struct childdata */
#include "debug.h"		/* BUG */
#include "fake_objects.h"	/* fake_get_objhead, fake_no_objhead */
#include "kernel/keyctl.h"	/* KEYCTL_*, KEY_SPEC_* */
#include "objects.h"		/* struct objhead */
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
 * act on, the keyring UNLINK and MOVE take a link from.  0 for a cmd
 * that changes no keyring it names. */
static unsigned int destructive_slot(unsigned long cmd)
{
	switch (cmd) {
	case KEYCTL_REVOKE:
	case KEYCTL_CLEAR:
	case KEYCTL_INVALIDATE:
	case KEYCTL_SET_TIMEOUT:
	case KEYCTL_SETPERM:
	case KEYCTL_RESTRICT_KEYRING:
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
		slot = destructive_slot(rec.a1);
		if (slot == 0) {
			if (rec.a1 == KEYCTL_LINK &&
			    (int32_t) rec.a3 == KEY_SPEC_USER_KEYRING)
				user_elsewhere++;
			continue;
		}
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
		{ "DESCRIBE(user)", KEYCTL_DESCRIBE, USER_RING, 0, 0, false, false },
		{ "lane REVOKE(user)", KEYCTL_REVOKE, USER_RING, 0, 0, true, false },
		{ "lane CLEAR(user session)", KEYCTL_CLEAR,
		  (unsigned long) KEY_SPEC_USER_SESSION_KEYRING, 0, 0, true, false },
		{ "lane REVOKE(requestor)", KEYCTL_REVOKE,
		  (unsigned long) KEY_SPEC_REQUESTOR_KEYRING, 0, 0, true, true },
	};
	unsigned int i;

	fake_get_objhead = fake_no_objhead;
	for (i = 0; i < 2000; i++) {
		struct syscallrecord rec;

		memset(&rec, 0, sizeof(rec));
		syscall_keyctl.sanitise(&rec);
		if (validate_arg_coupling(&rec, &syscall_keyctl) != 0)
			BUG("keyctl: a call the sanitiser drew was refused");
	}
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
	add_key_expires_keys_on_user_keyrings();
	/* Last: the process keeps the session keyring it joins. */
	session_keyring_named_once_own();
}
