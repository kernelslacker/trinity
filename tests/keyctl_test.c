/*
 * Self-check for keyctl's sanitiser (syscalls/keyctl/keyctl.c): a
 * KEYCTL_WATCH_KEY call carries a watch id keyctl_watch_key() takes, -1 to
 * remove a watch or 0..0xff to add one, which the kernel checks before it
 * looks the key up; a compat KEYCTL_INSTANTIATE_IOV call carries the
 * 8-byte struct compat_iovec its kernel reads; and a cmd that changes the
 * keyring a slot names for every holder of it never names one that
 * processes outside the run hold.
 */

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "child.h"		/* struct childdata */
#include "debug.h"		/* BUG */
#include "fake_objects.h"	/* fake_get_objhead, fake_no_objhead */
#include "kernel/keyctl.h"	/* KEYCTL_*, KEY_SPEC_* */
#include "objects.h"		/* struct objhead */
#include "sanitise.h"		/* iovec_entry_base, iovec_entry_len */
#include "syscall.h"		/* struct syscallrecord */
#include "syscalls/syscalls.h"	/* syscall_keyctl */

extern struct childdata *fake_this_child;	/* fake_shm.c */
extern bool fake_lane_active;	/* lane_socket_test.c */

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
 * whose user namespace has its own.  The other slots keep drawing the
 * user keyring. */
static void destructive_slots_skip_shared_keyrings(bool lane)
{
	unsigned int i, destructive = 0, user_kept = 0, user_elsewhere = 0;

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
	if (user_elsewhere == 0)
		BUG("keyctl: LINK stopped drawing the user keyring");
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

	destructive_slots_skip_shared_keyrings(false);
	destructive_slots_skip_shared_keyrings(true);
}
