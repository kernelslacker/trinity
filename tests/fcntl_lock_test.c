/*
 * Self-check for the lock requests fcntl's sanitiser builds for the SET
 * cmds it draws.  A native call's struct flock carries its five fields
 * and nothing else, its padding zero instead of the pool's leftovers; a
 * compat call's is the struct its kernel reads, in the low pool: struct
 * compat_flock, with 32-bit l_start and l_len, for F_SETLK and F_SETLKW,
 * and the packed struct compat_flock64 for the F_OFD_ cmds, whose l_start
 * and l_len sit at other offsets than the native struct's.  Also checks
 * every cmd the sanitiser has an arm for is drawn by the picker tiers, so
 * no arm is reachable only on a 2^-32 draw, that F_DUPFD_QUERY's argument
 * is an fd, and that the delegation cmds get a struct delegation the
 * kernel takes, with a zero return published.
 */

#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <fcntl.h>

#include "arch.h"		/* ARCH_IS_BIARCH */
#include "child.h"
#include "debug.h"		/* BUG */
#include "sanitise.h"		/* WRITABLE_POOL_BYTES, get_writable_address */
#include "syscall.h"		/* struct syscallrecord */
#include "syscalls/syscalls.h"	/* syscall_fcntl */
#include "utils-macros.h"	/* ARRAY_SIZE */

#include "kernel/compat.h"
#include "kernel/fcntl.h"

extern struct childdata *fake_this_child;	/* fake_shm.c */
extern bool fake_pid_draws;			/* dup_pool_test.c */
extern int fake_random_fd;			/* fake_stubs.c */

/* The cmds are drawn at random: about one call in 50 is a classic SET-side
 * lock cmd, and as many again an F_OFD_ one. */
#define ROUNDS		20000
#define MIN_REQUESTS	100
#define POISON		0xa5

/* Mirror of the cmds sanitise_fcntl() has an arm for: every one must be
 * drawn by the picker tiers (common or rare).  Update both when adding an
 * arm. */
static const unsigned long armed_cmds[] = {
	F_GETFD, F_SETFD, F_DUPFD, F_GETFL, F_SETFL,
	F_SETLEASE, F_GETLEASE,
	F_GETOWN_EX, F_SETOWN_EX,
	F_OFD_GETLK, F_OFD_SETLK, F_OFD_SETLKW,
	F_NOTIFY,
	F_ADD_SEALS, F_GET_SEALS,
	F_SETSIG, F_GETSIG,
	F_SETPIPE_SZ,
	F_GETLK, F_SETLK, F_SETLKW,
#if F_GETLK64 != F_GETLK
	F_GETLK64, F_SETLK64, F_SETLKW64,
#endif
	F_DUPFD_CLOEXEC,
	F_GETOWN, F_SETOWN,
	F_GETOWNER_UIDS,
	F_GETPIPE_SZ,
	F_DUPFD_QUERY, F_CREATED_QUERY,
	F_GET_RW_HINT, F_SET_RW_HINT,
	F_GET_FILE_RW_HINT, F_SET_FILE_RW_HINT,
	F_GETDELEG, F_SETDELEG,
};

static struct childdata child;

/* What the sanitiser's draw allows in each field. */
static bool request_ok(int type, int whence, long long start, long long len,
		       int pid)
{
	return (type == F_RDLCK || type == F_WRLCK || type == F_UNLCK) &&
	       (whence == SEEK_SET || whence == SEEK_CUR || whence == SEEK_END) &&
	       start >= 0 && start <= (1LL << 30) &&
	       len >= 0 && len <= (64LL << 20) && pid == 0;
}

/* The struct flock with its five fields cleared is all zero: no byte is
 * left over for the kernel to copy in from the pool. */
static void check_native(const struct flock *fl)
{
	static const struct flock zero;
	struct flock rest = *fl;

	if (!request_ok(fl->l_type, fl->l_whence, fl->l_start, fl->l_len,
			fl->l_pid))
		BUG("fcntl: a native lock request is not one the sanitiser draws");

	rest.l_type = rest.l_whence = 0;
	rest.l_start = rest.l_len = 0;
	rest.l_pid = 0;
	if (memcmp(&rest, &zero, sizeof(rest)) != 0)
		BUG("fcntl: a native lock request carries bytes that are not its fields");
}

static void check_compat(const struct compat_flock64 *fl)
{
	if ((unsigned long) fl > UINT_MAX)
		BUG("fcntl: a compat lock request is out of its slot's reach");
	if (!request_ok(fl->l_type, fl->l_whence, fl->l_start, fl->l_len,
			fl->l_pid))
		BUG("fcntl: a compat F_OFD_ lock request is not one the sanitiser draws, as struct compat_flock64 holds it");
}

static void check_compat_flock(const struct compat_flock *fl)
{
	if ((unsigned long) fl > UINT_MAX)
		BUG("fcntl: a compat lock request is out of its slot's reach");
	if (!request_ok(fl->l_type, fl->l_whence, fl->l_start, fl->l_len,
			fl->l_pid))
		BUG("fcntl: a compat F_SETLK request is not one the sanitiser draws, as struct compat_flock holds it");
}

/*
 * ROUNDS sanitised fcntl calls, native or compat, over a pool of poison,
 * so a byte the sanitiser leaves alone shows.  Every SET-side lock request
 * among them is checked as the kernel reads it, and the classic and the
 * F_OFD_ requests are each counted on their own, since a compat call
 * builds them in different structs.
 */
static void lock_requests(bool compat)
{
	struct syscallrecord *rec = &child.syscall;
	unsigned int requests[2] = { 0 }, started[2] = { 0 }, sized[2] = { 0 };
	unsigned int i;

	fake_this_child = &child;
	rec->do32bit = compat;
	memset(get_writable_address(WRITABLE_POOL_BYTES), POISON,
	       WRITABLE_POOL_BYTES);

	for (i = 0; i < ROUNDS; i++) {
		bool ofd;

		memset(rec, 0, sizeof(*rec));
		rec->do32bit = compat;
		syscall_fcntl.sanitise(rec);

		ofd = rec->a2 == F_OFD_SETLK || rec->a2 == F_OFD_SETLKW;
		if (!ofd && rec->a2 != F_SETLK && rec->a2 != F_SETLKW)
			continue;
		if (rec->a3 == 0)
			BUG("fcntl: a SET-side lock cmd was given no request");

		if (compat && ofd) {
			const struct compat_flock64 *fl =
				(const struct compat_flock64 *) rec->a3;

			check_compat(fl);
			started[ofd] += fl->l_start != 0;
			sized[ofd] += fl->l_len != 0;
		} else if (compat) {
			const struct compat_flock *fl =
				(const struct compat_flock *) rec->a3;

			check_compat_flock(fl);
			started[ofd] += fl->l_start != 0;
			sized[ofd] += fl->l_len != 0;
		} else {
			const struct flock *fl = (const struct flock *) rec->a3;

			check_native(fl);
			started[ofd] += fl->l_start != 0;
			sized[ofd] += fl->l_len != 0;
		}
		requests[ofd]++;
	}

	for (i = 0; i < 2; i++) {
		if (requests[i] < MIN_REQUESTS)
			BUG("fcntl: too few lock requests were built to judge");
		if (started[i] == 0 || sized[i] == 0)
			BUG("fcntl: a drawn l_start or l_len never reached the request");
	}
	fake_this_child = NULL;
}

/*
 * F_GETDELEG and F_SETDELEG hand the kernel a struct delegation, built over
 * the pool's poison: fcntl_getdeleg() and fcntl_setdeleg() (fs/locks.c)
 * refuse one whose d_flags or __pad is not zero, d_type is a lock type,
 * and each type turns up.  Both return 0 on success, which the sanitiser
 * publishes.  A compat call's struct is in the low pool.
 */
static void delegation_requests(bool compat)
{
	struct syscallrecord *rec = &child.syscall;
	unsigned int i, gets = 0, sets = 0, types = 0;

	fake_this_child = &child;
	rec->do32bit = compat;
	memset(get_writable_address(WRITABLE_POOL_BYTES), POISON,
	       WRITABLE_POOL_BYTES);

	for (i = 0; i < ROUNDS; i++) {
		const struct delegation *deleg;

		memset(rec, 0, sizeof(*rec));
		rec->do32bit = compat;
		syscall_fcntl.sanitise(rec);
		if (rec->a2 != F_GETDELEG && rec->a2 != F_SETDELEG)
			continue;
		deleg = (const struct delegation *) rec->a3;
		if (deleg == NULL)
			BUG("fcntl: a delegation cmd was given no struct delegation");
		if (compat && (unsigned long) deleg > UINT_MAX)
			BUG("fcntl: a compat delegation request is out of its slot's reach");
		if (deleg->d_flags != 0 || deleg->__pad != 0)
			BUG("fcntl: a delegation request carries flags or padding the kernel refuses");
		switch (deleg->d_type) {
		case F_RDLCK:
			types |= 1;
			break;
		case F_WRLCK:
			types |= 2;
			break;
		case F_UNLCK:
			types |= 4;
			break;
		default:
			BUG("fcntl: a delegation request's d_type is no lock type");
		}
		if (rec->rettype != RET_ZERO_SUCCESS)
			BUG("fcntl: a delegation cmd's zero return was not published");
		if (rec->a2 == F_GETDELEG)
			gets++;
		else
			sets++;
	}
	if (gets == 0 || sets == 0 || types != 7)
		BUG("fcntl: F_GETDELEG or F_SETDELEG, or a d_type, was never drawn");
	fake_this_child = NULL;
}

/*
 * ROUNDS sanitised calls, recording every cmd the picker draws.  Each tier
 * member comes up about 1 in 100 (rare) or 12 in 100 (common), so 20000
 * rounds leave no tier member undrawn short of a picker bug.
 */
static void cmd_coverage(void)
{
	struct syscallrecord *rec = &child.syscall;
	bool seen[ARRAY_SIZE(armed_cmds)];
	unsigned int i, j;

	memset(seen, 0, sizeof(seen));
	fake_this_child = &child;

	for (i = 0; i < ROUNDS; i++) {
		memset(rec, 0, sizeof(*rec));
		syscall_fcntl.sanitise(rec);
		for (j = 0; j < ARRAY_SIZE(armed_cmds); j++) {
			if (rec->a2 == armed_cmds[j]) {
				seen[j] = true;
				break;
			}
		}
	}
	fake_this_child = NULL;

	for (j = 0; j < ARRAY_SIZE(armed_cmds); j++) {
		if (!seen[j]) {
			char msg[80];

			snprintf(msg, sizeof(msg),
				 "fcntl: cmd %lu with a sanitiser arm was never drawn",
				 armed_cmds[j]);
			BUG(msg);
		}
	}
}

/*
 * F_DUPFD_QUERY's argument is an fd the kernel compares with the call's
 * own: the sanitiser hands it the call's fd, so the query can answer 1,
 * or a pool fd, and both turn up.  The two are told apart by number.
 */
static void dupfd_query_gets_an_fd(void)
{
	const unsigned long call_fd = 5, pool_fd = 4;
	struct syscallrecord *rec = &child.syscall;
	unsigned int i, own = 0, pool = 0;
	int saved_fd = fake_random_fd;

	fake_random_fd = (int) pool_fd;
	fake_this_child = &child;

	for (i = 0; i < ROUNDS; i++) {
		memset(rec, 0, sizeof(*rec));
		rec->a1 = call_fd;
		syscall_fcntl.sanitise(rec);
		if (rec->a2 != F_DUPFD_QUERY)
			continue;
		if (rec->a3 == call_fd)
			own++;
		else if (rec->a3 == pool_fd)
			pool++;
		else
			BUG("fcntl: F_DUPFD_QUERY was handed something other than an fd");
	}
	fake_this_child = NULL;
	fake_random_fd = saved_fd;

	if (own == 0 || pool == 0)
		BUG("fcntl: F_DUPFD_QUERY never got the call's fd, or never a pool fd");
}

void fcntl_lock_self_check(void);
void fcntl_lock_self_check(void)
{
	/* The sanitiser's other cmds draw an fd and a pid. */
	fake_random_fd = STDIN_FILENO;
	fake_pid_draws = true;
	if (get_writable_address(sizeof(long)) == NULL)
		writable_pool_init();

	lock_requests(false);
#ifdef ARCH_IS_BIARCH
	lock_requests(true);
#endif
	cmd_coverage();
	dupfd_query_gets_an_fd();
	delegation_requests(false);
#ifdef ARCH_IS_BIARCH
	delegation_requests(true);
#endif

	fake_pid_draws = false;
	fake_random_fd = -1;
}
