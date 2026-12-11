/*
 * Self-check for the lock request fcntl's sanitiser builds for the F_OFD_
 * SET cmds it draws.  A native call's struct flock carries its five fields
 * and nothing else, its padding zero instead of the pool's leftovers; a
 * compat call's is the struct compat_flock64 its kernel reads, whose
 * l_start and l_len sit at other offsets than the native struct's, in the
 * low pool.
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

#include "kernel/compat.h"
#include "kernel/fcntl.h"

extern struct childdata *fake_this_child;	/* fake_shm.c */
extern bool fake_pid_draws;			/* dup_pool_test.c */
extern int fake_random_fd;			/* fake_stubs.c */

/* The cmds are drawn at random: about one call in 20 is a SET-side F_OFD_
 * cmd. */
#define ROUNDS		20000
#define MIN_REQUESTS	100
#define POISON		0xa5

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

/*
 * ROUNDS sanitised fcntl calls, native or compat, over a pool of poison,
 * so a byte the sanitiser leaves alone shows.  Every SET-side lock request
 * among them is checked as the kernel reads it.
 */
static void lock_requests(bool compat)
{
	struct syscallrecord *rec = &child.syscall;
	unsigned int i, requests = 0, started = 0, sized = 0;

	fake_this_child = &child;
	rec->do32bit = compat;
	memset(get_writable_address(WRITABLE_POOL_BYTES), POISON,
	       WRITABLE_POOL_BYTES);

	for (i = 0; i < ROUNDS; i++) {
		memset(rec, 0, sizeof(*rec));
		rec->do32bit = compat;
		syscall_fcntl.sanitise(rec);

		if (rec->a2 != F_OFD_SETLK && rec->a2 != F_OFD_SETLKW)
			continue;
		if (rec->a3 == 0)
			BUG("fcntl: a SET-side lock cmd was given no request");

		if (compat) {
			const struct compat_flock64 *fl =
				(const struct compat_flock64 *) rec->a3;

			check_compat(fl);
			started += fl->l_start != 0;
			sized += fl->l_len != 0;
		} else {
			const struct flock *fl = (const struct flock *) rec->a3;

			check_native(fl);
			started += fl->l_start != 0;
			sized += fl->l_len != 0;
		}
		requests++;
	}

	if (requests < MIN_REQUESTS)
		BUG("fcntl: too few lock requests were built to judge");
	if (started == 0 || sized == 0)
		BUG("fcntl: a drawn l_start or l_len never reached the request");
	fake_this_child = NULL;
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

	fake_pid_draws = false;
	fake_random_fd = -1;
}
