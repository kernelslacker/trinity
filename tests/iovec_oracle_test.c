/*
 * Self-check for the iovec count oracle handle_syscall_ret() runs
 * (dispatch/syscall-post.c): import_iovec() refuses a count past
 * UIO_MAXIOV, so a call that succeeds with one is an anomaly, judged by
 * the count the kernel saw, of which a compat call's kernel sees the low
 * 32 bits alone.
 */

#include <limits.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>

#include "debug.h"		/* BUG */
#include "kcov.h"
#include "shm.h"
#include "stats.h"
#include "syscall.h"

#define NR	3

static struct syscall_runtime rt;
static struct syscallentry readv_like = {
	.name = "readv_like", .number = NR, .num_args = 3,
	.argtype = { ARG_FD, ARG_IOVEC, ARG_IOVECLEN },
	.rt = &rt,
};
/* process_vm_readv's shape: a count for each of two arrays. */
static struct syscallentry two_counts = {
	.name = "two_counts", .number = NR, .num_args = 6,
	.argtype = { ARG_PID, ARG_IOVEC, ARG_IOVECLEN, ARG_IOVEC,
		     ARG_IOVECLEN, ARG_LIST },
	.rt = &rt,
};
static struct syscallentry len_like = {
	.name = "len_like", .number = NR, .num_args = 3,
	.argtype = { ARG_FD, ARG_ADDRESS, ARG_LEN },
	.rt = &rt,
};

/* How many anomalies one call of @entry from table @do32, which the
 * kernel saw with @a3 and @a5 and which returned @retval, adds. */
static unsigned long judged(struct syscallentry *entry, bool do32,
			    unsigned long a3, unsigned long a5,
			    unsigned long retval, bool snapshot)
{
	unsigned long before = shm->stats.oracle.iovec_oracle_anomalies;
	struct syscallrecord rec;

	memset(&rec, 0, sizeof(rec));
	rec._canary = REC_CANARY_MAGIC;
	rec.nr = NR;
	rec.do32bit = do32;
	rec.a3 = a3;
	rec.a5 = a5;
	rec.dispatch_args[2] = a3;
	rec.dispatch_args[4] = a5;
	rec.dispatch_args_valid = snapshot;
	rec.retval = retval;
	rec.errno_post = retval == -1UL ? EINVAL : 0;
	rec.state = AFTER;
	handle_syscall_ret(&rec, entry);
	return shm->stats.oracle.iovec_oracle_anomalies - before;
}

void iovec_oracle_self_check(void);
void iovec_oracle_self_check(void)
{
	const unsigned long hi = 1UL << 32;

	kcov_shm = calloc(1, sizeof(*kcov_shm));
	if (kcov_shm == NULL)
		BUG("iovec oracle: calloc failed");

	if (judged(&readv_like, false, hi | 1, 0, 1, true) != 1)
		BUG("iovec oracle: a success past UIO_MAXIOV went uncounted");
	if (judged(&readv_like, false, UIO_MAXIOV + 1, 0, 0, true) != 1)
		BUG("iovec oracle: a success one past UIO_MAXIOV went uncounted");
	if (judged(&readv_like, false, hi | 1, 0, -1UL, true) != 0)
		BUG("iovec oracle: a refused count was counted");
	if (judged(&readv_like, false, UIO_MAXIOV, 0, 4096, true) != 0)
		BUG("iovec oracle: a count of UIO_MAXIOV was counted");
	if (judged(&readv_like, false, hi | 1, 0, 1, false) != 0)
		BUG("iovec oracle: a call with no dispatch snapshot was judged");

	/* A compat call's kernel sees the low 32 bits of the count. */
	if (judged(&readv_like, true, hi | 1, 0, 1, true) != 0)
		BUG("iovec oracle: a compat count's high bits were judged");
	if (judged(&readv_like, true, UIO_MAXIOV + 1, 0, 1, true) != 1)
		BUG("iovec oracle: a compat success past UIO_MAXIOV went uncounted");

	/* Either count of two is judged, a call once. */
	if (judged(&two_counts, false, 1, hi | 1, 1, true) != 1 ||
	    judged(&two_counts, false, hi | 1, hi | 1, 1, true) != 1)
		BUG("iovec oracle: a second count was missed or a call counted twice");

	if (judged(&len_like, false, hi | 1, 0, 1, true) != 0)
		BUG("iovec oracle: a slot that holds no iovec count was judged");

	free(kcov_shm);
	kcov_shm = NULL;
}
