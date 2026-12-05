/*
 * Self-check for iovec counts past 32 bits: the iovec generator
 * (args/handle_arg.c) sets bit 32 of a native call's count now and then,
 * the array sized for the low word, and the oracle handle_syscall_ret()
 * runs (dispatch/syscall-post.c) counts a call that succeeds with a count
 * past UIO_MAXIOV, which import_iovec() refuses, judged by the count the
 * kernel saw, of which a compat call's kernel sees the low 32 bits alone.
 */

#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>

#include "args-internal.h"	/* handle_arg_iovec */
#include "debug.h"		/* BUG */
#include "kcov.h"
#include "sanitise.h"		/* range_in_iovec_pool */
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

/*
 * Over @draws draws of readv_like's iovec from table @do32, how many
 * counts set bit 32.  A count is a drawn word, past which only bit 32 is
 * ever set, and a native call's array holds the word's entries.
 */
static unsigned int high_counts(bool do32, unsigned int draws)
{
	struct syscallrecord rec;
	unsigned int k, highs = 0;

	for (k = 0; k < draws; k++) {
		unsigned long iov, word;

		memset(&rec, 0, sizeof(rec));
		rec.do32bit = do32;
		iov = handle_arg_iovec(&readv_like, &rec, 2);
		word = rec.a3 & 0xffffffffUL;
		if ((rec.a3 >> 32) > 1 || word > UIO_MAXIOV + 1)
			BUG("iovec draw: a count past the drawn word and bit 32");
		if (rec.a3 >> 32)
			highs++;
		if (do32)
			continue;
		if (word > UIO_MAXIOV)
			word = UIO_MAXIOV;
		if (word == 0 ? iov != 0 :
		    !range_in_iovec_pool(iov, word * sizeof(struct iovec)))
			BUG("iovec draw: the array does not hold the drawn word");
	}
	return highs;
}

void iovec_oracle_self_check(void);
void iovec_oracle_self_check(void)
{
	const unsigned long hi = 1UL << 32;
	unsigned int highs;

	highs = high_counts(false, 1024);
	if (highs == 0 || highs > 1024 / 8) {
		fprintf(stderr, "\n    bit 32 set on %u of 1024\n", highs);
		BUG("iovec draw: bit 32 never, or too often, set on a native count");
	}
	if (high_counts(true, 1024) != 0)
		BUG("iovec draw: bit 32 set on a compat count");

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
