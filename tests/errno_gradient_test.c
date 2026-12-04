/*
 * Self-check for the shadow errno-class gradient in handle_syscall_ret()
 * (dispatch/syscall-return.c).  A biarch build's two tables give one
 * number to different syscalls, so a syscall's first step up the
 * gradient is counted even when its twin in the other table already
 * stands higher.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "debug.h"		/* BUG */
#include "kcov.h"
#include "params.h"		/* corpus_save_errno_grad_live, writer_pin_* */
#include "pre_crash_ring.h"
#include "prop_ring.h"
#include "shm.h"
#include "stats.h"
#include "syscall.h"
#include "syscall-internal.h"	/* arena_liveness_probe */
#include "utils-alloc.h"	/* post_handler_corrupt_ptr_bump_retfd */

/*
 * What handle_syscall_ret() reaches that the test binary does not link.
 * None of it matters to the calls made here, which return no fd, take no
 * arena and save nothing.
 */
bool corpus_save_errno_grad_live;
bool writer_pin_sweep;
unsigned int writer_pin_stride;

void arena_liveness_probe(struct syscallentry *entry,
			  struct syscallrecord *rec)
{
	(void)entry; (void)rec;
}

void post_handler_corrupt_ptr_bump_retfd(struct syscallrecord *rec)
{
	(void)rec;
}

void pre_crash_ring_record_canary(struct childdata *child,
				  const struct syscallrecord *rec,
				  uint64_t observed)
{
	(void)child; (void)rec; (void)observed;
}

void prop_ring_push(struct childdata *child,
		    const struct syscallentry *entry,
		    const struct syscallrecord *rec)
{
	(void)child; (void)entry; (void)rec;
}

#define NR	3

static struct syscall_runtime native_rt;
static struct syscall_runtime compat_rt;
static struct syscallentry native_entry = {
	.name = "native", .number = NR, .rt = &native_rt,
};
static struct syscallentry compat_entry = {
	.name = "compat", .number = NR, .rt = &compat_rt,
};

/* One call of @entry that returned @retval with @err, from table @do32. */
static void ret(struct syscallentry *entry, bool do32, unsigned long retval,
		int err)
{
	struct syscallrecord rec;

	memset(&rec, 0, sizeof(rec));
	rec._canary = REC_CANARY_MAGIC;	/* as the dispatcher stamps it */
	rec.nr = NR;
	rec.do32bit = do32;
	rec.retval = retval;
	rec.errno_post = err;
	rec.state = AFTER;
	handle_syscall_ret(&rec, entry);
}

void errno_gradient_self_check(void);
void errno_gradient_self_check(void)
{
	struct errno_gradient_stats *g = &shm->stats.errno_gradient;
	struct errno_gradient_stats saved = *g;

	kcov_shm = calloc(1, sizeof(*kcov_shm));
	if (kcov_shm == NULL)
		BUG("errno gradient: calloc failed");
	memset(g, 0, sizeof(*g));

	/* The native syscall succeeds, then its compat twin is refused
	 * EPERM: each is its own syscall's first crossing. */
	ret(&native_entry, false, 0, 0);
	ret(&compat_entry, true, -1UL, EPERM);
	if (g->crossings != 2 || g->to_success != 1 || g->to_permstate != 1)
		BUG("errno gradient: a twin's class masked a syscall's first crossing");

	*g = saved;
	free(kcov_shm);
	kcov_shm = NULL;
}
