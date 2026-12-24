/*
 * Self-check for the shadow errno-class gradient in handle_syscall_ret()
 * (dispatch/syscall-return.c).  A biarch build's two tables give one
 * number to different syscalls, so a syscall's first step up the
 * gradient is counted even when its twin in the other table already
 * stands higher, and a stray do32bit byte past 1 is the compat call.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "child.h"		/* picker_ctx_of */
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
void arena_liveness_probe(struct syscallentry *entry,
			  struct syscallrecord *rec)
{
	(void)entry; (void)rec;
}

void __wrap_post_handler_corrupt_ptr_bump_retfd(struct syscallrecord *rec);
void __wrap_post_handler_corrupt_ptr_bump_retfd(struct syscallrecord *rec)
{
	(void)rec;
}

void __wrap_pre_crash_ring_record_canary(struct childdata *child,
					 const struct syscallrecord *rec,
					 uint64_t observed);
void __wrap_pre_crash_ring_record_canary(struct childdata *child,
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

/* One call of @entry that returned @retval with @err, with @abi the byte
 * the shared record's do32bit holds: a scribble can leave it past 1. */
static void ret(struct syscallentry *entry, int abi, unsigned long retval,
		int err)
{
	struct syscallrecord rec;

	memset(&rec, 0, sizeof(rec));
	rec._canary = REC_CANARY_MAGIC;	/* as the dispatcher stamps it */
	rec.nr = NR;
	memset(&rec.do32bit, abi, sizeof(rec.do32bit));
	rec.retval = retval;
	rec.errno_post = err;
	rec.state = AFTER;
	handle_syscall_ret(&rec, entry);
}

/* A do32bit byte of 3 is the compat call: read raw it would index the
 * compat row of NR + 1, where last_class already stands at success, so
 * the crossing would be lost there as well. */
static void stray_abi_byte_is_compat(void)
{
	struct errno_gradient_stats *g = &shm->stats.errno_gradient;
	struct kcov_errno_state *es = &kcov_shm->errno_state;
	unsigned int ctx = picker_ctx_of(this_child());

	memset(g, 0, sizeof(*g));
	memset(es, 0, sizeof(*es));
	g->last_class[NR + 1][1] = 2;

	ret(&compat_entry, 3, 0, 0);
	if (g->crossings != 1 || g->to_success != 1 ||
	    g->last_class[NR][1] != 2 || g->last_class[NR + 1][1] != 2)
		BUG("errno gradient: a stray ABI byte moved another row's class");
	if (es->errno_bucket_seen[NR][1] != 1u << ERRNO_BUCKET_SUCCESS ||
	    es->errno_bucket_seen[NR + 1][1] != 0)
		BUG("errno gradient: a stray ABI byte marked another row's bucket seen");
	if (es->per_syscall_errno[NR][ctx][1][ERRNO_BUCKET_SUCCESS] != 1)
		BUG("errno gradient: a stray ABI byte bumped another row's errno histogram");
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

	stray_abi_byte_is_compat();

	*g = saved;
	free(kcov_shm);
	kcov_shm = NULL;
}
