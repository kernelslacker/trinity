/*
 * Self-check for the kcov enable and collect paths (kcov/enable.c,
 * kcov/collect.c), with the kernel's answers to the KCOV ioctls scripted
 * through the test binary's ioctl hook: a childop bracket enables local
 * tracing, so its collect books local coverage whatever remote decision
 * the child's previous syscall left behind.
 */

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "child.h"
#include "debug.h"		/* BUG */
#include "kcov.h"
#include "kcov-internal.h"	/* KCOV_ENABLE, KCOV_DISABLE */

extern int (*fake_ioctl_hook)(int fd, unsigned long request,
			      void *arg);	/* procfs_self_test.c */

/* kcov/diag.c, kcov/lifecycle.c and cmp_hints/pool.c are not linked: no
 * enable here fails with EBADF, and no bracket runs in CMP mode. */
void kcov_diag_record(int *errno_slot, unsigned int *count_slot, int err)
{
	(void) errno_slot;
	(void) count_slot;
	(void) err;
}

void kcov_latch_first_ebadf(struct kcov_child *kc, struct childdata *c)
{
	(void) kc;
	(void) c;
}

/* No child here stages local stats: this_child() is NULL. */
void kcov_child_flush_stats(struct childdata *child)
{
	(void) child;
	BUG("kcov enable: a child's local stats were flushed");
}

bool kcov_recover_fd(struct kcov_child *kc, bool is_cmp)
{
	(void) kc;
	(void) is_cmp;
	BUG("kcov enable: a recovery was attempted");
	return false;
}

void cmp_hints_childop_insert(unsigned int nr, bool do32,
			      unsigned long cmp_ip, unsigned long val,
			      unsigned int size)
{
	(void) nr;
	(void) do32;
	(void) cmp_ip;
	(void) val;
	(void) size;
	BUG("kcov enable: a childop harvest reached the pool");
}

#define FAKE_KCOV_FD	1000
#define OP		3

/* Every enable and disable on the fake fd succeeds. */
static int kcov_ioctls_succeed(int fd, unsigned long request, void *arg)
{
	(void) arg;
	if (fd == FAKE_KCOV_FD &&
	    (request == KCOV_ENABLE || request == KCOV_DISABLE))
		return 0;
	BUG("kcov enable: an unscripted ioctl");
	return -1;
}

static unsigned long trace[4];

static void active_pc_child(struct kcov_child *kc)
{
	memset(kc, 0, sizeof(*kc));
	kc->active = true;
	kc->mode = KCOV_MODE_PC;
	kc->fd = FAKE_KCOV_FD;
	kc->cmp_fd = -1;
	kc->trace_buf = trace;
	kc->dedup = calloc(KCOV_DEDUP_SIZE, sizeof(*kc->dedup));
	if (kc->dedup == NULL)
		BUG("kcov enable: calloc failed");
}

/* The child's last syscall ran in remote mode; its next childop runs
 * under a local bracket, and the one PC the kernel traced is local. */
static void bracket_books_local_after_remote(void)
{
	struct kcov_pc_ctx *pc = &kcov_shm->pc_ctx;
	struct kcov_child kc;

	active_pc_child(&kc);
	kc.remote_mode = true;
	if (!kcov_bracket_begin(&kc))
		BUG("kcov enable: the bracket did not open");
	trace[0] = 1;
	trace[1] = 0xffffffff81001234UL;
	kcov_bracket_end(&kc, CHILDOP_KCOV_NR_BASE + OP);
	if (kc.remote_mode || pc->childop_local_pc_calls[OP] != 1 ||
	    pc->childop_remote_pc_calls[OP] != 0 ||
	    pc->childop_local_pc_edge_calls[OP] != 1 ||
	    pc->childop_remote_pc_edge_calls[OP] != 0)
		BUG("kcov enable: a local bracket booked its coverage as remote");
	free(kc.dedup);
}

void kcov_enable_self_check(void);
void kcov_enable_self_check(void)
{
	struct kcov_shared *saved_kcov = kcov_shm;

	kcov_shm = calloc(1, sizeof(*kcov_shm));
	if (kcov_shm == NULL)
		BUG("kcov enable: calloc failed");
	fake_ioctl_hook = kcov_ioctls_succeed;

	bracket_books_local_after_remote();

	fake_ioctl_hook = NULL;
	free(kcov_shm);
	kcov_shm = saved_kcov;
}
