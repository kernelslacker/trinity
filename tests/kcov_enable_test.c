/*
 * Self-check for the kcov enable and collect paths (kcov/enable.c,
 * kcov/collect.c), with the kernel's answers to the KCOV ioctls scripted
 * through the test binary's ioctl hook.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "child.h"
#include "debug.h"		/* BUG */
#include "kcov.h"
#include "kcov-internal.h"	/* KCOV_ENABLE, KCOV_DISABLE, KCOV_REMOTE_ENABLE */
#include "utils.h"		/* waitpid_eintr */

extern int (*fake_ioctl_hook)(int fd, unsigned long request,
			      void *arg);	/* procfs_self_test.c */

/* kcov/diag.c, kcov/lifecycle.c and cmp_hints/pool.c are not linked: a
 * failed enable's diagnostics go nowhere, and no bracket runs in CMP
 * mode. */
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

#define FAKE_KCOV_FD	1000
#define REBUILT_KCOV_FD	1001

/* What an enable on the child's own fd gets: EBADF once a fuzzed call
 * closed it, ENOTTY or EINVAL once another file sits at its number, or
 * EBUSY. */
static int own_fd_errno;

/* Exit status for a rebuild handed a number whose file may not be the
 * child's. */
#define FOREIGN_FD_CLOSED	3

/* The rebuild opened, initialised and mapped a fresh fd; the buffer the
 * case set up stands in for the new mapping.  It closes the number it
 * replaces, which only an EBADF leaves it. */
bool kcov_recover_fd(struct kcov_child *kc, bool is_cmp)
{
	int *slot = is_cmp ? &kc->cmp_fd : &kc->fd;

	if (*slot != -1 && own_fd_errno != EBADF)
		_exit(FOREIGN_FD_CLOSED);
	*slot = REBUILT_KCOV_FD;
	return true;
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

/* The rebuilt fd always gets EBUSY, as the lost fd's enable still holds
 * the task. */
static int task_still_traced(int fd, unsigned long request, void *arg)
{
	(void) arg;
	if (request != KCOV_ENABLE && request != KCOV_REMOTE_ENABLE)
		BUG("kcov enable: an unscripted ioctl");
	if (fd == FAKE_KCOV_FD)
		errno = own_fd_errno;
	else if (fd == REBUILT_KCOV_FD)
		errno = EBUSY;
	else
		BUG("kcov enable: an ioctl on an unknown fd");
	return -1;
}

/* No enable holds the task, so the rebuilt fd enables. */
static int task_free(int fd, unsigned long request, void *arg)
{
	(void) arg;
	if (request != KCOV_ENABLE && request != KCOV_REMOTE_ENABLE)
		BUG("kcov enable: an unscripted ioctl");
	if (fd == REBUILT_KCOV_FD)
		return 0;
	if (fd != FAKE_KCOV_FD)
		BUG("kcov enable: an ioctl on an unknown fd");
	errno = own_fd_errno;
	return -1;
}

enum enable_loop { LOOP_PC, LOOP_CMP, LOOP_REMOTE, NR_ENABLE_LOOPS };

static const char * const loop_names[NR_ENABLE_LOOPS] = {
	"PC", "CMP", "remote fallback",
};

/* Exit statuses for a loop that returned: with the coverage it could not
 * enable turned off, or still on; the remote loop's, with the child kept
 * but no longer remote capable. */
#define DEMOTED		1
#define KEPT		2
#define REMOTE_DROPPED	4

/* Runs one enable loop in a child, as the loop may exit it. */
static int enable_in_child(enum enable_loop loop, int first_errno)
{
	int status;
	pid_t pid = fork();

	if (pid < 0)
		BUG("kcov enable: fork failed");
	if (pid == 0) {
		struct kcov_child kc;

		memset(&kc, 0, sizeof(kc));
		kc.active = true;
		kc.mode = KCOV_MODE_PC;
		kc.fd = FAKE_KCOV_FD;
		kc.trace_buf = trace;
		kc.cmp_fd = -1;
		own_fd_errno = first_errno;
		switch (loop) {
		case LOOP_PC:
			kcov_enable_trace(&kc);
			_exit(kc.active ? KEPT : DEMOTED);
		case LOOP_CMP:
			kc.mode = KCOV_MODE_CMP;
			kc.cmp_capable = true;
			kc.cmp_fd = FAKE_KCOV_FD;
			kc.cmp_trace_buf = trace;
			kcov_enable_cmp(&kc);
			_exit(kc.cmp_capable ? KEPT : DEMOTED);
		case LOOP_REMOTE:
			kc.remote_capable = true;
			kc.remote_mode = true;
			kcov_enable_remote(&kc, 0, 0, false);
			_exit(!kc.active ? DEMOTED :
			      kc.remote_capable ? KEPT : REMOTE_DROPPED);
		case NR_ENABLE_LOOPS:
			break;
		}
		_exit(KEPT);
	}
	if (waitpid_eintr(pid, &status, 0) != pid)
		BUG("kcov enable: lost the enable's child");
	if (!WIFEXITED(status))
		BUG("kcov enable: the enable's child died on a signal");
	return WEXITSTATUS(status);
}

/* Answers a lost kcov fd gets: closed, or another file at its number. */
static const int lost_fd_errnos[] = { EBADF, ENOTTY, EINVAL };

/* A fuzzed call closed the kcov fd, or put another file at its number,
 * while it was enabled, so the kernel refuses every fd the child
 * rebuilds for as long as it lives, and each loop must exit it for a
 * respawn.  An EBUSY on the child's own fd turns its coverage off and
 * leaves it running. */
static void refused_rebuild_exits(void)
{
	unsigned int loop, i;

	fake_ioctl_hook = task_still_traced;
	for (loop = 0; loop < NR_ENABLE_LOOPS; loop++) {
		for (i = 0; i < ARRAY_SIZE(lost_fd_errnos); i++) {
			int status = enable_in_child(loop, lost_fd_errnos[i]);

			if (status == KCOV_RECOVERY_EXHAUSTED_EXIT_CODE)
				continue;
			fprintf(stderr, "\n    kcov enable: %s enable, %s",
				loop_names[loop], strerror(lost_fd_errnos[i]));
			if (status == FOREIGN_FD_CLOSED)
				BUG("kcov enable: the rebuild was handed a number another file holds");
			BUG("kcov enable: a refused rebuild left the child running");
		}
		if (enable_in_child(loop, EBUSY) != DEMOTED) {
			fprintf(stderr, "\n    kcov enable: %s enable",
				loop_names[loop]);
			BUG("kcov enable: an EBUSY on the child's own fd did not just demote it");
		}
	}
}

/* The same losses with no enable holding the task: each loop rebuilds
 * the fd and keeps its coverage, the remote loop its remote enables too,
 * since the failure was the lost fd's and the fresh one can take them. */
static void lost_fd_rebuilds(void)
{
	unsigned int loop, i;

	fake_ioctl_hook = task_free;
	for (loop = 0; loop < NR_ENABLE_LOOPS; loop++) {
		for (i = 0; i < ARRAY_SIZE(lost_fd_errnos); i++) {
			int status = enable_in_child(loop, lost_fd_errnos[i]);

			if (status == KEPT)
				continue;
			fprintf(stderr, "\n    kcov enable: %s enable, %s",
				loop_names[loop], strerror(lost_fd_errnos[i]));
			if (status == FOREIGN_FD_CLOSED)
				BUG("kcov enable: the rebuild was handed a number another file holds");
			if (status == REMOTE_DROPPED)
				BUG("kcov enable: a remote enable a lost fd failed cost the child its remote enables");
			BUG("kcov enable: a lost fd was not rebuilt");
		}
	}
}

/* The child's own fd refuses a remote enable and takes a local one. */
static int remote_refused(int fd, unsigned long request, void *arg)
{
	(void) arg;
	if (fd != FAKE_KCOV_FD)
		BUG("kcov enable: an ioctl on an unknown fd");
	if (request == KCOV_ENABLE)
		return 0;
	if (request != KCOV_REMOTE_ENABLE)
		BUG("kcov enable: an unscripted ioctl");
	errno = own_fd_errno;
	return -1;
}

/* A remote enable the kernel refuses on the child's own fd, which the
 * local fallback then enables as it is, says the kernel will not trace
 * this child remotely: it runs PC-only from there. */
static void refused_remote_demotes(void)
{
	static const int refusals[] = { EINVAL, EBUSY, EPERM };
	unsigned int i;

	fake_ioctl_hook = remote_refused;
	for (i = 0; i < ARRAY_SIZE(refusals); i++) {
		if (enable_in_child(LOOP_REMOTE, refusals[i]) == REMOTE_DROPPED)
			continue;
		fprintf(stderr, "\n    kcov enable: remote enable, %s",
			strerror(refusals[i]));
		BUG("kcov enable: a remote enable the kernel refused left the child remote capable");
	}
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
	refused_rebuild_exits();
	lost_fd_rebuilds();
	refused_remote_demotes();

	fake_ioctl_hook = NULL;
	free(kcov_shm);
	kcov_shm = saved_kcov;
}
