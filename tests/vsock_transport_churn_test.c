/*
 * Self-check for vsock_transport_churn's latches.  A refused user namespace
 * ends the fresh-netns variant for the child that was refused, which runs
 * the plain iteration in its place, and not the op for the fleet; so does a
 * run of failures that come back as -EAGAIN, though not a lone one or ones a
 * success separates.  An AF_VSOCK socket() or bind() the kernel turns away
 * latches the op off for the fleet, except in a child with a seccomp filter
 * of its own, whose filter may be what turned it away.
 */

#include <stdio.h>

#if __has_include(<linux/vm_sockets.h>)

#include <errno.h>
#include <stdbool.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "child.h"		/* struct childdata */
#include "child-api.h"		/* vsock_transport_churn, CHILD_OP_VSOCK_TRANSPORT_CHURN */
#include "debug.h"		/* BUG */
#include "net.h"		/* seccomp_own_filter */
#include "shm.h"
#include "utils.h"		/* waitpid_eintr */
#include "utils-macros.h"	/* ARRAY_SIZE */

extern int (*fake_vsock_socket)(int type, int protocol);	/* fake_net.c */

/* Runs of the op to judge by: the variant is drawn one iteration in four
 * and a run makes at least eight. */
#define RUNS	64

/* VS_USERNS_FAIL_RUN in the op: the failures in a row that end the
 * variant. */
#define FAIL_RUN	8

/* What the AF_VSOCK socket() hook does: fail with this errno, or at 0 hand
 * out an AF_INET socket, which bind() turns away with EAFNOSUPPORT. */
static int socket_errno;

static int vsock_socket(int type, int protocol)
{
	(void) type;
	(void) protocol;
	if (socket_errno != 0) {
		errno = socket_errno;
		return -1;
	}
	return socket(AF_INET, SOCK_STREAM, 0);
}

/* While armed, userns_run_in_ns() answers userns_rc and counts the call,
 * with no grandchild, but for every userns_success_every'th call, if that is
 * set, which succeeds; unarmed, the real helper runs. */
static bool userns_armed;
static int userns_rc;
static unsigned int userns_success_every;
static unsigned int userns_calls;

int __real_userns_run_in_ns(int target_ns_flags, int (*fn)(void *), void *arg);
int __wrap_userns_run_in_ns(int target_ns_flags, int (*fn)(void *), void *arg);
int __wrap_userns_run_in_ns(int target_ns_flags, int (*fn)(void *), void *arg)
{
	if (!userns_armed)
		return __real_userns_run_in_ns(target_ns_flags, fn, arg);
	userns_calls++;
	if (userns_success_every != 0 &&
	    userns_calls % userns_success_every == 0)
		return 0;
	return userns_rc;
}

static struct childdata child;

/* create_user_ns() answers EPERM to a chrooted caller, to one whose ids
 * the parent namespace does not map and to an LSM, any of which can be one
 * child's alone: the child that was refused stops drawing the variant, and
 * its plain iterations, which need no user namespace, take the variant's
 * place. */
static void refused_userns_ends_only_the_variant(void)
{
	unsigned long failed;
	unsigned int i;

	userns_armed = true;
	userns_rc = -EPERM;
	/* A failure no latch takes. */
	socket_errno = EMFILE;
	for (i = 0; i < RUNS && userns_calls == 0; i++)
		vsock_transport_churn(&child);
	if (userns_calls == 0)
		BUG("vsock_transport_churn: the fresh-netns variant never ran");
	if (shm->vsock_transport_churn_ns_unsupported)
		BUG("vsock_transport_churn: a refused user namespace latched the op for the fleet");
	if (shm->stats.childop.latch_reason[CHILD_OP_VSOCK_TRANSPORT_CHURN] !=
	    CHILDOP_LATCH_NONE)
		BUG("vsock_transport_churn: an op that kept running recorded a latch reason");

	failed = shm->stats.vsock_transport_churn.setup_failed;
	for (i = 0; i < RUNS; i++)
		vsock_transport_churn(&child);
	if (userns_calls != 1)
		BUG("vsock_transport_churn: the variant ran again after its user namespace was refused");
	/* Each of a run's eight iterations or more, the variant's draws
	 * included, opens a socket that the hook fails, once. */
	if (shm->stats.vsock_transport_churn.setup_failed - failed < 7 * RUNS)
		BUG("vsock_transport_churn: the plain iteration did not take the variant's place");
	userns_armed = false;
}

/* The variant's latch is a static of the op that nothing resets, so a case
 * that sets it runs in a forked copy of this process, from the latch as the
 * process began it; the refused case above, which leaves it set for good,
 * runs in the process itself, after those.  A failed check aborts the copy,
 * which the parent reports. */
static void in_forked_copy(void (*scenario)(void), const char *what)
{
	int status;
	pid_t pid = fork();

	if (pid < 0)
		BUG("vsock_transport_churn: fork failed");
	if (pid == 0) {
		scenario();
		_exit(0);
	}
	if (waitpid_eintr(pid, &status, 0) != pid || !WIFEXITED(status) ||
	    WEXITSTATUS(status) != 0) {
		fprintf(stderr, "vsock_transport_churn: %s\n", what);
		BUG("vsock_transport_churn: a case run in a forked copy failed");
	}
}

/* user.max_user_namespaces=0 refuses every attempt, with ENOSPC, which comes
 * back as -EAGAIN like any failure to set the grandchild up.  The variant is
 * asked until the failure that completes a run, never after it, and the
 * plain iteration takes its place. */
static void eagain_run_ends_the_variant(void)
{
	unsigned long failed;
	unsigned int i;

	userns_armed = true;
	userns_rc = -EAGAIN;
	socket_errno = EMFILE;
	failed = shm->stats.vsock_transport_churn.setup_failed;
	for (i = 0; i < RUNS; i++)
		vsock_transport_churn(&child);
	if (userns_calls < FAIL_RUN)
		BUG("vsock_transport_churn: a run of -EAGAIN ended the variant before it completed");
	if (userns_calls > FAIL_RUN)
		BUG("vsock_transport_churn: the variant ran on after a run of -EAGAIN");
	if (shm->vsock_transport_churn_ns_unsupported)
		BUG("vsock_transport_churn: a run of -EAGAIN latched the op for the fleet");
	if (shm->stats.vsock_transport_churn.setup_failed - failed < 7 * RUNS)
		BUG("vsock_transport_churn: the plain iteration did not take the variant's place");
}

/* Failures a success separates are transient, however many there are: the
 * run starts over at each success. */
static void eagain_between_successes_ends_nothing(void)
{
	unsigned int i;

	userns_armed = true;
	userns_rc = -EAGAIN;
	userns_success_every = FAIL_RUN;
	socket_errno = EMFILE;
	for (i = 0; i < RUNS; i++)
		vsock_transport_churn(&child);
	if (userns_calls < 4 * FAIL_RUN)
		BUG("vsock_transport_churn: failures a success separated ended the variant");
}

/* The op latches off for the fleet on a socket() or a bind() the kernel
 * refuses, and not when the refusal may be the filter a child fuzzed onto
 * itself. */
static void own_filter_latches_nothing(void)
{
	static const struct {
		int socket_errno;
		const char *own;
		const char *plain;
	} refusals[] = {
		{ EPERM,
		  "vsock_transport_churn: a refused socket() latched the op for a child with a filter of its own",
		  "vsock_transport_churn: a refused socket() did not latch the op" },
		{ 0,
		  "vsock_transport_churn: a refused bind() latched the op for a child with a filter of its own",
		  "vsock_transport_churn: a refused bind() did not latch the op" },
	};
	unsigned int i, own, run;

	/* A transient failure of the variant, which latches nothing. */
	userns_armed = true;
	userns_rc = -EAGAIN;
	for (i = 0; i < ARRAY_SIZE(refusals); i++) {
		socket_errno = refusals[i].socket_errno;
		for (own = 0; own < 2; own++) {
			shm->vsock_transport_churn_ns_unsupported = false;
			seccomp_own_filter = own;
			for (run = 0; run < 8; run++)
				vsock_transport_churn(&child);
			if (own && shm->vsock_transport_churn_ns_unsupported)
				BUG(refusals[i].own);
			if (!own && !shm->vsock_transport_churn_ns_unsupported)
				BUG(refusals[i].plain);
		}
	}
	seccomp_own_filter = false;
	userns_armed = false;
}

void vsock_transport_churn_self_check(void);
void vsock_transport_churn_self_check(void)
{
	child.op_type = CHILD_OP_VSOCK_TRANSPORT_CHURN;
	fake_vsock_socket = vsock_socket;

	in_forked_copy(eagain_run_ends_the_variant,
		       "a run of -EAGAIN did not end the variant");
	in_forked_copy(eagain_between_successes_ends_nothing,
		       "failures a success separated ended the variant");
	refused_userns_ends_only_the_variant();
	own_filter_latches_nothing();

	fake_vsock_socket = NULL;
	shm->vsock_transport_churn_ns_unsupported = false;
}

#else

void vsock_transport_churn_self_check(void);
void vsock_transport_churn_self_check(void)
{
	printf("(no <linux/vm_sockets.h>, skipping) ");
}

#endif
