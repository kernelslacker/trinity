/*
 * Self-check for vsock_transport_churn's latch on a refused user namespace:
 * it ends the fresh-netns variant for the child that was refused, which runs
 * the plain iteration in its place, and not the op for the fleet.
 */

#include <stdio.h>

#if __has_include(<linux/vm_sockets.h>)

#include <errno.h>
#include <stdbool.h>

#include "child.h"		/* struct childdata */
#include "child-api.h"		/* vsock_transport_churn, CHILD_OP_VSOCK_TRANSPORT_CHURN */
#include "debug.h"		/* BUG */
#include "shm.h"

extern int (*fake_vsock_socket)(int type, int protocol);	/* fake_net.c */

/* Runs of the op to judge by: the variant is drawn one iteration in four
 * and a run makes at least eight. */
#define RUNS	64

/* The AF_VSOCK socket() hook fails with a setup failure no latch takes. */
static int vsock_socket(int type, int protocol)
{
	(void) type;
	(void) protocol;
	errno = EMFILE;
	return -1;
}

/* While armed, userns_run_in_ns() answers userns_rc and counts the call,
 * with no grandchild; unarmed, the real helper runs. */
static bool userns_armed;
static int userns_rc;
static unsigned int userns_calls;

int __real_userns_run_in_ns(int target_ns_flags, int (*fn)(void *), void *arg);
int __wrap_userns_run_in_ns(int target_ns_flags, int (*fn)(void *), void *arg);
int __wrap_userns_run_in_ns(int target_ns_flags, int (*fn)(void *), void *arg)
{
	if (!userns_armed)
		return __real_userns_run_in_ns(target_ns_flags, fn, arg);
	userns_calls++;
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

void vsock_transport_churn_self_check(void);
void vsock_transport_churn_self_check(void)
{
	child.op_type = CHILD_OP_VSOCK_TRANSPORT_CHURN;
	fake_vsock_socket = vsock_socket;

	refused_userns_ends_only_the_variant();

	fake_vsock_socket = NULL;
}

#else

void vsock_transport_churn_self_check(void);
void vsock_transport_churn_self_check(void)
{
	printf("(no <linux/vm_sockets.h>, skipping) ");
}

#endif
