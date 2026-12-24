/*
 * userns_run_in_ns() -- fork a transient grandchild, install an
 * identity user namespace plus caller-requested secondary namespaces,
 * then run a caller callback inside that ephemeral namespace stack.
 *
 * The persistent trinity child that calls this helper NEVER changes
 * its own user namespace.  The unshare(CLONE_NEWUSER) happens in a
 * short-lived grandchild that _exit()s when the callback returns.
 *
 * Design rationale (why the transient-fork shape, the capability
 * firewall safety argument, and the callback shared-state contract):
 * Documentation/userns-bootstrap.md
 *
 * target_ns_flags: zero or more CLONE_NEW* flags to be passed to a
 * second unshare() call after the userns is up.  Zero is accepted and
 * means "userns only".  Any flags rejected by the kernel collapse the
 * call to a transient setup failure (return -EAGAIN).
 *
 * fn / arg: the callback runs once inside the namespace stack.  Its
 * return value is ignored.  fn must not touch trinity shared state in
 * ways that assume the host credential profile -- the credentials
 * inside the grandchild differ.
 *
 * Returns:
 *    0      fn(arg) ran inside the namespace stack.
 *   -EPERM  unshare(CLONE_NEWUSER) was refused by the kernel: a
 *           chrooted caller, one whose ids the parent namespace does
 *           not map, an LSM, a distro's
 *           kernel.unprivileged_userns_clone=0, or a seccomp filter the
 *           child installed.  Most of those are the child's own, so the
 *           caller should stop retrying for the lifetime of the trinity
 *           child and latch nothing for the fleet.
 *           user.max_user_namespaces=0 answers ENOSPC, which comes back
 *           as -EAGAIN.
 *   -EAGAIN transient setup failure -- fork() failed, an id-map or
 *           setgroups write failed, the secondary unshare() failed,
 *           or the grandchild died unexpectedly.  Caller should skip
 *           this iteration but must NOT latch; the failure is not
 *           policy and may not recur on the next iteration.
 */
#ifndef _TRINITY_USERNS_BOOTSTRAP_H
#define _TRINITY_USERNS_BOOTSTRAP_H

#include "reap-thresholds.h"

/*
 * Maximum wall-clock seconds any fn(arg) callback passed to
 * userns_run_in_ns() is permitted to run.  The grandchild explicitly
 * resets SIGALRM to SIG_DFL before arming alarm(USERNS_CALLBACK_ALARM_S)
 * because signal handlers are inherited across fork() and the trinity
 * child installs a SIGALRM flag-setter (health/signals-policy.c) that
 * would otherwise absorb the alarm without terminating the process.
 * With SIG_DFL restored, a blocked fn() is killed outright and the
 * parent's waitpid() returns within this many seconds.  Callers that
 * legitimately need longer should split their work across multiple
 * userns_run_in_ns() calls.
 *
 * The parent has no timeout of its own: waitpid_eintr() retries through
 * EINTR, so an alarm set around it could not end the wait, and the
 * grandchild's alarm is what does.  Past that the escape is the reaper,
 * which SIGKILLs the trinity child after REAP_STALL_THRESHOLD_S seconds
 * of no progress (include/reap-thresholds.h), so the grandchild's alarm
 * has to fire well before it; the _Static_assert below enforces that at
 * compile time in every TU that includes this header.
 */

#define USERNS_CALLBACK_ALARM_S   8u

_Static_assert(USERNS_CALLBACK_ALARM_S < REAP_STALL_THRESHOLD_S,
	       "callback alarm must fire before the reaper kills");

int userns_run_in_ns(int target_ns_flags, int (*fn)(void *), void *arg);

#endif
