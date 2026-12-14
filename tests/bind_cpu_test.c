/*
 * Self-check for the CPU a child pins itself to at start-up
 * (bind_child_to_cpu() in child/child-init-freeze.c): one CPU of the
 * affinity mask it inherited.  sched_setaffinity() checks a new mask
 * against the cpuset and not against the task's current mask, so a pin to
 * any other online CPU breaks out of a run confined with taskset.  The two
 * affinity calls are faked, so the mask the task reports and the pin it
 * takes do not depend on the CPUs of the host the test runs on.
 */

#include <errno.h>
#include <sched.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>

#include "child-internal.h"	/* bind_child_to_cpu */
#include "debug.h"		/* BUG */
#include "grandchild.h"		/* grandchild_capture_affinity */
#include "pids.h"
#include "shm.h"		/* children */
#include "trinity.h"		/* no_bind_to_cpu, num_online_cpus */
#include "utils-macros.h"	/* ARRAY_SIZE */

#include "fake_parent.h"

/* Owned by main/trinity-warmstart.c in production. */
bool no_bind_to_cpu;

int __real_sched_getaffinity(pid_t pid, size_t size, cpu_set_t *mask);
int __wrap_sched_getaffinity(pid_t pid, size_t size, cpu_set_t *mask);
int __real_sched_setaffinity(pid_t pid, size_t size, const cpu_set_t *mask);
int __wrap_sched_setaffinity(pid_t pid, size_t size, const cpu_set_t *mask);

/* While armed: the mask sched_getaffinity() reports, or the errno it
 * fails with, and the last mask sched_setaffinity() was given, for which
 * pid, and how many times. */
static bool armed;
static cpu_set_t reported;
static int report_errno;
static cpu_set_t pinned;
static pid_t pinned_pid;
static unsigned int pins;

int __wrap_sched_getaffinity(pid_t pid, size_t size, cpu_set_t *mask)
{
	if (!armed)
		return __real_sched_getaffinity(pid, size, mask);
	if (size != sizeof(*mask))
		BUG("bind cpu: sched_getaffinity() was given another mask size");
	if (report_errno != 0) {
		/* Not a failed call's buffer to read, but a caller that
		 * does reads a CPU out of it. */
		CPU_ZERO(mask);
		CPU_SET(7, mask);
		errno = report_errno;
		return -1;
	}
	*mask = reported;
	return 0;
}

int __wrap_sched_setaffinity(pid_t pid, size_t size, const cpu_set_t *mask)
{
	if (!armed)
		return __real_sched_setaffinity(pid, size, mask);
	if (size != sizeof(*mask))
		BUG("bind cpu: sched_setaffinity() was given another mask size");
	pinned = *mask;
	pinned_pid = pid;
	pins++;
	return 0;
}

/* The same wrap for canary_window_test.c's single-CPU entry: report
 * @mask, or the host's own again for NULL. */
void fake_sched_affinity(const cpu_set_t *mask);
void fake_sched_affinity(const cpu_set_t *mask)
{
	if (mask == NULL) {
		armed = false;
		return;
	}
	reported = *mask;
	report_errno = 0;
	armed = true;
}

/* Run bind_child_to_cpu() for child @childno, whose task reports the
 * CPUs of @allowed, a bit for each of CPUs 0 to 63, or fails with @err.
 * Returns the CPU it pinned the child to, or -1 if it pinned nothing. */
static int pin(unsigned long long allowed, int err, unsigned int childno)
{
	unsigned int cpu;

	CPU_ZERO(&reported);
	for (cpu = 0; cpu < 64; cpu++) {
		if (allowed & (1ULL << cpu))
			CPU_SET(cpu, &reported);
	}
	report_errno = err;
	CPU_ZERO(&pinned);
	pins = 0;
	pids[childno] = FAKE_FORK_PID(childno);

	bind_child_to_cpu(children[childno], childno);

	if (pins == 0)
		return -1;
	if (pins != 1 || CPU_COUNT(&pinned) != 1 ||
	    pinned_pid != FAKE_FORK_PID(childno))
		BUG("bind cpu: the pin was not one CPU, once, for the child's pid");
	for (cpu = 0; cpu < CPU_SETSIZE; cpu++) {
		if (CPU_ISSET(cpu, &pinned))
			return cpu;
	}
	return -1;
}

void bind_cpu_self_check(void);
void bind_cpu_self_check(void)
{
	/* The CPU is the childno % n-th of the n CPUs the task may run on. */
	static const struct {
		unsigned long long allowed;
		unsigned int childno;
		int cpu;
	} cases[] = {
		/* taskset -c 0-3 on a host of 64 CPUs: the children wrap
		 * around its four. */
		{ 0xf, 0, 0 },
		{ 0xf, 3, 3 },
		{ 0xf, 5, 1 },
		{ 0xf, 15, 3 },
		/* a cpuset that does not start at CPU 0 */
		{ 0xf00, 0, 8 },
		{ 0xf00, 6, 10 },
		/* a sparse mask, and a single CPU */
		{ 1ULL << 2 | 1ULL << 5 | 1ULL << 63, 4, 5 },
		{ 1ULL << 63, 9, 63 },
		/* the whole host: one CPU for each child */
		{ ~0ULL, 11, 11 },
	};
	unsigned int i;

	fake_parent_reset();
	/* The host these masks are carved from, which the pick must not
	 * look at. */
	num_online_cpus = 64;
	no_bind_to_cpu = false;
	armed = true;

	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		int cpu = pin(cases[i].allowed, 0, cases[i].childno);

		if (cpu != cases[i].cpu) {
			fprintf(stderr, "bind cpu: mask %#llx, child %u: pinned to %d, want %d\n",
				cases[i].allowed, cases[i].childno, cpu,
				cases[i].cpu);
			BUG("bind cpu: a child was not pinned inside its inherited mask");
		}
	}

	/* A mask that cannot be read pins nothing, and nor does an empty
	 * one, which has no CPU to pick. */
	if (pin(0xf, EINVAL, 1) != -1)
		BUG("bind cpu: pinned a child whose mask could not be read");
	if (pin(0, 0, 1) != -1)
		BUG("bind cpu: pinned a child to a CPU out of an empty mask");

	/* A run that does not pin its children asks nothing and pins nothing. */
	no_bind_to_cpu = true;
	if (pin(0xf, 0, 2) != -1)
		BUG("bind cpu: pinned a child of a run that does not pin");

	/* The grandchild's capture, taken before the pin in child
	 * init, keeps the inherited mask whole; a mask that cannot
	 * be read captures nothing. */
	no_bind_to_cpu = false;
	CPU_ZERO(&reported);
	CPU_SET(8, &reported);
	CPU_SET(9, &reported);
	CPU_SET(10, &reported);
	CPU_SET(11, &reported);
	report_errno = 0;
	grandchild_capture_affinity();
	{
		cpu_set_t captured;

		if (pin(0xf00, 0, 1) < 0 ||
		    !grandchild_captured_affinity(&captured) ||
		    CPU_COUNT(&captured) != 4 || !CPU_ISSET(11, &captured))
			BUG("bind cpu: the capture did not survive the pin");
		report_errno = EINVAL;
		grandchild_capture_affinity();
		if (grandchild_captured_affinity(&captured))
			BUG("bind cpu: an unreadable mask was captured");
		report_errno = 0;
	}

	armed = false;
	/* Real again, for the suites that fork. */
	grandchild_capture_affinity();
	no_bind_to_cpu = false;
	num_online_cpus = 0;
	fake_parent_reset();
}
