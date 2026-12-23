/*
 * Self-check for the cap-drop oracle (child/child-capdrop-oracle.c).  Its
 * bpf, mount and SO_RCVBUFFORCE probes count any refusal but EPERM and
 * EACCES as an anomaly, but once a seccomp filter of the child's own has
 * installed, the filter can fail a probe with any errno, or ENOSYS for a
 * TRACE or USER_NOTIF action nobody answers: then only a success counts,
 * which no filter bpf_gen_seccomp() builds can forge.  The probes' calls
 * are answered here, syscall() through landlock_test.c's seam and
 * setsockopt() through alg_restrict_test.c's.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "child-api.h"	/* capdrop_oracle_tick, capdrop_oracle_capture_init_ns_anchors */
#include "debug.h"	/* BUG */
#include "net.h"	/* seccomp_own_filter */
#include "shm.h"	/* shm->stats */

extern bool (*fake_syscall)(long number, const unsigned long a[6],
			    long *ret);	/* landlock_test.c */
extern int (*fake_setsockopt)(int fd, int level, int optname);	/* alg_restrict_test.c */

/* What each probe's call returns, -errno or 0 for a success, and how many
 * probes have run. */
static long answer_bpf, answer_mount, answer_sockopt;
static unsigned int probes;

static bool answer_probe(long number, const unsigned long a[6], long *ret)
{
	(void) a;
	switch (number) {
	case __NR_capget:
		/* A failed self-read, which the oracle ignores. */
		*ret = -ENOSYS;
		return true;
	case __NR_bpf:
		probes++;
		/* A success hands back an fd, which the probe closes. */
		*ret = answer_bpf < 0 ? answer_bpf : open("/dev/null", O_RDONLY);
		return true;
	case __NR_mount:
		probes++;
		*ret = answer_mount;
		return true;
	default:
		return false;
	}
}

static int answer_rcvbufforce(int fd, int level, int optname)
{
	(void) fd;
	if (level != SOL_SOCKET || optname != SO_RCVBUFFORCE)
		BUG("capdrop: a setsockopt other than SO_RCVBUFFORCE");
	probes++;
	return (int) answer_sockopt;
}

/* The anomalies sampled ticks count while the bpf, mount and
 * SO_RCVBUFFORCE probes get the answers given, over eight samples. */
static unsigned long anomalies(long bpf, long mount, long sockopt)
{
	unsigned long before = shm->stats.oracle.capdrop_oracle_anomalies;
	unsigned int tick;

	answer_bpf = bpf;
	answer_mount = mount;
	answer_sockopt = sockopt;
	probes = 0;
	fake_syscall = answer_probe;
	fake_setsockopt = answer_rcvbufforce;
	for (tick = 0; tick < (1u << 22) && probes < 3 * 8; tick++)
		capdrop_oracle_tick();
	fake_syscall = NULL;
	fake_setsockopt = NULL;
	if (probes < 3 * 8)
		BUG("capdrop: the oracle never sampled its probes");
	return shm->stats.oracle.capdrop_oracle_anomalies - before;
}

void capdrop_oracle_self_check(void);
void capdrop_oracle_self_check(void)
{
	/* The mount probe runs only in the mount namespace stamped here. */
	capdrop_oracle_capture_init_ns_anchors();

	seccomp_own_filter = false;
	if (anomalies(-EPERM, -EACCES, -EPERM) != 0)
		BUG("capdrop: the refusals a dropped child gets were counted");
	if (anomalies(-EINVAL, -EPERM, -EPERM) == 0 ||
	    anomalies(-EPERM, -EINVAL, -EPERM) == 0 ||
	    anomalies(-EPERM, -EPERM, -EINVAL) == 0)
		BUG("capdrop: a refusal the kernel would not give a dropped child was not counted");

	seccomp_own_filter = true;
	if (anomalies(-EINVAL, -EINVAL, -EINVAL) != 0 ||
	    anomalies(-ENOSYS, -ENOSYS, -ENOSYS) != 0 ||
	    anomalies(-4095, -4095, -4095) != 0)
		BUG("capdrop: a refusal a seccomp filter of the child's own can give was counted");
	if (anomalies(0, -EPERM, -EPERM) == 0 ||
	    anomalies(-EPERM, 0, -EPERM) == 0 ||
	    anomalies(-EPERM, -EPERM, 0) == 0)
		BUG("capdrop: a success under a seccomp filter of the child's own was not counted");
	seccomp_own_filter = false;
}
