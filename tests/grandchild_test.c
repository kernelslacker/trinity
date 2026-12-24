/*
 * The race grandchild harness on real forks: containment proved by a
 * tracked page that faults and an inherited fd that is gone, signal
 * state repaired after a fuzzed parent, the kill and the group
 * cleanup, the abandoned slot, the cap and the debit, and each
 * customer's deterministic prologue.  No bursts against the
 * kernel: prologues are bounded, and only an allowlisted host
 * refusal skips one, with its reason.
 */

#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "arch.h"		/* NATIVE_AUDIT_ARCH */
#include "child.h"
#include "debug.h"
#include "fake_parent.h"
#include "grandchild.h"
#include "grandchild-internal.h"	/* GC_TIMER_SLACK_NS */
#include "pre_crash_ring.h"
#include "race-internal.h"
#include "shm.h"
#include "utils.h"

#include "kernel/audit.h"
#include "kernel/seccomp.h"

void fake_track_region(unsigned long addr, unsigned long size);
void fake_untrack_regions(void);

#define GC_CHECK(cond) \
	do { \
		if (!(cond)) { \
			fprintf(stderr, "grandchild: line %u: %s\n", \
				__LINE__, #cond); \
			BUG("grandchild: a harness case failed, see above"); \
		} \
	} while (0)

static const enum race_counter test_causal[] = { RC_MM_FAULTS };

#define TEST_OPS(ops, fn) \
	static const struct race_customer_ops ops = { \
		.id = RACE_CUSTOMER_MM, .name = #ops, .run = fn, \
		.causal = test_causal, .nr_causal = 1, \
	}

static enum grandchild_outcome run_body(const struct race_customer_ops *ops,
					void *arg, unsigned int kill_ms,
					struct grandchild_result *result)
{
	struct grandchild_options opts = {
		.burst_ms = 0, .kill_ms = kill_ms, .reap_ms = 500,
		.claim_cap = false, .arg = arg,
	};

	return grandchild_run(NULL, ops, 0x5eed, &opts, result);
}

/* A pidfd opened while the task lives, so its exit is this task's
 * and not a reused pid's: kill(pid, 0) on a busy host can name a
 * stranger.  -1 where the kernel has no pidfd_open. */
static int test_pidfd(pid_t pid)
{
#ifdef __NR_pidfd_open
	return (int)syscall(__NR_pidfd_open, pid, 0);
#else
	(void)pid;
	return -1;
#endif
}

static bool pidfd_exited(int fd, int ms)
{
	struct pollfd pfd = { .fd = fd, .events = POLLIN };

	return poll(&pfd, 1, ms) > 0 && (pfd.revents & POLLIN);
}

static enum race_body_result body_clean(struct race_ctx *ctx)
{
	ctx->report->ready = 1;
	return RACE_BODY_OK;
}
TEST_OPS(ops_clean, body_clean);

static __attribute__((no_sanitize("address")))
unsigned char load_byte(volatile unsigned char *addr)
{
	return *addr;
}

static enum race_body_result body_touch_arg(struct race_ctx *ctx)
{
	ctx->report->ready = 1;
	(void)load_byte(ctx->arg);
	return RACE_BODY_OK;
}
TEST_OPS(ops_touch, body_touch_arg);

static enum race_body_result body_fd_gone(struct race_ctx *ctx)
{
	int fd = (int)(intptr_t)ctx->arg;

	ctx->report->ready = 1;
	if (fcntl(fd, F_GETFD) != -1 || errno != EBADF)
		return RACE_BODY_PROLOGUE_FAILED;
	if (fcntl(0, F_GETFD) < 0 || fcntl(1, F_GETFD) < 0 ||
	    fcntl(2, F_GETFD) < 0)
		return RACE_BODY_PROLOGUE_FAILED;
	return RACE_BODY_OK;
}
TEST_OPS(ops_fd, body_fd_gone);

/* The guard's touches cost no rt_sigprocmask: one per touch is the
 * hottest syscall of the mm customer's loop, 1536 a round.  The first
 * fault runs with the mask still readable, and it must be as the touch
 * found it; then rt_sigprocmask kills the grandchild, and the rest run
 * under that. */
#define GUARD_TOUCHES	64

static enum race_body_result body_guarded_touches(struct race_ctx *ctx)
{
	struct sock_filter insns[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			 offsetof(struct seccomp_data, arch)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, NATIVE_AUDIT_ARCH, 1, 0),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			 offsetof(struct seccomp_data, nr)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_rt_sigprocmask, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_THREAD),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};
	struct sock_fprog prog = { .len = ARRAY_SIZE(insns), .filter = insns };
	struct race_range range;
	unsigned char *pages;
	sigset_t mask;
	unsigned int i;

	ctx->report->ready = 1;
	/* The first page faults, the second does not. */
	pages = mmap(NULL, 2 * page_size, PROT_NONE,
		     MAP_ANON | MAP_PRIVATE, -1, 0);
	if (pages == MAP_FAILED ||
	    mprotect(pages + page_size, page_size,
		     PROT_READ | PROT_WRITE) != 0)
		return RACE_BODY_PROLOGUE_FAILED;
	range.lo = (uintptr_t)pages;
	range.hi = range.lo + page_size;
	if (!race_fault_guard_install(&range, 1))
		return RACE_BODY_PROLOGUE_FAILED;

	if (!race_touch(pages, true) ||
	    sigprocmask(SIG_BLOCK, NULL, &mask) != 0 || !sigisemptyset(&mask))
		return RACE_BODY_PROLOGUE_FAILED;
	race_count(ctx, RC_MM_FAULTS, 1);

	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
	    prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0)
		return race_setup_failed(ctx, errno);
	for (i = 0; i < GUARD_TOUCHES; i++) {
		if (!race_touch(pages + i, (i & 1) != 0))
			return RACE_BODY_PROLOGUE_FAILED;
		race_count(ctx, RC_MM_FAULTS, 1);
		if (race_touch(pages + page_size + i, (i & 1) != 0))
			return RACE_BODY_PROLOGUE_FAILED;
	}
	return RACE_BODY_OK;
}
TEST_OPS(ops_guarded, body_guarded_touches);

static void check_fault_guard(void)
{
	struct grandchild_result result;
	enum grandchild_outcome outcome;

	outcome = run_body(&ops_guarded, NULL, 2000, &result);
	if (outcome == GRANDCHILD_SETUP_FAILED) {
		/* No filter to be had here: the first fault's mask check
		 * ran before it was asked for. */
		GC_CHECK(result.report.setup_stage == GC_STAGE_CUSTOMER);
		GC_CHECK(result.report.setup_errno == EPERM ||
			 result.report.setup_errno == EACCES ||
			 result.report.setup_errno == EINVAL ||
			 result.report.setup_errno == ENOSYS);
		printf("(no seccomp filter, skipping the guarded touch syscall count) ");
		return;
	}
	if (outcome != GRANDCHILD_CLEAN)
		fprintf(stderr, "grandchild: guarded touches outcome %d signo %d "
			"(SIGSYS is %d)\n", outcome, result.signo, SIGSYS);
	GC_CHECK(outcome == GRANDCHILD_CLEAN);
	GC_CHECK(result.report.counters[RC_MM_FAULTS] == GUARD_TOUCHES + 1);
}

static void check_containment(void)
{
	struct grandchild_result result;
	unsigned char *page;
	int fd;

	register_loaded_image_segments();
	GC_CHECK(image_segments_complete());

	/* A tracked shared page is unmapped, so touching it is the
	 * SIGSEGV containment exists to produce. */
	page = mmap(NULL, page_size, PROT_READ | PROT_WRITE,
		    MAP_ANON | MAP_SHARED, -1, 0);
	GC_CHECK(page != MAP_FAILED);
	page[0] = 1;
	fake_track_region((unsigned long)page, page_size);
	GC_CHECK(run_body(&ops_touch, page, 2000, &result) ==
		 GRANDCHILD_SIGNALLED);
	GC_CHECK(result.signo == SIGSEGV);
	GC_CHECK(result.report.regions_unmapped >= 1);
	GC_CHECK(page[0] == 1);
	fake_untrack_regions();

	/* A holed extent may hold anything by now, so containment
	 * leaves it: the same touch is clean. */
	fake_track_region((unsigned long)page, page_size);
	mark_shared_region_holed((unsigned long)page, page_size);
	GC_CHECK(run_body(&ops_touch, page, 2000, &result) ==
		 GRANDCHILD_CLEAN);
	fake_untrack_regions();
	(void)munmap(page, page_size);

	/* Every inherited fd past stdio is closed. */
	fd = memfd_create("grandchild-test", MFD_CLOEXEC);
	GC_CHECK(fd >= 3);
	GC_CHECK(run_body(&ops_fd, (void *)(intptr_t)fd, 2000, &result) ==
		 GRANDCHILD_CLEAN);
	GC_CHECK(fcntl(fd, F_GETFD) >= 0);
	close(fd);
}

static bool disposition_is(int signo, void (*handler)(int))
{
	struct sigaction sa;

	return sigaction(signo, NULL, &sa) == 0 && sa.sa_handler == handler;
}

static enum race_body_result body_signal_state(struct race_ctx *ctx)
{
	sigset_t mask;
	stack_t altstack;
	int pdeathsig = 0;

	ctx->report->ready = 1;
	if (!disposition_is(SIGSEGV, SIG_DFL) ||
	    !disposition_is(SIGBUS, SIG_DFL) ||
	    !disposition_is(SIGCHLD, SIG_DFL) ||
	    !disposition_is(SIGALRM, SIG_DFL) ||
	    !disposition_is(SIGUSR1, SIG_IGN) ||
	    !disposition_is(SIGPIPE, SIG_IGN) ||
	    !disposition_is(SIGRTMIN, SIG_IGN))
		return RACE_BODY_PROLOGUE_FAILED;
	if (sigprocmask(SIG_BLOCK, NULL, &mask) != 0 || !sigisemptyset(&mask))
		return RACE_BODY_PROLOGUE_FAILED;
	if (sigaltstack(NULL, &altstack) != 0 ||
	    !(altstack.ss_flags & SS_DISABLE))
		return RACE_BODY_PROLOGUE_FAILED;
	if (getpgid(0) != getpid())
		return RACE_BODY_PROLOGUE_FAILED;
	if (prctl(PR_GET_PDEATHSIG, &pdeathsig) != 0 || pdeathsig != SIGKILL)
		return RACE_BODY_PROLOGUE_FAILED;
	/* Dumpable off, the coredump gate, and the pipe core's special
	 * limit of 1 behind it where the hard limit allows one. */
	if (prctl(PR_GET_DUMPABLE) != 0)
		return RACE_BODY_PROLOGUE_FAILED;
	{
		struct rlimit core;

		if (getrlimit(RLIMIT_CORE, &core) != 0 ||
		    (core.rlim_max >= 1 && core.rlim_cur != 1))
			return RACE_BODY_PROLOGUE_FAILED;
	}
	return RACE_BODY_OK;
}
TEST_OPS(ops_signals, body_signal_state);

static void dummy_handler(int signo)
{
	(void)signo;
}

/* Run @fn in a fork of its own, so fuzzed process state cannot
 * pollute the test binary, and answer its exit code. */
static int in_intermediate(int (*fn)(void *), void *arg)
{
	int status;
	pid_t pid = fork();

	GC_CHECK(pid >= 0);
	if (pid == 0)
		_exit(fn(arg));
	GC_CHECK(waitpid_eintr(pid, &status, 0) == pid);
	return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static int fuzzed_parent(void *arg)
{
	struct grandchild_result result;
	static unsigned char stack_mem[65536];
	struct sigaction sa;
	stack_t altstack;
	sigset_t set;

	(void)arg;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = dummy_handler;
	sigemptyset(&sa.sa_mask);
	(void)sigaction(SIGSEGV, &sa, NULL);
	(void)sigaction(SIGBUS, &sa, NULL);
	(void)sigaction(SIGUSR1, &sa, NULL);
	(void)sigaction(SIGALRM, &sa, NULL);
	(void)signal(SIGCHLD, SIG_IGN);
	(void)signal(SIGPIPE, SIG_DFL);
	altstack.ss_sp = stack_mem;
	altstack.ss_size = sizeof(stack_mem);
	altstack.ss_flags = 0;
	(void)sigaltstack(&altstack, NULL);
	sigemptyset(&set);
	sigaddset(&set, SIGUSR2);
	sigaddset(&set, SIGWINCH);
	(void)sigprocmask(SIG_BLOCK, &set, NULL);
	(void)prctl(PR_SET_DUMPABLE, 1);

	/* SIGCHLD ignored here, which would autoreap the status away
	 * if the harness did not repair it before the fork. */
	return run_body(&ops_signals, NULL, 2000, &result) ==
		GRANDCHILD_CLEAN ? 0 : 1;
}

static enum race_body_result body_pause(struct race_ctx *ctx)
{
	ctx->report->ready = 1;
	for (;;)
		pause();
	return RACE_BODY_OK;
}
TEST_OPS(ops_pause, body_pause);

static enum race_body_result body_abort(struct race_ctx *ctx)
{
	ctx->report->ready = 1;
	race_count(ctx, RC_MM_FAULTS, 7);
	abort();
}
TEST_OPS(ops_abort, body_abort);

static void check_kill_and_counters(void)
{
	struct grandchild_result result;
	unsigned int group_kills = fake_group_kills;

	GC_CHECK(in_intermediate(fuzzed_parent, NULL) == 0);

	/* A pausing body is killed at the bound and reaped, its group
	 * kill real through the seam this suite sets. */
	GC_CHECK(run_body(&ops_pause, NULL, 150, &result) ==
		 GRANDCHILD_TIMED_OUT);
	GC_CHECK(result.signo == SIGKILL);
	GC_CHECK(fake_group_kills > group_kills);
	GC_CHECK(result.wall_ns < 2000000000ULL);

	/* The page survives a crash, which a pipe would not. */
	GC_CHECK(run_body(&ops_abort, NULL, 2000, &result) ==
		 GRANDCHILD_SIGNALLED);
	GC_CHECK(result.signo == SIGABRT);
	GC_CHECK(result.report.counters[RC_MM_FAULTS] == 7);
	GC_CHECK(result.report.ready);
}

/* The fork's slack as contain() left it, then its default, which the
 * fork took from the caller's slack at the fork; raw calls, as glibc's
 * prctl() hands the value back as an int. */
static enum race_body_result body_sleep_slack(struct race_ctx *ctx)
{
	unsigned int i;

	ctx->report->ready = 1;
	if (syscall(SYS_prctl, PR_GET_TIMERSLACK, 0, 0, 0, 0) !=
	    (long)GC_TIMER_SLACK_NS)
		return RACE_BODY_PROLOGUE_FAILED;
	(void)prctl(PR_SET_TIMERSLACK, 0, 0, 0, 0);
	if (syscall(SYS_prctl, PR_GET_TIMERSLACK, 0, 0, 0, 0) !=
	    (long)GC_TIMER_SLACK_NS)
		return RACE_BODY_PROLOGUE_FAILED;
	for (i = 0; i < 5; i++)
		race_sleep_ms(1);
	return RACE_BODY_OK;
}
TEST_OPS(ops_slack, body_sleep_slack);

/* A slack a fuzzed /proc/self/timerslack_ns write left on the caller. */
#define FUZZED_SLACK_NS	(1UL << 62)

static int slack_parent(void *arg)
{
	struct grandchild_result result;

	(void)arg;
	if (prctl(PR_SET_TIMERSLACK, FUZZED_SLACK_NS, 0, 0, 0) != 0)
		return 2;
	if (run_body(&ops_slack, NULL, 2000, &result) != GRANDCHILD_CLEAN)
		return 1;
	return syscall(SYS_prctl, PR_GET_TIMERSLACK, 0, 0, 0, 0) ==
		(long)FUZZED_SLACK_NS ? 0 : 3;
}

/* The op runs its fork and its own waits at the kernel's default slack
 * whatever the caller's, and hands the caller its slack back. */
static void check_timer_slack(void)
{
	int ret = in_intermediate(slack_parent, NULL);

	if (ret != 0)
		fprintf(stderr, "grandchild: slack parent exit %d\n", ret);
	GC_CHECK(ret == 0);
}

struct group_stamp {
	pid_t helper;
	uint32_t ack;
};

/* Fork a pausing helper in the grandchild's group, name it, and
 * exit clean once the test holds its pidfd: only the harness's
 * group kill on a clean terminal path can end the helper.  No
 * PDEATHSIG, which fork clears and the helper never arms. */
static enum race_body_result body_group(struct race_ctx *ctx)
{
	struct group_stamp *stamp = ctx->arg;
	uint64_t deadline = mono_ns() + 2000000000ULL;
	pid_t helper = fork();

	if (helper < 0)
		return RACE_BODY_PROLOGUE_FAILED;
	if (helper == 0) {
		for (;;)
			pause();
	}
	__atomic_store_n(&stamp->helper, helper, __ATOMIC_RELEASE);
	ctx->report->ready = 1;
	while (!__atomic_load_n(&stamp->ack, __ATOMIC_ACQUIRE)) {
		if (mono_ns() >= deadline)
			return RACE_BODY_PROLOGUE_FAILED;
		race_sleep_ms(1);
	}
	return RACE_BODY_OK;
}
TEST_OPS(ops_group, body_group);

static void check_group_cleanup(void)
{
	struct group_stamp *stamp = mmap(NULL, page_size,
					 PROT_READ | PROT_WRITE,
					 MAP_ANON | MAP_SHARED, -1, 0);
	pid_t intermediate, helper = 0;
	unsigned int i;
	int status, fd;

	GC_CHECK(stamp != MAP_FAILED);
	intermediate = fork();
	GC_CHECK(intermediate >= 0);
	if (intermediate == 0) {
		struct grandchild_result result;

		_exit(run_body(&ops_group, stamp, 3000, &result) ==
		      GRANDCHILD_CLEAN ? 0 : 1);
	}
	for (i = 0; i < 500 && helper == 0; i++) {
		helper = __atomic_load_n(&stamp->helper, __ATOMIC_ACQUIRE);
		if (helper == 0)
			race_sleep_ms(10);
	}
	GC_CHECK(helper > 0);
	fd = test_pidfd(helper);
	__atomic_store_n(&stamp->ack, 1, __ATOMIC_RELEASE);
	GC_CHECK(waitpid_eintr(intermediate, &status, 0) == intermediate);
	GC_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	if (fd < 0) {
		printf("grandchild: group cleanup skipped, no pidfd\n");
	} else {
		GC_CHECK(pidfd_exited(fd, 2000));
		close(fd);
	}
	(void)munmap(stamp, page_size);
}

static enum race_body_result body_stamp_and_pause(struct race_ctx *ctx)
{
	pid_t *stamp = ctx->arg;

	__atomic_store_n(stamp, getpid(), __ATOMIC_RELEASE);
	ctx->report->ready = 1;
	for (;;)
		pause();
	return RACE_BODY_OK;
}
TEST_OPS(ops_stamp, body_stamp_and_pause);

/* PDEATHSIG: killing the intermediate parent takes the grandchild
 * with it, rather than leaving it reparented and pausing.  Proved
 * by a pidfd opened while it lived, never a bare pid probe. */
static void check_dead_parent(void)
{
	pid_t *stamp = mmap(NULL, page_size, PROT_READ | PROT_WRITE,
			    MAP_ANON | MAP_SHARED, -1, 0);
	pid_t intermediate, grandchild = 0;
	unsigned int i;
	int status, fd;

	GC_CHECK(stamp != MAP_FAILED);
	intermediate = fork();
	GC_CHECK(intermediate >= 0);
	if (intermediate == 0) {
		struct grandchild_result result;

		(void)run_body(&ops_stamp, stamp, 5000, &result);
		_exit(1);
	}
	for (i = 0; i < 500 && grandchild == 0; i++) {
		grandchild = __atomic_load_n(stamp, __ATOMIC_ACQUIRE);
		if (grandchild == 0)
			race_sleep_ms(10);
	}
	GC_CHECK(grandchild > 0);
	fd = test_pidfd(grandchild);
	GC_CHECK(kill(intermediate, SIGKILL) == 0);
	GC_CHECK(waitpid_eintr(intermediate, &status, 0) == intermediate);
	if (fd < 0) {
		printf("grandchild: dead parent skipped, no pidfd\n");
	} else {
		GC_CHECK(pidfd_exited(fd, 2000));
		close(fd);
	}
	(void)munmap(stamp, page_size);
}

static void check_abandoned_and_cap(void)
{
	struct grandchild_result result;
	struct grandchild_options opts = {
		.burst_ms = 0, .kill_ms = 2000, .reap_ms = 500,
		.claim_cap = true,
	};
	uint64_t now_ms = mono_ns() / 1000000ULL;
	pid_t held = fake_hold_task(0);
	unsigned int i;

	/* No D-state fixture exists and SIGKILL takes a stopped task,
	 * so a live pid stands in for the unreapable one: the slot
	 * refuses a run, then the retry reaps it once it dies.  A
	 * planted pid incurred no debit, so its reap repays none. */
	grandchild_plant_abandoned_for_test(held, -1);
	grandchild_retry_abandoned();	/* live: one observation, no wait */
	GC_CHECK(run_body(&ops_clean, NULL, 2000, &result) ==
		 GRANDCHILD_ABANDONED);
	GC_CHECK(kill(held, SIGKILL) == 0);
	GC_CHECK(run_body(&ops_clean, NULL, 2000, &result) ==
		 GRANDCHILD_CLEAN);
	GC_CHECK(shm->race_unreapable_debit == 0);

	/* One grandchild per eight CPUs, never zero, a quarter of
	 * the fleet, and the slots there are.  No canary floor. */
	max_children = 4096;
	GC_CHECK(grandchild_inflight_cap(1) == 1);
	GC_CHECK(grandchild_inflight_cap(7) == 1);
	GC_CHECK(grandchild_inflight_cap(8) == 1);
	GC_CHECK(grandchild_inflight_cap(16) == 2);
	GC_CHECK(grandchild_inflight_cap(128) == 16);
	GC_CHECK(grandchild_inflight_cap(100000) == RACE_INFLIGHT_MAX);
	max_children = 16;
	GC_CHECK(grandchild_inflight_cap(128) == 4);
	max_children = 1;
	GC_CHECK(grandchild_inflight_cap(128) == 1);
	max_children = FAKE_NR_CHILDREN;

	/* Every slot leased: denied, and a random child's cooldown
	 * re-answers it without a scan even once a lease has expired.
	 * Past the cooldown the expired lease is stolen and released
	 * again after the run. */
	for (i = 0; i < RACE_INFLIGHT_MAX; i++)
		shm->race_inflight[i] = ((now_ms + 3000) << 24) | 12345;
	GC_CHECK(grandchild_run(NULL, &ops_clean, 1, &opts, &result) ==
		 GRANDCHILD_CAP_DENIED);
	shm->race_inflight[0] = ((now_ms - 1) << 24) | 12345;
	GC_CHECK(grandchild_run(NULL, &ops_clean, 1, &opts, &result) ==
		 GRANDCHILD_CAP_DENIED);
	race_sleep_ms(100);
	GC_CHECK(grandchild_run(NULL, &ops_clean, 1, &opts, &result) ==
		 GRANDCHILD_CLEAN);
	memset(shm->race_inflight, 0, sizeof(shm->race_inflight));

	/* The non-expiring debit at its bound refuses a run the cap
	 * would admit, and names the debit it refused on. */
	shm->race_unreapable_debit = GRANDCHILD_DEBIT_MAX;
	GC_CHECK(run_body(&ops_clean, NULL, 2000, &result) ==
		 GRANDCHILD_DEBIT_DENIED);
	GC_CHECK(result.unreapable_debit == GRANDCHILD_DEBIT_MAX);
	shm->race_unreapable_debit = 0;
}

static void role_count(struct race_thread *t, unsigned int round)
{
	(void)round;
	race_count(t->ctx, RC_MM_FAULTS, 1);
}

static enum race_body_result body_roles(struct race_ctx *ctx)
{
	static const struct race_role roles[] = {
		{ role_count, true }, { role_count, true },
		{ role_count, true }, { role_count, true },
	};

	ctx->report->ready = 1;
	ctx->burst_ms = 2000;
	ctx->pin_roles = true;
	return race_run_roles(ctx, roles, 4, NULL, 5) == 0
		? RACE_BODY_OK : RACE_BODY_PROLOGUE_FAILED;
}
TEST_OPS(ops_roles, body_roles);

static enum race_body_result body_prologue_failed(struct race_ctx *ctx)
{
	ctx->report->ready = 1;
	return race_prologue_failed(ctx, (int)(intptr_t)ctx->arg);
}
TEST_OPS(ops_prologue_failed, body_prologue_failed);

static enum race_body_result body_prologue_failed_late(struct race_ctx *ctx)
{
	ctx->report->ready = 1;
	while (!race_past_hard_deadline(ctx))
		race_sleep_ms(1);
	return race_prologue_failed(ctx, (int)(intptr_t)ctx->arg);
}
TEST_OPS(ops_prologue_failed_late, body_prologue_failed_late);

static enum race_body_result body_prologue_failed_near(struct race_ctx *ctx)
{
	ctx->report->ready = 1;
	while (race_hard_remaining_ms(ctx) > 1)
		race_sleep_ms(1);
	return race_prologue_failed(ctx, (int)(intptr_t)ctx->arg);
}
TEST_OPS(ops_prologue_failed_near, body_prologue_failed_near);

/*
 * A prologue that came up short is the customer's bad exit, unless the
 * host refused something (a setup failure for that errno) or the hard
 * deadline has gone, or is a millisecond away, which is a setup failure for
 * ETIMEDOUT whatever stopped it: the waits clip to the deadline in whole
 * milliseconds, so a prologue can give up that much short of it.
 */
static void check_prologue_failed(void)
{
	static const struct {
		int err;
		enum grandchild_outcome outcome;
	} early[] = {
		{ 0, GRANDCHILD_PROLOGUE_FAILED },
		{ EINVAL, GRANDCHILD_PROLOGUE_FAILED },
		{ ENOMEM, GRANDCHILD_SETUP_FAILED },
		{ EPERM, GRANDCHILD_SETUP_FAILED },
	};
	static const int late[] = { 0, EINVAL, ENOMEM };
	struct grandchild_result result;
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(early); i++) {
		GC_CHECK(run_body(&ops_prologue_failed,
				  (void *)(intptr_t)early[i].err, 2000,
				  &result) == early[i].outcome);
		if (early[i].outcome == GRANDCHILD_SETUP_FAILED) {
			GC_CHECK(result.report.setup_stage == GC_STAGE_CUSTOMER);
			GC_CHECK(result.report.setup_errno == early[i].err);
		}
	}
	/* A kill 150 ms out leaves the body about 50 ms, which it waits
	 * out before it fails. */
	for (i = 0; i < ARRAY_SIZE(late); i++) {
		GC_CHECK(run_body(&ops_prologue_failed_late,
				  (void *)(intptr_t)late[i], 150,
				  &result) == GRANDCHILD_SETUP_FAILED);
		GC_CHECK(result.report.setup_stage == GC_STAGE_CUSTOMER);
		GC_CHECK(result.report.setup_errno == ETIMEDOUT);
		GC_CHECK(run_body(&ops_prologue_failed_near,
				  (void *)(intptr_t)late[i], 150,
				  &result) == GRANDCHILD_SETUP_FAILED);
		GC_CHECK(result.report.setup_stage == GC_STAGE_CUSTOMER);
		GC_CHECK(result.report.setup_errno == ETIMEDOUT);
	}
}

/*
 * A budget that runs out mid-prologue is no bad exit.  The harness keeps
 * 100 ms of the kill for teardown, so a kill just past that leaves the
 * grandchild a few milliseconds, and stepping it moves the hard
 * deadline through the prologues whose loops stop on it: the counters
 * they leave short are a host out of time, not a customer broken.  Where
 * it lands is the host's, so only the outcome is held, at every step.
 * The seccomp customer's is held further: the hard deadline stops its
 * supervisor with the worker blocked in a notification no one answers,
 * and a join that waits that out ends the grandchild by the timeout
 * exit, which the op counts as a bad exit as well.
 */
static void check_spent_budget(void)
{
	static const struct {
		const struct race_customer_ops *ops;
		bool no_timeout;
	} customers[] = {
		{ &race_futex_ops, false },
		{ &race_lifecycle_ops, false },
		{ &race_seccomp_ops, true },
	};
	struct grandchild_result result;
	unsigned int i, kill_ms, attempt;

	for (i = 0; i < ARRAY_SIZE(customers); i++) {
		for (kill_ms = 101; kill_ms <= 140; kill_ms++) {
			enum grandchild_outcome outcome;

			/* A wedged join times out every time; a host that
			 * stalled the grandchild past the kill does it once. */
			for (attempt = 0; attempt < 3; attempt++) {
				outcome = run_body(customers[i].ops, NULL,
						   kill_ms, &result);
				if (!customers[i].no_timeout ||
				    outcome != GRANDCHILD_TIMED_OUT)
					break;
			}
			if (outcome != GRANDCHILD_PROLOGUE_FAILED &&
			    !(customers[i].no_timeout &&
			      outcome == GRANDCHILD_TIMED_OUT))
				continue;
			fprintf(stderr, "grandchild: %s killed at %u ms: a "
				"prologue out of budget is a bad exit "
				"(outcome %d)\n", customers[i].ops->name,
				kill_ms, outcome);
			BUG("grandchild: a prologue out of budget failed");
		}
	}
}

/*
 * A burst worker that is blocked in a notification when the supervisor stops
 * at the hard deadline has nobody to answer it, and the join waits out its
 * grace on it and leaves by the timeout exit.  In a run nothing keeps the
 * supervisor from being a few microseconds late to its last reply, or from
 * taking one more EINTR, so the staging is the clock's: once the burst has
 * served enough notifications, the supervisor's next loop check holds for
 * long enough for the worker's next call to be waiting, and from then on
 * every thread reads the clock past the hard deadline.  The signaller's one
 * last SIGUSR1 can still interrupt the worker, so each trial is a draw: in
 * one of four the worker is rescued and the trial proves nothing.
 */
static struct race_ctx *wedge_ctx;
static uint32_t wedge_flipped;

static bool wedge_clock(clockid_t clk, struct timespec *ts)
{
	struct timespec hold = { 0, 3000000L };
	uint64_t late;

	if (clk != CLOCK_MONOTONIC || wedge_ctx == NULL)
		return false;
	if (!__atomic_load_n(&wedge_flipped, __ATOMIC_ACQUIRE)) {
		if (syscall(SYS_gettid) != getpid() ||
		    race_counter_read(wedge_ctx, RC_SECCOMP_NOTIFS) < 40)
			return false;
		(void)nanosleep(&hold, NULL);
		__atomic_store_n(&wedge_flipped, 1, __ATOMIC_RELEASE);
	}
	late = wedge_ctx->hard_deadline_ns + 1;
	ts->tv_sec = (time_t)(late / 1000000000ULL);
	ts->tv_nsec = (long)(late % 1000000000ULL);
	return true;
}

static enum race_body_result body_burst_wedge(struct race_ctx *ctx)
{
	wedge_ctx = ctx;
	fake_clock_read_hook = wedge_clock;
	return race_seccomp_ops.run(ctx);
}

static void check_burst_wedge(void)
{
	struct race_customer_ops ops = race_seccomp_ops;
	struct grandchild_result result;
	unsigned int trial;

	ops.run = body_burst_wedge;
	for (trial = 0; trial < 6; trial++) {
		struct grandchild_options opts = {
			.burst_ms = 10000, .kill_ms = 400, .reap_ms = 500,
			.claim_cap = false, .arg = NULL,
		};
		enum grandchild_outcome outcome;

		outcome = grandchild_run(NULL, &ops, 0x5eed + trial, &opts,
					 &result);
		if (outcome == GRANDCHILD_CLEAN)
			continue;
		fprintf(stderr, "grandchild: seccomp burst trial %u: a worker "
			"blocked in a notification at the hard deadline ended "
			"the run with outcome %d\n", trial, outcome);
		BUG("grandchild: a burst worker left blocked at the deadline");
	}
}

/*
 * The hard deadline landing on a start barrier: role 1 arrives first and
 * is in its spin's deadline check, its view of the barrier loaded, when
 * role 0 arrives last.  The clock hook stages the two orders.  Role 0's
 * barrier entry, its fourth read after race_run_roles()'s three, waits
 * for role 1's second read, that check.  Release first: the check waits
 * for role 0's burst to start, then reads past the deadline.  Abort
 * first: the check reads past the deadline at once, and role 0's entry,
 * which saw no abort yet, waits for role 1 to have left.  Either way the
 * roles run the round together or not at all; role 0's burst counts a
 * partner that never ran.
 */
enum straddle_order { RELEASE_FIRST, ABORT_FIRST };

static __thread bool straddle_main;
static __thread unsigned int straddle_reads;
static enum straddle_order straddle_order;
static uint64_t straddle_hard_deadline_ns;
static pid_t straddle_partner_tid;
static uint32_t straddle_checking;
static uint32_t straddle_bursting;
static uint32_t straddle_late;
static uint32_t straddle_partner_ran;
static uint32_t straddle_unstaged;

/* On sleeps, not the clock, which the hook would answer itself. */
static bool straddle_await(uint32_t *flag, unsigned int tenths_ms)
{
	struct timespec ts = { 0, 100000L };
	unsigned int i;

	for (i = 0; i < tenths_ms; i++) {
		if (__atomic_load_n(flag, __ATOMIC_ACQUIRE))
			return true;
		(void)nanosleep(&ts, NULL);
	}
	return false;
}

/* Role 1's thread is gone, its abort with it. */
static bool straddle_partner_gone(void)
{
	struct timespec ts = { 0, 100000L };
	unsigned int i;

	for (i = 0; i < 10000; i++) {
		if (syscall(SYS_tgkill, getpid(), straddle_partner_tid, 0) != 0 &&
		    errno == ESRCH)
			return true;
		(void)nanosleep(&ts, NULL);
	}
	return false;
}

static bool straddle_clock(clockid_t clk, struct timespec *ts)
{
	uint64_t late_ns = straddle_hard_deadline_ns + 1;
	unsigned int n;

	if (clk != CLOCK_MONOTONIC)
		return false;
	n = ++straddle_reads;
	if (straddle_main && n == 4) {
		if (!straddle_await(&straddle_checking, 10000))
			__atomic_store_n(&straddle_unstaged, 1, __ATOMIC_RELAXED);
		if (straddle_order == ABORT_FIRST) {
			__atomic_store_n(&straddle_late, 1, __ATOMIC_RELEASE);
			if (!straddle_partner_gone())
				__atomic_store_n(&straddle_unstaged, 1,
						 __ATOMIC_RELAXED);
			return false;
		}
	} else if (!straddle_main && n == 2) {
		straddle_partner_tid = (pid_t)syscall(SYS_gettid);
		__atomic_store_n(&straddle_checking, 1, __ATOMIC_RELEASE);
		if (!straddle_await(straddle_order == RELEASE_FIRST
				    ? &straddle_bursting : &straddle_late, 10000))
			__atomic_store_n(&straddle_unstaged, 1, __ATOMIC_RELAXED);
		__atomic_store_n(&straddle_late, 1, __ATOMIC_RELEASE);
	}
	if (!__atomic_load_n(&straddle_late, __ATOMIC_ACQUIRE))
		return false;
	ts->tv_sec = (time_t)(late_ns / 1000000000ULL);
	ts->tv_nsec = (long)(late_ns % 1000000000ULL);
	return true;
}

static void straddle_lead(struct race_thread *t, unsigned int round)
{
	(void)round;
	__atomic_store_n(&straddle_bursting, 1, __ATOMIC_RELEASE);
	/* Counted, as the grandchild's stderr is /dev/null. */
	if (!straddle_await(&straddle_partner_ran, 2000))
		race_count(t->ctx, RC_MM_FAULTS, 1);
}

static void straddle_partner(struct race_thread *t, unsigned int round)
{
	(void)t;
	(void)round;
	__atomic_store_n(&straddle_partner_ran, 1, __ATOMIC_RELEASE);
}

static enum race_body_result body_straddle(struct race_ctx *ctx)
{
	static const struct race_role roles[] = {
		{ straddle_lead, false }, { straddle_partner, false },
	};
	int err;

	ctx->report->ready = 1;
	ctx->burst_ms = 2000;
	ctx->pin_roles = false;
	straddle_order = (enum straddle_order)(intptr_t)ctx->arg;
	straddle_hard_deadline_ns = ctx->hard_deadline_ns;
	straddle_main = true;
	fake_clock_read_hook = straddle_clock;
	err = race_run_roles(ctx, roles, 2, NULL, 3);
	fake_clock_read_hook = NULL;
	/* Unstaged: the reads before role 0's barrier entry moved. */
	return err == 0 && !straddle_unstaged
		? RACE_BODY_OK : RACE_BODY_PROLOGUE_FAILED;
}
TEST_OPS(ops_straddle, body_straddle);

/*
 * Which setup errnos are a host refusing a customer, per customer.
 * Common: ENOMEM and ENOSPC (memory, shmem), EAGAIN (pids.max,
 * RLIMIT_NPROC, vm.max_map_count), EMFILE and ENFILE (a hard NOFILE
 * under a customer's fd floor, the system table), EPERM and EACCES
 * (a container seccomp, an LSM, Yama).  ENOSYS is a syscall or a
 * config the kernel has not got, where a customer has one to miss;
 * userfaultfd's EOPNOTSUPP is a probed feature mask without the
 * events it requires, epoll's EAFNOSUPPORT a kernel without
 * AF_UNIX.  EINVAL is deliberately no skip, on any customer: a
 * wrong ioctl, a bad filter, a feature asked for unprobed are the
 * bugs this suite exists to fail, and an old kernel refusing a
 * feature with it fails here rather than hiding them.  ETIMEDOUT
 * likewise: a prologue that cannot finish in its budget is broken
 * or wedged, not refused.  ESRCH and EIO from a tracee that died
 * unmeasured are the customer's too.
 */
static bool refusal_allowed(enum race_customer_id id, int err)
{
	switch (err) {
	case ENOMEM:
	case ENOSPC:
	case EAGAIN:
	case EMFILE:
	case ENFILE:
	case EPERM:
	case EACCES:
		return true;
	default:
		break;
	}
	switch (id) {
	case RACE_CUSTOMER_MM:
	case RACE_CUSTOMER_SECCOMP:
	case RACE_CUSTOMER_FUTEX:
	case RACE_CUSTOMER_LIFECYCLE:
		return err == ENOSYS;
	case RACE_CUSTOMER_USERFAULTFD:
		return err == ENOSYS || err == EOPNOTSUPP;
	case RACE_CUSTOMER_EPOLL:
		return err == EAFNOSUPPORT;
	default:
		return false;
	}
}

/* One customer's prologue.  An allowlisted host refusal at the
 * customer stage is a skip with its errno, never a pass; a harness
 * stage failing, or any other errno, is a failure.  Anything else
 * must be clean and ready. */
static bool prologue(const struct race_customer_ops *ops,
		     struct grandchild_result *result)
{
	enum grandchild_outcome outcome = run_body(ops, NULL, 2000, result);

	if (outcome == GRANDCHILD_SETUP_FAILED) {
		printf("grandchild: %s prologue setup errno %d stage %u\n",
		       ops->name, result->report.setup_errno,
		       result->report.setup_stage);
		GC_CHECK(result->report.setup_stage == GC_STAGE_CUSTOMER);
		GC_CHECK(refusal_allowed(ops->id,
					 result->report.setup_errno));
		return false;
	}
	if (outcome != GRANDCHILD_CLEAN)
		fprintf(stderr, "grandchild: %s prologue outcome %d signo %d "
			"errno %d stage %u\n", ops->name, outcome,
			result->signo, result->report.setup_errno,
			result->report.setup_stage);
	GC_CHECK(outcome == GRANDCHILD_CLEAN);
	GC_CHECK(result->report.ready);
	return true;
}

static void check_prologues(void)
{
	struct grandchild_result result;
	int fd;

	if (prologue(&race_mm_ops, &result)) {
		GC_CHECK(result.report.counters[RC_MM_FAULTS] >= 1);
		GC_CHECK(result.report.counters[RC_MM_COPY_EFAULT] >= 1);
	}
	if (prologue(&race_userfaultfd_ops, &result)) {
		GC_CHECK(result.report.counters[RC_UFFD_FAULTS_SERVED] >= 3);
		GC_CHECK(result.report.counters[RC_UFFD_EVENT_REMOVE] >= 1);
		GC_CHECK(result.report.counters[RC_UFFD_EVENT_UNMAP] >= 1);
		GC_CHECK(result.report.counters[RC_UFFD_EVENT_REMAP] >= 1);
	}
	if (prologue(&race_seccomp_ops, &result)) {
		GC_CHECK(result.report.counters[RC_SECCOMP_NOTIFS] >= 5);
		GC_CHECK(result.report.counters[RC_SECCOMP_ADDFD] >= 1);
		GC_CHECK(result.report.counters[RC_SECCOMP_CONTINUES] >= 1);
	}
	if (prologue(&race_epoll_ops, &result)) {
		GC_CHECK(result.report.counters[RC_EPOLL_EVENTS] >= 1);
		GC_CHECK(result.report.counters[RC_EPOLL_READ_WAKES] >= 1);
	}
	if (prologue(&race_futex_ops, &result)) {
		GC_CHECK(result.report.counters[RC_FUTEX_PI_CONTENDED] >= 1);
		GC_CHECK(result.report.counters[RC_FUTEX_EDEADLK] >= 1);
		GC_CHECK(result.report.counters[RC_FUTEX_OWNER_DIED] >= 1);
		GC_CHECK(result.report.counters[RC_FUTEX_REQUEUED] >= 1);
		GC_CHECK(result.report.counters[RC_FUTEX_WAITV_WOKEN] >= 1);
	}
	if (prologue(&race_lifecycle_ops, &result)) {
		GC_CHECK(result.report.counters[RC_LIFE_SEIZES] >= 1);
		GC_CHECK(result.report.counters[RC_LIFE_STOPS] >= 1);
		GC_CHECK(result.report.counters[RC_LIFE_CLONES] >= 1);
		/* pidfd_getfd only where a pidfd exists to get it from:
		 * the customer's prologue verifies it then, and passes
		 * without one where pidfd_open is refused. */
		fd = test_pidfd(getpid());
		if (fd >= 0) {
			close(fd);
#ifdef __NR_pidfd_getfd
			GC_CHECK(result.report.counters[
					 RC_LIFE_PIDFD_GETFD] >= 1);
#endif
		}
	}
}

static void stamp_set(struct childdata *child, uint32_t seq, int32_t customer,
		      uint32_t active, pid_t pid)
{
	child->race_grandchild.seq = seq;
	child->race_grandchild.customer = customer;
	child->race_grandchild.active = active;
	child->race_grandchild.seed = 0xabc;
	child->race_grandchild.op_nr = 7;
	child->race_grandchild.pid = pid;
}

/*
 * The stamp the parent's diagnostics read off a child that may be dead
 * mid-restamp or scribbled: a valid one renders whole, truncates to what
 * fits, and every shape the writer cannot have stored, an odd sequence, a
 * customer no run can name, a pid the kernel does not issue, an active
 * that is no bool, is no stamp at all, with the buffer left empty.
 */
static void check_race_stamp(void)
{
	static const char whole[] =
		" race=mm seed=0xabc pid=1234 op_nr=7 active=1";
	static const struct {
		int32_t customer;
		uint32_t active;
		pid_t pid;
	} refused[] = {
		{ RACE_CUSTOMER_RANDOM, 1, 1234 }, { -1, 1, 1234 },
		{ NR_RACE_CUSTOMERS, 1, 1234 }, { INT32_MAX, 1, 1234 },
		{ RACE_CUSTOMER_MM, 1, 0 }, { RACE_CUSTOMER_MM, 1, 1 },
		{ RACE_CUSTOMER_MM, 1, -1 }, { RACE_CUSTOMER_MM, 1, 4194305 },
		{ RACE_CUSTOMER_MM, 2, 1234 },
	};
	static struct childdata child;
	char buf[128], small[16];
	unsigned int i;

	stamp_set(&child, 2, RACE_CUSTOMER_MM, 1, 1234);
	GC_CHECK(race_stamp_snprintf(buf, sizeof(buf), &child) ==
		 (int)strlen(whole));
	GC_CHECK(strcmp(buf, whole) == 0);

	/* The extremes the writer can store are stamps. */
	stamp_set(&child, 2, RACE_CUSTOMER_LIFECYCLE, 0, 2);
	GC_CHECK(race_stamp_snprintf(buf, sizeof(buf), &child) > 0);
	GC_CHECK(strstr(buf, "pid=2 ") != NULL && strstr(buf, "active=0"));
	stamp_set(&child, 2, RACE_CUSTOMER_MM, 1, 4194304);
	GC_CHECK(race_stamp_snprintf(buf, sizeof(buf), &child) > 0);

	for (i = 0; i < ARRAY_SIZE(refused); i++) {
		stamp_set(&child, 2, refused[i].customer, refused[i].active,
			  refused[i].pid);
		memset(buf, 'X', sizeof(buf));
		GC_CHECK(race_stamp_snprintf(buf, sizeof(buf), &child) == 0);
		GC_CHECK(buf[0] == '\0');
	}

	/* A restamp in progress: an odd sequence, however often it is read. */
	stamp_set(&child, 3, RACE_CUSTOMER_MM, 1, 1234);
	memset(buf, 'X', sizeof(buf));
	GC_CHECK(race_stamp_snprintf(buf, sizeof(buf), &child) == 0);
	GC_CHECK(buf[0] == '\0');

	/* What does not fit is cut to the buffer, which stays terminated. */
	stamp_set(&child, 2, RACE_CUSTOMER_MM, 1, 1234);
	GC_CHECK(race_stamp_snprintf(small, sizeof(small), &child) ==
		 (int)sizeof(small) - 1);
	GC_CHECK(strlen(small) == sizeof(small) - 1);
	GC_CHECK(strncmp(small, whole, sizeof(small) - 1) == 0);
	GC_CHECK(race_stamp_snprintf(buf, strlen(whole) + 1, &child) ==
		 (int)strlen(whole));
	GC_CHECK(race_stamp_snprintf(buf, strlen(whole), &child) ==
		 (int)strlen(whole) - 1);
	GC_CHECK(strlen(buf) == strlen(whole) - 1);
	memset(buf, 'X', sizeof(buf));
	GC_CHECK(race_stamp_snprintf(buf, 1, &child) == 0);
	GC_CHECK(buf[0] == '\0');

	/* No place to write, or nothing to read. */
	GC_CHECK(race_stamp_snprintf(NULL, sizeof(buf), &child) == 0);
	GC_CHECK(race_stamp_snprintf(buf, 0, &child) == 0);
	GC_CHECK(race_stamp_snprintf(buf, sizeof(buf), NULL) == 0);
}

/*
 * A report page a kernel bug, or a tracee that inherited it, scribbled
 * every field of.  The parent believes only what the clamps leave: every
 * count within the quotas, the times within the run's budget, the thread
 * and round counts within what a run can make, the proved rounds within
 * the rounds, the setup errno and stage within their ranges, and the flags
 * as flags.
 */
static enum race_body_result body_scribble(struct race_ctx *ctx)
{
	struct grandchild_report *r = ctx->report;
	unsigned int i;

	for (i = 0; i < RC_NR_COUNTERS; i++)
		r->counters[i] = UINT64_MAX;
	r->containment_ns = UINT64_MAX;
	r->customer_ns = UINT64_MAX;
	r->causal_before_bursts = UINT64_MAX;
	r->direct_calls = UINT64_MAX;
	r->regions_unmapped = UINT64_MAX;
	r->threads = UINT32_MAX;
	r->rounds = 1000;
	r->rounds_proved = UINT32_MAX;
	r->ready = 0xdeadbeef;
	r->bursts_started = 0xdeadbeef;
	r->affinity_failed = 0xdeadbeef;
	r->setup_errno = INT32_MIN;
	r->setup_stage = UINT32_MAX;
	r->budget_ms = UINT32_MAX - 1;
	r->unreapable_tracees = UINT32_MAX;
	return RACE_BODY_OK;
}
TEST_OPS(ops_scribble, body_scribble);

static void check_clamped_report(void)
{
	struct grandchild_result result;
	uint64_t ns_max = (2000 + 500 + 1000) * 1000000ULL;
	unsigned int i;

	GC_CHECK(run_body(&ops_scribble, NULL, 2000, &result) ==
		 GRANDCHILD_CLEAN);
	for (i = 0; i < RC_NR_COUNTERS; i++)
		GC_CHECK(result.report.counters[i] == GC_COUNTER_MAX);
	GC_CHECK(result.report.containment_ns == ns_max);
	GC_CHECK(result.report.customer_ns == ns_max);
	GC_CHECK(result.report.causal_before_bursts == GC_CAUSAL_BEFORE_MAX);
	GC_CHECK(result.report.direct_calls == GC_DIRECT_MAX);
	GC_CHECK(result.report.regions_unmapped == MAX_SHARED_ALLOCS + 256);
	GC_CHECK(result.report.threads == 512);
	GC_CHECK(result.report.rounds == 512);
	GC_CHECK(result.report.rounds_proved == 512);
	GC_CHECK(result.report.ready == true);
	GC_CHECK(result.report.bursts_started == true);
	GC_CHECK(result.report.affinity_failed == true);
	GC_CHECK(result.report.setup_errno == 0);
	GC_CHECK(result.report.setup_stage == GC_STAGE_NONE);
	GC_CHECK(result.report.budget_ms == 2000);
	GC_CHECK(result.report.unreapable_tracees == 2);
	/* The run debited the two tracees it reported, which no later case
	 * should start with. */
	shm->race_unreapable_debit = 0;
}

/*
 * The hard deadline ending a round.  Role 1 is wedged in its burst past it,
 * as a role stuck in a blocking call is, and role 0, done and waiting at
 * the end barrier, aborts the round when the deadline lands instead of
 * holding there until the kill: the roles leave without judging the round,
 * and the wedged one's join finds it gone, well inside the grace.
 */
static void burst_quick(struct race_thread *t, unsigned int round)
{
	(void)round;
	race_count(t->ctx, RC_MM_TOUCHES, 1);
}

static void burst_past_deadline(struct race_thread *t, unsigned int round)
{
	(void)round;
	while (!race_past_hard_deadline(t->ctx))
		race_sleep_ms(1);
	race_count(t->ctx, RC_MM_TOUCHES, 1);
}

static enum race_body_result body_deadline_abort(struct race_ctx *ctx)
{
	static const struct race_role roles[] = {
		{ burst_quick, true }, { burst_past_deadline, true },
	};

	ctx->report->ready = 1;
	ctx->burst_ms = 5000;
	return race_run_roles(ctx, roles, 2, NULL, 5) == 0
		? RACE_BODY_OK : RACE_BODY_PROLOGUE_FAILED;
}
TEST_OPS(ops_deadline_abort, body_deadline_abort);

/*
 * The same wedge, but for good: the join cannot find the role gone, and
 * the grandchild ends itself with the timeout's own exit code a grace
 * after the hard deadline, before the kill is due, so the parent reads
 * a timeout with no signal from it.
 */
static void burst_wedged(struct race_thread *t, unsigned int round)
{
	(void)t;
	(void)round;
	race_sleep_ms(5000);
}

static enum race_body_result body_wedged_join(struct race_ctx *ctx)
{
	static const struct race_role roles[] = {
		{ burst_quick, true }, { burst_wedged, true },
	};

	ctx->report->ready = 1;
	ctx->burst_ms = 5000;
	return race_run_roles(ctx, roles, 2, NULL, 5) == 0
		? RACE_BODY_OK : RACE_BODY_PROLOGUE_FAILED;
}
TEST_OPS(ops_wedged_join, body_wedged_join);

/*
 * A monitor is no worker: it serves a round until the workers have all
 * finished it, whatever the order they finish in, and only then reads what
 * they did, which is all of it.  A premature answer from
 * race_workers_done(), the count of workers off, or a monitor counted
 * among them, shows as a round the monitor judged short.
 */
static void burst_slow_worker(struct race_thread *t, unsigned int round)
{
	if (t->role == 1)
		race_sleep_ms(5);
	(void)round;
	race_count(t->ctx, RC_MM_TOUCHES, 1);
}

static void burst_monitor(struct race_thread *t, unsigned int round)
{
	struct grandchild_report *r = t->ctx->report;

	while (!race_workers_done(t, round))
		race_sleep_ms(1);
	if (__atomic_load_n(&r->counters[RC_MM_TOUCHES], __ATOMIC_RELAXED) ==
	    (uint64_t)(round + 1) * 2)
		race_count(t->ctx, RC_MM_COPIES, 1);
	else
		race_count(t->ctx, RC_MM_MUTATIONS, 1);
}

static enum race_body_result body_monitor(struct race_ctx *ctx)
{
	static const struct race_role roles[] = {
		{ burst_slow_worker, true }, { burst_slow_worker, true },
		{ burst_monitor, false },
	};

	ctx->report->ready = 1;
	ctx->burst_ms = 2000;
	return race_run_roles(ctx, roles, 3, NULL, 3) == 0
		? RACE_BODY_OK : RACE_BODY_PROLOGUE_FAILED;
}
TEST_OPS(ops_monitor, body_monitor);

static void check_round_ends(void)
{
	struct grandchild_result result;

	GC_CHECK(run_body(&ops_deadline_abort, NULL, 400, &result) ==
		 GRANDCHILD_CLEAN);
	GC_CHECK(result.report.rounds == 0);
	GC_CHECK(result.report.counters[RC_MM_TOUCHES] == 2);

	GC_CHECK(run_body(&ops_wedged_join, NULL, 400, &result) ==
		 GRANDCHILD_TIMED_OUT);
	GC_CHECK(result.signo == 0);

	GC_CHECK(run_body(&ops_monitor, NULL, 2000, &result) ==
		 GRANDCHILD_CLEAN);
	GC_CHECK(result.report.rounds == 3);
	GC_CHECK(result.report.counters[RC_MM_TOUCHES] == 6);
	GC_CHECK(result.report.counters[RC_MM_COPIES] == 3);
	GC_CHECK(result.report.counters[RC_MM_MUTATIONS] == 0);
}

/*
 * The pre-crash ring's taint entry names the race grandchild an op ran, by
 * customer and seed, from the stamp the reap leaves: the one entry kind whose
 * reader has no pid to ask.  It is recorded only for the race op, only for
 * a customer a run can name and only while the stamp is still the one for the
 * op that tainted, and the dump believes the entry only on the same terms,
 * since the ring is as scribbleable as the childdata around it.  The seed
 * crosses in halves, which a 32-bit build needs and a 64-bit one must
 * rejoin.
 */
static char taint_dump[2048];
static size_t taint_dump_len;

static void capture_taint_dump(const char *fmt, ...)
	__attribute__((format(printf, 1, 2)));
static void capture_taint_dump(const char *fmt, ...)
{
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(taint_dump + taint_dump_len,
		      sizeof(taint_dump) - taint_dump_len, fmt, ap);
	va_end(ap);
	if (n > 0 && (size_t)n < sizeof(taint_dump) - taint_dump_len)
		taint_dump_len += (size_t)n;
}

static const char *dumped_taint(struct childdata *child)
{
	taint_dump[0] = '\0';
	taint_dump_len = 0;
	pre_crash_ring_dump(child, capture_taint_dump);
	return taint_dump;
}

static void check_taint_entry_race_stamp(void)
{
	static const char race[] =
		" race_customer=mm race_seed=0x1122334455667788";
	static struct childdata child;
	const char *dump;

	child.race_grandchild.customer = RACE_CUSTOMER_MM;
	child.race_grandchild.seed = 0x1122334455667788ULL;
	child.race_grandchild.op_nr = 9;

	pre_crash_ring_reset(&child.pre_crash);
	pre_crash_ring_record_taint(&child, 0x20, 0x20,
				    CHILD_OP_RACE_GRANDCHILD, 9);
	GC_CHECK(child.pre_crash.entries[0].args[4] == RACE_CUSTOMER_MM + 1);
	dump = dumped_taint(&child);
	GC_CHECK(strstr(dump, "taint delta=0x20 now=0x20") != NULL);
	GC_CHECK(strstr(dump, "op_nr=9") != NULL);
	GC_CHECK(strstr(dump, race) != NULL);

	/* The stamp of another op, or of no customer a run can name. */
	pre_crash_ring_reset(&child.pre_crash);
	pre_crash_ring_record_taint(&child, 0x20, 0x20,
				    CHILD_OP_RACE_GRANDCHILD, 10);
	GC_CHECK(child.pre_crash.entries[0].args[4] == 0);
	dump = dumped_taint(&child);
	GC_CHECK(strstr(dump, "taint delta=0x20") != NULL);
	GC_CHECK(strstr(dump, "race_customer") == NULL);

	child.race_grandchild.customer = RACE_CUSTOMER_RANDOM;
	pre_crash_ring_reset(&child.pre_crash);
	pre_crash_ring_record_taint(&child, 0x20, 0x20,
				    CHILD_OP_RACE_GRANDCHILD, 9);
	GC_CHECK(child.pre_crash.entries[0].args[4] == 0);
	GC_CHECK(strstr(dumped_taint(&child), "race_customer") == NULL);
	child.race_grandchild.customer = NR_RACE_CUSTOMERS;
	pre_crash_ring_reset(&child.pre_crash);
	pre_crash_ring_record_taint(&child, 0x20, 0x20,
				    CHILD_OP_RACE_GRANDCHILD, 9);
	GC_CHECK(child.pre_crash.entries[0].args[4] == 0);
	GC_CHECK(strstr(dumped_taint(&child), "race_customer") == NULL);

	/* A stamp matching an op that is not the race op names nothing. */
	child.race_grandchild.customer = RACE_CUSTOMER_MM;
	pre_crash_ring_reset(&child.pre_crash);
	pre_crash_ring_record_taint(&child, 0x20, 0x20, CHILD_OP_SYSCALL, 9);
	GC_CHECK(child.pre_crash.entries[0].args[4] == 0);
	GC_CHECK(strstr(dumped_taint(&child), "race_customer") == NULL);
	/* Nor does a stamp scribbled into such an entry. */
	child.pre_crash.entries[0].args[4] = RACE_CUSTOMER_MM + 1;
	GC_CHECK(strstr(dumped_taint(&child), "race_customer") == NULL);

	/* An entry the ring was scribbled into: a customer the record side
	 * could not have stored is no stamp. */
	pre_crash_ring_reset(&child.pre_crash);
	pre_crash_ring_record_taint(&child, 0x20, 0x20,
				    CHILD_OP_RACE_GRANDCHILD, 9);
	child.pre_crash.entries[0].args[4] = 99;
	GC_CHECK(strstr(dumped_taint(&child), "race_customer") == NULL);
	child.pre_crash.entries[0].args[4] = RACE_CUSTOMER_RANDOM + 1;
	GC_CHECK(strstr(dumped_taint(&child), "race_customer") == NULL);
	child.pre_crash.entries[0].args[4] = NR_RACE_CUSTOMERS + 1;
	GC_CHECK(strstr(dumped_taint(&child), "race_customer") == NULL);
	pre_crash_ring_reset(&child.pre_crash);
}

/*
 * A customer sits in the slot of its id and carries the name the stamp, the
 * banner and --race-customer use for that id: race_customer_name() is the
 * one spelling, and the descriptor's own copy has to be it.
 */
static void check_customer_names(void)
{
	unsigned int i;

	GC_CHECK(nr_race_customers == NR_RACE_CUSTOMERS - 1);
	for (i = 0; i < nr_race_customers; i++) {
		const struct race_customer_ops *ops = race_customers[i];

		GC_CHECK(ops->id == (enum race_customer_id)(i + 1));
		GC_CHECK(strcmp(ops->name, race_customer_name(ops->id)) == 0);
	}
}

void grandchild_self_check(void);
void grandchild_self_check(void)
{
	struct grandchild_result result;

	fake_parent_reset();
	/* This suite alone: its grandchildren lead groups of their
	 * own, and the group cleanup is under test. */
	fake_allow_group_kills = true;
	memset(shm->race_inflight, 0, sizeof(shm->race_inflight));
	shm->race_unreapable_debit = 0;
	grandchild_capture_affinity();
	check_containment();
	check_fault_guard();
	check_kill_and_counters();
	check_timer_slack();
	check_group_cleanup();
	check_dead_parent();
	check_abandoned_and_cap();

	/* Four roles, five rounds, every role at both barriers. */
	GC_CHECK(run_body(&ops_roles, NULL, 2000, &result) ==
		 GRANDCHILD_CLEAN);
	GC_CHECK(result.report.rounds == 5);
	GC_CHECK(result.report.threads == 3);
	GC_CHECK(result.report.counters[RC_MM_FAULTS] == 20);
	GC_CHECK(result.causal_moved == (result.report.rounds_proved > 0));

	/* A deadline on a start barrier releases both roles or neither. */
	GC_CHECK(run_body(&ops_straddle, (void *)(intptr_t)RELEASE_FIRST,
			  2000, &result) == GRANDCHILD_CLEAN);
	GC_CHECK(result.report.counters[RC_MM_FAULTS] == 0);
	GC_CHECK(run_body(&ops_straddle, (void *)(intptr_t)ABORT_FIRST,
			  2000, &result) == GRANDCHILD_CLEAN);
	GC_CHECK(result.report.counters[RC_MM_FAULTS] == 0);

	check_prologues();
	check_prologue_failed();
	check_spent_budget();
	check_customer_names();
	check_burst_wedge();
	check_race_stamp();
	check_clamped_report();
	check_round_ends();
	check_taint_entry_race_stamp();
	fake_parent_reset();
}
