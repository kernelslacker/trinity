/*
 * Containment for the race grandchild, rlimits included: a fork
 * that closed every fd and unmapped the tracked shared regions
 * it can prove, then the customer body.  Untracked maps and the
 * rest of a holed one stay mapped (see contain()); no customer
 * is given an address but its own, the residual that leaves.
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/personality.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "arch.h"
#include "child-api.h"
#include "grandchild.h"
#include "grandchild-internal.h"
#include "utils-macros.h"
#include "utils-mem.h"

/* Has the child that forked us exited?  Its pidfd answers in any pid
 * namespace, where getppid() reads 0 for a child that unshared one
 * whether or not the parent lives.  The shape is userns-bootstrap's. */
static bool parent_gone(int parent_pidfd, pid_t expected_ppid)
{
	struct pollfd pfd = { .fd = parent_pidfd, .events = POLLIN };
	pid_t ppid;

	if (parent_pidfd >= 0)
		return poll(&pfd, 1, 0) > 0;
	ppid = getppid();
	/* Zero is a pid namespace with no visible parent, and without
	 * a pidfd nothing can say whether it lives: refuse. */
	return ppid != expected_ppid;
}

void gc_set_disposition(int signo, void (*handler)(int))
{
	struct sigaction sa;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = handler;
	sigemptyset(&sa.sa_mask);
	(void)sigaction(signo, &sa, NULL);
}

/*
 * No trinity handler runs in here.  Faults go back to SIG_DFL, so
 * child_fault_handler never walks childdata that is about to be
 * unmapped and a real fault is a counted signal; asynchronous and
 * RT signals are ignored, so a sibling's signal or a SIGPIPE is an
 * errno rather than the end of the run.  A customer then installs
 * what it means to take.  glibc's two internal signals below
 * SIGRTMIN are left alone.
 */
static void reset_dispositions(sigset_t *reset)
{
	static const int defaults[] = {
		SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT, SIGTRAP, SIGSYS,
		SIGXCPU, SIGCHLD, SIGALRM, SIGCONT,
	};
	static const int ignored[] = {
		SIGHUP, SIGINT, SIGQUIT, SIGPIPE, SIGTERM, SIGUSR1, SIGUSR2,
		SIGTSTP, SIGTTIN, SIGTTOU, SIGURG, SIGXFSZ, SIGVTALRM,
		SIGPROF, SIGWINCH, SIGIO, SIGPWR,
#ifdef SIGSTKFLT
		SIGSTKFLT,
#endif
	};
	unsigned int i;
	int signo;

	sigemptyset(reset);
	for (i = 0; i < ARRAY_SIZE(defaults); i++) {
		gc_set_disposition(defaults[i], SIG_DFL);
		sigaddset(reset, defaults[i]);
	}
	for (i = 0; i < ARRAY_SIZE(ignored); i++) {
		gc_set_disposition(ignored[i], SIG_IGN);
		sigaddset(reset, ignored[i]);
	}
	for (signo = SIGRTMIN; signo <= SIGRTMAX; signo++) {
		gc_set_disposition(signo, SIG_IGN);
		sigaddset(reset, signo);
	}
}

/* Signals sent since the fork, while every one was blocked -- a
 * sibling's fuzzed kill naming this pid -- would otherwise be
 * delivered at the unblock under the dispositions just reset, a
 * pending SIGSEGV at SIG_DFL before the customer runs.  Nothing
 * pends across the fork itself (copy_process() empties the set).
 * Ignoring one flushes it in the kernel; the defaulted ones are
 * taken here.  Bounded: standard signals pend once, and the queue
 * a fuzzed RT signal built was flushed with its disposition. */
static void drain_pending(const sigset_t *reset)
{
	struct timespec zero = { 0, 0 };
	unsigned int i;

	for (i = 0; i < 128; i++) {
		if (sigtimedwait(reset, NULL, &zero) < 0)
			return;
	}
}

static int close_inherited_fds(bool close_range_excluded)
{
	int fd = memfd_create("trinity-grandchild", MFD_CLOEXEC);
	unsigned int i;

	/* Anonymous first: a chroot or a landlock domain may have no
	 * /dev/null to open.  ASAN is pointed at fd 2 below, since
	 * its log_path would otherwise name a file in a fuzzed cwd. */
	if (fd < 0)
		fd = open("/dev/null", O_RDWR | O_CLOEXEC);
	if (fd < 0)
		return errno;
	if (fd < 3) {
		int moved = fcntl(fd, F_DUPFD_CLOEXEC, 3);

		if (moved < 0)
			return errno;
		close(fd);
		fd = moved;
	}
	for (i = 0; i < 3; i++) {
		if (dup2(fd, (int)i) < 0)
			return errno;
	}
	close(fd);

#ifdef __NR_close_range
	if (!close_range_excluded &&
	    syscall(__NR_close_range, 3U, ~0U, 0U) == 0)
		return 0;
	if (!close_range_excluded && errno != ENOSYS)
		return errno;
#else
	(void)close_range_excluded;
#endif
	/* An older kernel, or -x close_range: kcov, the taint fd, the
	 * rotation sink and every pool fd still have to go, by the
	 * enumeration /proc offers rather than a million closes to a
	 * hard NOFILE.  No /proc is a setup failure, never permission
	 * to run with the pool still open. */
	{
		struct dirent *entry;
		DIR *dir = opendir("/proc/self/fd");
		int dir_fd;

		if (dir == NULL)
			return errno;
		dir_fd = dirfd(dir);
		while ((entry = readdir(dir)) != NULL) {
			char *end;
			long open_fd = strtol(entry->d_name, &end, 10);

			if (*end == '\0' && open_fd >= 3 && open_fd != dir_fd)
				(void)close((int)open_fd);
		}
		(void)closedir(dir);
	}
	return 0;
}

/* init_rlimits()'s per-UID target (utils/rlimits.c), kept in step. */
#define GC_NPROC_TARGET	((rlim_t)max_children * 8 + 128)

/* Raise a soft limit to @target, capped at the hard one, and leave
 * one already there alone: the repair is to un-refuse the harness,
 * not to lift the fleet's caps or lower a limit a test host set. */
static void rlimit_raise(int resource, rlim_t target)
{
	struct rlimit rl;

	if (getrlimit(resource, &rl) != 0)
		return;
	if (target > rl.rlim_max)
		target = rl.rlim_max;
	if (rl.rlim_cur >= target)
		return;
	rl.rlim_cur = target;
	(void)setrlimit(resource, &rl);
}

/*
 * Only the limits the harness and the customers need, never every
 * soft limit to hard.  AS and DATA go to hard because the fork's
 * address space is already past any sane target and may_expand_vm()
 * would refuse every mmap under a fuzzed one; the customers'
 * objects are bounded and the cap bounds how many run.  STACK is
 * the main thread's growth (the roles' stacks are explicit), FSIZE
 * the memfd truncates, CPU the threads' 200 ms.  NOFILE is cut by
 * contain() once the inherited fds are gone -- cut first, a child
 * with a thousand pool fds open could not make the memfd stdio
 * needs -- and NPROC raised only to the fleet target:
 * a child that fuzzed it up to hard keeps it, and the cap and the
 * debit are the task bound, there being no pids.max.  A hard {0,0}
 * is irreducible and comes back as a counted setup failure.
 */
static void repair_rlimits(void)
{
	struct rlimit rl;

	/* 1, not 0: fs/coredump.c coredump_pipe() resets a pipe
	 * core's limit to infinity except for the special value 1.
	 * Dumpable off, set before this, is the real gate; this is
	 * the belt for a tracee that sets dumpable back on itself. */
	if (getrlimit(RLIMIT_CORE, &rl) == 0 && rl.rlim_max >= 1) {
		rl.rlim_cur = 1;
		(void)setrlimit(RLIMIT_CORE, &rl);
	}
	rlimit_raise(RLIMIT_NPROC, GC_NPROC_TARGET);
	rlimit_raise(RLIMIT_AS, RLIM_INFINITY);
	rlimit_raise(RLIMIT_DATA, RLIM_INFINITY);
	rlimit_raise(RLIMIT_STACK, 8UL << 20);
	rlimit_raise(RLIMIT_FSIZE, 16UL << 20);
	rlimit_raise(RLIMIT_CPU, 10);
}

/* The limits the fork itself needs: NPROC for the task, AS and
 * DATA for the report page under a fuzzed soft cap, NOFILE for the
 * two pidfds.  Lifted for the fork and put back in the child, only
 * where getrlimit() answered; the grandchild repairs its own. */
static const int gc_lifted[] = {
	RLIMIT_NPROC, RLIMIT_AS, RLIMIT_DATA, RLIMIT_NOFILE,
};

void gc_lift_for_fork(struct gc_saved_rlimits *saved)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(gc_lifted); i++)
		saved->ok[i] = getrlimit(gc_lifted[i], &saved->saved[i]) == 0;
	rlimit_raise(RLIMIT_NPROC, GC_NPROC_TARGET);
	rlimit_raise(RLIMIT_AS, RLIM_INFINITY);
	rlimit_raise(RLIMIT_DATA, RLIM_INFINITY);
	rlimit_raise(RLIMIT_NOFILE, RLIM_INFINITY);
}

void gc_restore_rlimits(const struct gc_saved_rlimits *saved)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(gc_lifted); i++) {
		if (saved->ok[i])
			(void)setrlimit(gc_lifted[i], &saved->saved[i]);
	}
}

#ifdef __SANITIZE_ADDRESS__
void __sanitizer_set_report_fd(void *fd);
#endif

/*
 * The child stamps the time to its kill, teardown out, only after
 * the fork returns, so a slow fork eats the grandchild's budget
 * rather than its teardown.  A duration, since a time namespace
 * moves the epoch.  The residual is scheduling: entry_ns is this
 * task's first sample, so a grandchild descheduled between the
 * fork and that sample carries its hard deadline that much past
 * the kill less teardown, and the kill is what bounds it then.
 */
static int wait_budget_stamp(struct gc_fork_state *st, struct race_ctx *ctx)
{
	uint64_t deadline = mono_ns() + GC_BUDGET_WAIT_MS * 1000000ULL;
	uint32_t budget;

	for (;;) {
		budget = __atomic_load_n(&st->report->budget_ms,
					 __ATOMIC_ACQUIRE);
		if (budget != GC_BUDGET_UNSTAMPED)
			break;
		if (mono_ns() >= deadline)
			return ETIMEDOUT;
		{
			struct timespec ts = { 0, 1000000 };

			(void)nanosleep(&ts, NULL);
		}
	}
	if (budget > st->opts.kill_ms)
		budget = st->opts.kill_ms;
	ctx->hard_deadline_ns = ctx->entry_ns +
		(uint64_t)budget * 1000000ULL;
	return 0;
}

/*
 * What containment proves, and what it does not.  Every fd is
 * closed and every tracked region the registry can prove is
 * unmapped; an untracked runtime MAP_SHARED or shmat, and the rest
 * of a holed mapping, are routine in a fuzzing child and stay
 * mapped, as do the image, the heap and the stacks.  No customer
 * is given an address but its own and the gate keeps bookkeeping
 * headers out of it, so nothing writes them on purpose; a kernel
 * bug scribbling through a customer's object is the finding, and
 * one scribbling elsewhere is not contained by this.
 */
static int contain(struct gc_fork_state *st, struct race_ctx *ctx)
{
	sigset_t set, reset;
	stack_t altstack;
	unsigned int unmapped = 0;
	int err;

	/* Blocked before the fork already; again, so no handler of
	 * the child's can run while shm is still mapped.  Dumpable,
	 * PDEATHSIG, the group, the policy and the affinity first: a
	 * SCHED_IDLE or realtime child must not do the expensive
	 * half at that policy, and a fault before dumpable is off
	 * could dump the fork through a core pipe. */
	sigfillset(&set);
	(void)sigprocmask(SIG_BLOCK, &set, NULL);
	if (prctl(PR_SET_DUMPABLE, 0) != 0 ||
	    prctl(PR_SET_PDEATHSIG, SIGKILL) != 0) {
		st->report->setup_stage = GC_STAGE_CONTAINMENT;
		return errno;
	}
	if (parent_gone(st->parent_pidfd, st->parent_pid)) {
		st->report->setup_stage = GC_STAGE_PARENT_GONE;
		return ESRCH;
	}
	/* Its own group, so the child's kill takes a tracee or a
	 * helper fork with it.  The child tries too, closing the race
	 * where the kill lands before this runs; the group itself is
	 * the check, whichever of the two made it. */
	(void)setpgid(0, 0);
	if (getpgid(0) != getpid()) {
		st->report->setup_stage = GC_STAGE_CONTAINMENT;
		return EPERM;
	}
	{
		/* A fuzzed BATCH, IDLE or realtime policy would make
		 * the roles' overlap a scheduling artifact.  Nice may
		 * be irrecoverable under RLIMIT_NICE and is left. */
		struct sched_param param = { .sched_priority = 0 };
		cpu_set_t now;
		bool placed;

		(void)sched_setscheduler(0, SCHED_OTHER, &param);
		/* The slack after the policy, which an RT one would
		 * make the kernel ignore: the caller set it before the
		 * fork, and every timed wait here leans on it. */
		(void)prctl(PR_SET_TIMERSLACK, GC_TIMER_SLACK_NS, 0, 0, 0);
		(void)personality(PER_LINUX);
		(void)umask(0022);
		(void)munlockall();
		placed = grandchild_captured_affinity(&ctx->affinity) &&
			sched_setaffinity(0, sizeof(ctx->affinity),
					  &ctx->affinity) == 0;
		if (!placed)
			st->report->affinity_failed = 1;
		/* Re-read: sched_getaffinity() ANDs the active mask
		 * in, so a CPU captured at init and since offlined
		 * leaves the mask instead of failing every pin to it.
		 * A cpuset that moved gives the mask there is. */
		if (sched_getaffinity(0, sizeof(now), &now) == 0 &&
		    CPU_COUNT(&now) != 0)
			ctx->affinity = now;
		if (CPU_COUNT(&ctx->affinity) == 0)
			CPU_SET(0, &ctx->affinity);
	}
	err = wait_budget_stamp(st, ctx);
	if (err != 0) {
		st->report->setup_stage = GC_STAGE_CONTAINMENT;
		return err;
	}

	/* Dispositions and the altstack fork kept, while signals are
	 * blocked and before the unmap: the inherited altstack and a
	 * fuzzed handler may both point into a tracked region. */
	memset(&altstack, 0, sizeof(altstack));
	altstack.ss_flags = SS_DISABLE;
	(void)sigaltstack(&altstack, NULL);
	reset_dispositions(&reset);
	drain_pending(&reset);
	repair_rlimits();

	err = close_inherited_fds(st->close_range_excluded);
	if (err != 0) {
		st->report->setup_stage = GC_STAGE_STDIO;
		return err;
	}
	{
		struct rlimit rl;

		if (getrlimit(RLIMIT_NOFILE, &rl) == 0) {
			rl.rlim_cur = rl.rlim_max < 1024 ? rl.rlim_max : 1024;
			(void)setrlimit(RLIMIT_NOFILE, &rl);
		}
	}
#ifdef __SANITIZE_ADDRESS__
	/* The anonymous memfd on fd 2, which nobody reads: the
	 * alternative is log_path=trinity-asan- in a fuzzed cwd or a
	 * chroot, the one file this process must not create.  The
	 * report page and the counted signal are the evidence. */
	__sanitizer_set_report_fd((void *)(intptr_t)2);
#endif
	err = unmap_tracked_shared_regions((unsigned long)st->report,
					   page_size, &unmapped);
	st->report->regions_unmapped = unmapped;
	if (err != 0) {
		st->report->setup_stage = GC_STAGE_UNMAP;
		return err;
	}

	sigemptyset(&set);
	(void)sigprocmask(SIG_SETMASK, &set, NULL);
	return 0;
}

/* Answers its exit code and returns: a body that exited on every
 * path is one the compiler proves noreturn, and ASAN then puts
 * __asan_handle_no_return before the call to it -- the CHECK-fail
 * the raw exit exists to avoid, attribute or none.  The caller
 * inlines RACE_PROCESS_EXIT on the code. */
int gc_body(struct gc_fork_state *st)
{
	struct race_ctx ctx;
	enum race_body_result body;
	int err;

	memset(&ctx, 0, sizeof(ctx));
	ctx.report = st->report;
	ctx.customer = st->customer;
	ctx.seed = st->seed;
	ctx.rnd = splitmix64_mix(st->seed);
	ctx.entry_ns = mono_ns();
	ctx.arg = st->opts.arg;
	ctx.burst_ms = st->opts.burst_ms;
	ctx.kill_ms = st->opts.kill_ms;
	ctx.cpu_offset = st->cpu_offset;
	ctx.page_size = page_size;
	ctx.pin_roles = (splitmix64_mix(st->seed ^ 0x5deece66dULL) & 1) != 0;

	err = contain(st, &ctx);
	st->report->containment_ns = mono_ns() - ctx.entry_ns;
	if (err != 0) {
		st->report->setup_errno = err;
		return GC_EXIT_SETUP_FAILED;
	}
	ctx.customer_start_ns = mono_ns();
	body = st->customer->run(&ctx);
	if (st->report->customer_ns == 0)
		st->report->customer_ns = mono_ns() - ctx.customer_start_ns;
	if (body == RACE_BODY_SETUP_FAILED)
		return GC_EXIT_SETUP_FAILED;
	if (body == RACE_BODY_PROLOGUE_FAILED)
		return GC_EXIT_PROLOGUE_FAILED;
	return 0;
}
