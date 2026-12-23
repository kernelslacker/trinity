/*
 * The calling child's half of the race grandchild: admission (the
 * in-flight slots and the unreapable debit), the fork and its one
 * total deadline, the kill and reap, the report and the race stamp.
 * Containment is grandchild-containment.c, threads and alignment
 * grandchild-threads.c.
 */

#include <errno.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "child.h"
#include "grandchild.h"
#include "grandchild-internal.h"
#include "shm.h"
#include "syscall-gate.h"
#include "trinity.h"
#include "utils.h"

/* A slot lease outlives the 700 ms kill and the reap by enough that
 * only a killed or wedged child is ever stolen from. */
#define GC_SLOT_LEASE_MS	3000ULL
#define GC_SLOT_SANE_MS		5000ULL

/* How long an occupied abandoned slot is waited on at entry, so a
 * dedicated canary child refuses at run rate instead of spinning a
 * whole window of instant invocations. */
#define GC_ABANDONED_WAIT_MS	200U

/* A dedicated slot sleeps a cap or debit denial out at run rate; a
 * random child must not sleep on a routine denial, so it instead
 * re-answers the same denial for a cooldown, without a slot scan. */
#define GC_DENIAL_COOLDOWN_MS	50ULL

/* Report clamps, against the quotas: the largest counter a customer
 * can draw is the mm touchers' 2 x 1536 x 256 rounds, under 800k,
 * and direct calls add a monitor spinning on a level-triggered fd
 * for the burst to the quotas.  A scribbled page can still lie
 * inside them (see clamp_report()); it cannot move a stats total
 * by itself. */
#define GC_COUNTER_MAX		((uint64_t)1 << 21)
#define GC_DIRECT_MAX		((uint64_t)1 << 22)
#define GC_CAUSAL_BEFORE_MAX	((uint64_t)1024)	/* a prologue's causal events */

static cpu_set_t captured_affinity;
static bool captured_affinity_valid;

void grandchild_capture_affinity(void)
{
	cpu_set_t set;

	if (sched_getaffinity(0, sizeof(set), &set) != 0 ||
	    CPU_COUNT(&set) == 0) {
		captured_affinity_valid = false;
		return;
	}
	captured_affinity = set;
	captured_affinity_valid = true;
}

bool grandchild_captured_affinity(cpu_set_t *out)
{
	if (!captured_affinity_valid)
		return false;
	*out = captured_affinity;
	return CPU_COUNT(out) != 0;
}

const char *race_customer_name(enum race_customer_id id)
{
	switch (id) {
	case RACE_CUSTOMER_RANDOM:	return "random";
	case RACE_CUSTOMER_MM:		return "mm";
	case RACE_CUSTOMER_USERFAULTFD:	return "userfaultfd";
	case RACE_CUSTOMER_SECCOMP:	return "seccomp";
	case RACE_CUSTOMER_EPOLL:	return "epoll";
	case RACE_CUSTOMER_FUTEX:	return "futex";
	case RACE_CUSTOMER_LIFECYCLE:	return "lifecycle";
	case NR_RACE_CUSTOMERS:		break;
	}
	return "unknown";
}

unsigned int grandchild_inflight_cap(unsigned int cpus)
{
	/* Four role threads per grandchild, one grandchild per eight
	 * CPUs: half an extra runnable task per CPU at most, atop a
	 * fleet already several children per CPU.  No canary floor --
	 * a dedicated child denied is paced and the judge's window
	 * counts claimed runs alone -- but never zero, or a small
	 * host's slot would deny forever instead of demoting.  At
	 * most a quarter of the fleet waits on one at once, which
	 * bounds the tasks and the simultaneous fork page tables a
	 * small -C on a large host would otherwise admit. */
	unsigned int cap = cpus / 8;

	if (cap < 1)
		cap = 1;
	if (max_children != 0 && cap > max_children / 4)
		cap = max_children / 4 ? max_children / 4 : 1;
	if (cap > RACE_INFLIGHT_MAX)
		cap = RACE_INFLIGHT_MAX;
	return cap;
}

struct gc_slot {
	unsigned int index;
	uint64_t token;
	bool held;
};

static bool slot_stealable(uint64_t word, uint64_t now_ms)
{
	uint64_t deadline = word >> 24;

	if (word == 0 || (word & 0xffffffULL) == 0)
		return true;
	/* Expired, or so far out that a scribbled shm word wrote it:
	 * the child that claims a slot keeps the host monotonic clock,
	 * since a time namespace only ever moves its forks. */
	return deadline <= now_ms || deadline > now_ms + GC_SLOT_SANE_MS;
}

static bool slot_claim(struct gc_slot *slot, unsigned int cpus)
{
	unsigned int cap = grandchild_inflight_cap(cpus);
	uint64_t now_ms = mono_ns() / 1000000ULL;
	uint64_t pid = (uint64_t)getpid() & 0xffffffULL;
	unsigned int i;

	slot->held = false;
	slot->token = ((now_ms + GC_SLOT_LEASE_MS) << 24) | (pid ? pid : 1);
	for (i = 0; i < cap; i++) {
		unsigned int idx = (unsigned int)((pid + i) % cap);
		uint64_t word = __atomic_load_n(&shm->race_inflight[idx],
						__ATOMIC_ACQUIRE);

		if (!slot_stealable(word, now_ms))
			continue;
		if (__atomic_compare_exchange_n(&shm->race_inflight[idx],
						&word, slot->token, false,
						__ATOMIC_ACQ_REL,
						__ATOMIC_ACQUIRE)) {
			slot->index = idx;
			slot->held = true;
			return true;
		}
	}
	return false;
}

static void slot_release(struct gc_slot *slot)
{
	uint64_t word = slot->token;

	if (!slot->held)
		return;
	/* CAS, never a store: a lease that ran out under a wedged run
	 * may already be another child's slot. */
	(void)__atomic_compare_exchange_n(&shm->race_inflight[slot->index],
					  &word, 0, false,
					  __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
	slot->held = false;
}

/* One abandoned grandchild: D state after the kill, retried at
 * entry and on the child's periodic tick, refusing a new run while
 * it occupies the slot.  Private, since only its parent can reap it.
 * @debited is whether shm's debit carries it: a planted test pid
 * contributes none, so its reap must repay none. */
static struct {
	pid_t pid;
	int pidfd;
	struct gc_slot slot;	/* its lease, stealable when it expires */
	bool debited;
} abandoned = { -1, -1, { 0, 0, false }, false };

void grandchild_plant_abandoned_for_test(pid_t pid, int pidfd)
{
	abandoned.pid = pid;
	abandoned.pidfd = pidfd;
	abandoned.debited = false;
}

/* The last cap or debit denial a random child took, and when it may
 * scan the slots again.  Private: the cooldown is this child's
 * pacing, and the denial it re-answers is counted every time. */
static struct {
	uint64_t until_ns;
	enum grandchild_outcome outcome;
} denial_cooldown;

static uint32_t debit_add(uint32_t n)
{
	if (n == 0)
		return __atomic_load_n(&shm->race_unreapable_debit,
				       __ATOMIC_RELAXED);
	return __atomic_add_fetch(&shm->race_unreapable_debit, n,
				  __ATOMIC_RELAXED);
}

/* One debit back, only on a proved reap of the grandchild that
 * incurred it.  CAS rather than a subtract, so a scribbled zero
 * cannot wrap the fleet's bound to four billion. */
static void debit_repay_one(void)
{
	uint32_t debit = __atomic_load_n(&shm->race_unreapable_debit,
					 __ATOMIC_RELAXED);

	while (debit != 0 &&
	       !__atomic_compare_exchange_n(&shm->race_unreapable_debit,
					    &debit, debit - 1, false,
					    __ATOMIC_RELAXED,
					    __ATOMIC_RELAXED))
		;
}

enum gc_wait {
	GC_WAIT_RUNNING,
	GC_WAIT_ZOMBIE,		/* exited, the zombie still holds the pid */
	GC_WAIT_GONE,		/* ECHILD: reaped elsewhere, no status */
};

/*
 * Wait to @deadline_ns on this process's clock for @pid to exit,
 * observing it with WNOWAIT rather than reaping it: the zombie
 * holds the pid, so the group kill that follows can name no group
 * but the grandchild's, tracee included.  ECHILD gets no group
 * kill, since nothing holds that pid any more.  Bounded WNOHANG
 * polls only -- the alarm(1) handler sets a flag and a blocking
 * wait would pin this child on a D-state grandchild for good.
 * Durations cross the fork, never this deadline: a CLONE_NEWTIME
 * fork lands on a different monotonic epoch.
 */
static enum gc_wait wait_observed(pid_t pid, int pidfd, uint64_t deadline_ns)
{
	for (;;) {
		siginfo_t info;
		uint64_t now;
		int slice;

		memset(&info, 0, sizeof(info));
		if (waitid(P_PID, pid, &info,
			   WEXITED | WNOHANG | WNOWAIT) == 0) {
			if (info.si_pid == pid)
				return GC_WAIT_ZOMBIE;
		} else if (errno == ECHILD) {
			return GC_WAIT_GONE;
		}
		now = mono_ns();
		if (now >= deadline_ns)
			return GC_WAIT_RUNNING;
		slice = (int)((deadline_ns - now) / 1000000ULL);
		if (slice > 10)
			slice = 10;
		if (slice < 1)
			slice = 1;
		if (pidfd >= 0) {
			struct pollfd pfd = { .fd = pidfd, .events = POLLIN };

			(void)poll(&pfd, 1, slice);
		} else {
			struct timespec ts = { 0, (long)slice * 1000000L };

			(void)nanosleep(&ts, NULL);
		}
	}
}

/* Kill the group a zombie still leads, then reap the zombie.  Every
 * terminal path comes here, a clean exit included: a tracee or a
 * helper fork that outlived its grandchild is in that group, and
 * only this kill ends it.  The reap may block, the zombie being
 * already observed. */
static bool reap_observed(pid_t pid, int *status)
{
	if (pid > 1)
		(void)kill(-pid, SIGKILL);
	return waitpid_eintr(pid, status, 0) == pid;
}

static bool abandoned_clear(uint64_t deadline_ns)
{
	enum gc_wait waited;
	int status;

	if (abandoned.pid <= 0)
		return true;
	waited = wait_observed(abandoned.pid, abandoned.pidfd, deadline_ns);
	if (waited == GC_WAIT_RUNNING)
		return false;
	/* A zombie is group-killed and reaped; ECHILD proves the task
	 * exited and was reaped (a fuzzed wait, an autoreap), which
	 * is the same proof for the debit, without a status. */
	if (waited == GC_WAIT_ZOMBIE)
		(void)reap_observed(abandoned.pid, &status);
	if (abandoned.debited)
		debit_repay_one();
	if (abandoned.pidfd >= 0)
		close(abandoned.pidfd);
	slot_release(&abandoned.slot);
	abandoned.pid = -1;
	abandoned.pidfd = -1;
	abandoned.debited = false;
	return true;
}

void grandchild_retry_abandoned(void)
{
	/* One WNOHANG observation: the deadline is already here. */
	if (abandoned.pid > 0)
		(void)abandoned_clear(mono_ns());
}

/*
 * The page copied field by field with RELAXED atomic loads, never
 * as a struct: an unreapable grandchild, or a tracee that inherited
 * the page, may still be writing it, and a torn copy is not a
 * value any writer stored.  Then clamped to what the quotas and
 * the budget allow.  The residual is plain: a scribble inside the
 * clamps -- rounds_proved and a causal counter past the prologue's
 * -- still satisfies causal_moved, since nothing here can
 * authenticate a page the kernel may have written.  The clamps
 * bound the distortion to one run's worth, no more.
 */
static void clamp_report(struct grandchild_result *result,
			 const struct race_customer_ops *customer,
			 const struct grandchild_report *page,
			 const struct grandchild_options *opts)
{
	struct grandchild_report *r = &result->report;
	uint64_t causal = 0;
	uint64_t ns_max = ((uint64_t)opts->kill_ms + opts->reap_ms + 1000) *
		1000000ULL;
	unsigned int i;

	memset(r, 0, sizeof(*r));
	for (i = 0; i < RC_NR_COUNTERS; i++)
		r->counters[i] = min(__atomic_load_n(&page->counters[i],
						     __ATOMIC_RELAXED),
				     GC_COUNTER_MAX);
	r->containment_ns = min(__atomic_load_n(&page->containment_ns,
						__ATOMIC_RELAXED), ns_max);
	r->customer_ns = min(__atomic_load_n(&page->customer_ns,
					     __ATOMIC_RELAXED), ns_max);
	r->causal_before_bursts =
		min(__atomic_load_n(&page->causal_before_bursts,
				    __ATOMIC_RELAXED), GC_CAUSAL_BEFORE_MAX);
	r->direct_calls = min(__atomic_load_n(&page->direct_calls,
					      __ATOMIC_RELAXED),
			      GC_DIRECT_MAX);
	r->regions_unmapped =
		min(__atomic_load_n(&page->regions_unmapped,
				    __ATOMIC_RELAXED),
		    (uint64_t)MAX_SHARED_ALLOCS + 256);
	r->threads = __atomic_load_n(&page->threads, __ATOMIC_RELAXED);
	r->rounds = __atomic_load_n(&page->rounds, __ATOMIC_RELAXED);
	r->rounds_proved = __atomic_load_n(&page->rounds_proved,
					   __ATOMIC_RELAXED);
	r->ready = __atomic_load_n(&page->ready, __ATOMIC_RELAXED) != 0;
	r->bursts_started = __atomic_load_n(&page->bursts_started,
					    __ATOMIC_RELAXED) != 0;
	r->affinity_failed = __atomic_load_n(&page->affinity_failed,
					     __ATOMIC_RELAXED) != 0;
	r->setup_errno = __atomic_load_n(&page->setup_errno,
					 __ATOMIC_RELAXED);
	r->setup_stage = __atomic_load_n(&page->setup_stage,
					 __ATOMIC_RELAXED);
	r->budget_ms = __atomic_load_n(&page->budget_ms, __ATOMIC_RELAXED);
	r->unreapable_tracees = __atomic_load_n(&page->unreapable_tracees,
						__ATOMIC_RELAXED);
	/* Roles, prologue threads and a robust owner a round;
	 * rounds twice the largest
	 * max_rounds a customer draws; tracees the lifecycle
	 * customer debits once before it stops making them. */
	if (r->threads > 512)
		r->threads = 512;
	if (r->rounds > 512)
		r->rounds = 512;
	if (r->rounds_proved > r->rounds)
		r->rounds_proved = r->rounds;
	if (r->unreapable_tracees > 2)
		r->unreapable_tracees = 2;
	if (r->budget_ms > opts->kill_ms)
		r->budget_ms = opts->kill_ms;
	if (r->setup_errno < 0 || r->setup_errno > 4095)
		r->setup_errno = 0;
	if (r->setup_stage > GC_STAGE_CUSTOMER)
		r->setup_stage = GC_STAGE_NONE;
	for (i = 0; i < customer->nr_causal; i++)
		causal += r->counters[customer->causal[i]];
	result->causal_moved = r->bursts_started && r->rounds_proved > 0 &&
		causal > r->causal_before_bursts;
}

static uint64_t rusage_children_ns(void)
{
	struct rusage ru;

	if (getrusage(RUSAGE_CHILDREN, &ru) != 0)
		return 0;
	return ((uint64_t)ru.ru_utime.tv_sec + (uint64_t)ru.ru_stime.tv_sec) *
			1000000000ULL +
		((uint64_t)ru.ru_utime.tv_usec + (uint64_t)ru.ru_stime.tv_usec) *
			1000ULL;
}

static int open_pidfd(pid_t pid)
{
#ifdef __NR_pidfd_open
	if (syscall_nr_is_excluded(__NR_pidfd_open))
		return -1;
	return (int)syscall(__NR_pidfd_open, pid, 0);
#else
	(void)pid;
	return -1;
#endif
}

/*
 * The child's race stamp under its seqlock: odd while restamping,
 * even and stable for a reader in another process.  Stamped only
 * after a successful fork, so a fork failure names no grandchild
 * that never ran, and restamped with active clear at the terminal
 * path rather than a bare store a reader could tear against.
 */
static void stamp_child(struct childdata *child,
			const struct race_customer_ops *customer,
			uint64_t seed, pid_t pid, bool active)
{
	uint32_t seq;

	if (child == NULL)
		return;
	seq = __atomic_load_n(&child->race_grandchild.seq,
			      __ATOMIC_RELAXED) | 1;
	__atomic_store_n(&child->race_grandchild.seq, seq,
			 __ATOMIC_SEQ_CST);
	__atomic_thread_fence(__ATOMIC_SEQ_CST);
	__atomic_store_n(&child->race_grandchild.customer,
			 (int32_t)customer->id, __ATOMIC_RELAXED);
	__atomic_store_n(&child->race_grandchild.active, active ? 1U : 0U,
			 __ATOMIC_RELAXED);
	__atomic_store_n(&child->race_grandchild.seed, seed,
			 __ATOMIC_RELAXED);
	__atomic_store_n(&child->race_grandchild.op_nr, child->op_nr,
			 __ATOMIC_RELAXED);
	__atomic_store_n(&child->race_grandchild.pid, pid,
			 __ATOMIC_RELAXED);
	__atomic_thread_fence(__ATOMIC_RELEASE);
	__atomic_store_n(&child->race_grandchild.seq, seq + 1,
			 __ATOMIC_RELEASE);
}

int race_stamp_snprintf(char *buf, size_t buflen,
			const struct childdata *child)
{
	unsigned int attempt;

	if (buf == NULL || buflen == 0 || child == NULL)
		return 0;
	buf[0] = '\0';
	/* Bounded retries: childdata is scribbleable and the child
	 * may be dead mid-restamp, so an odd or moving sequence is
	 * no stamp rather than a parent diagnostic that spins. */
	for (attempt = 0; attempt < 4; attempt++) {
		uint32_t seq = __atomic_load_n(&child->race_grandchild.seq,
					       __ATOMIC_ACQUIRE);
		int32_t customer;
		uint32_t active;
		uint64_t seed;
		unsigned long op_nr;
		pid_t pid;
		int n;

		if (seq & 1) {
			(void)sched_yield();
			continue;
		}
		customer = __atomic_load_n(&child->race_grandchild.customer,
					   __ATOMIC_RELAXED);
		active = __atomic_load_n(&child->race_grandchild.active,
					 __ATOMIC_RELAXED);
		seed = __atomic_load_n(&child->race_grandchild.seed,
				       __ATOMIC_RELAXED);
		op_nr = __atomic_load_n(&child->race_grandchild.op_nr,
					__ATOMIC_RELAXED);
		pid = __atomic_load_n(&child->race_grandchild.pid,
				      __ATOMIC_RELAXED);
		__atomic_thread_fence(__ATOMIC_ACQUIRE);
		if (__atomic_load_n(&child->race_grandchild.seq,
				    __ATOMIC_ACQUIRE) != seq)
			continue;
		/* A customer a run can name, a pid the kernel can
		 * issue (PID_MAX_LIMIT), an active that is a bool. */
		if (customer <= RACE_CUSTOMER_RANDOM ||
		    customer >= NR_RACE_CUSTOMERS || pid <= 1 ||
		    pid > 4194304 || active > 1)
			return 0;
		n = snprintf(buf, buflen,
			     " race=%s seed=0x%llx pid=%d op_nr=%lu active=%u",
			     race_customer_name(
				     (enum race_customer_id)customer),
			     (unsigned long long)seed, (int)pid, op_nr,
			     active);
		if (n < 0)
			return 0;
		return (size_t)n < buflen ? n : (int)buflen - 1;
	}
	return 0;
}

static void classify(struct grandchild_result *result, int status,
		     bool timed_out)
{
	if (timed_out) {
		result->outcome = GRANDCHILD_TIMED_OUT;
		result->signo = WIFSIGNALED(status) ? WTERMSIG(status) : 0;
		return;
	}
	if (WIFSIGNALED(status)) {
		result->outcome = GRANDCHILD_SIGNALLED;
		result->signo = WTERMSIG(status);
		return;
	}
	if (!WIFEXITED(status)) {
		result->outcome = GRANDCHILD_BAD_EXIT;
		return;
	}
	switch (WEXITSTATUS(status)) {
	case 0:
		result->outcome = GRANDCHILD_CLEAN;
		break;
	case GC_EXIT_SETUP_FAILED:
		result->outcome = GRANDCHILD_SETUP_FAILED;
		break;
	case GC_EXIT_PROLOGUE_FAILED:
		result->outcome = GRANDCHILD_PROLOGUE_FAILED;
		break;
	case GC_EXIT_TIMED_OUT:
		/* The hard deadline ended a join; the timeout it is,
		 * not a bad exit and not the child's signal. */
		result->outcome = GRANDCHILD_TIMED_OUT;
		break;
	default:
		result->outcome = GRANDCHILD_BAD_EXIT;
		break;
	}
}

static unsigned int remaining_ms(uint64_t deadline)
{
	uint64_t now = mono_ns();

	return now >= deadline ? 0
			       : (unsigned int)((deadline - now) / 1000000ULL);
}

/* A cap or debit denial, paced for a dedicated slot and cooled
 * down for a random child.  The cooldown re-answers this denial,
 * counted each time, until it runs out: a slot freed inside it is
 * taken up to 50 ms late, which is the price of no scan. */
static enum grandchild_outcome denial(const struct grandchild_options *opts,
				      struct grandchild_result *result,
				      enum grandchild_outcome outcome)
{
	result->outcome = outcome;
	result->unreapable_debit =
		__atomic_load_n(&shm->race_unreapable_debit,
				__ATOMIC_RELAXED);
	if (opts->pace_denial) {
		race_sleep_ms(GRANDCHILD_DENIAL_PACE_MS);
	} else if (opts->claim_cap) {
		denial_cooldown.until_ns = mono_ns() +
			GC_DENIAL_COOLDOWN_MS * 1000000ULL;
		denial_cooldown.outcome = outcome;
	}
	return outcome;
}

static enum grandchild_outcome grandchild_run_op(struct childdata *child,
						const struct race_customer_ops *customer,
						uint64_t seed,
						const struct grandchild_options *opts,
						struct grandchild_result *result)
{
	struct gc_fork_state st;
	struct gc_slot slot = { 0, 0, false };
	struct gc_saved_rlimits saved;
	cpu_set_t affinity;
	sigset_t blocked, saved_mask;
	uint64_t wall_start, fork_start, cpu_before;
	uint64_t kill_deadline, total_deadline, abandoned_deadline;
	enum gc_wait waited;
	unsigned int cpus, remaining;
	int pidfd, status = 0, fork_errno;
	bool timed_out = false;
	pid_t pid;

	memset(result, 0, sizeof(*result));
	memset(&st, 0, sizeof(st));
	/* One clock for the whole op: the abandoned wait and the fork
	 * come out of the kill budget, and the reap gets only what
	 * the total leaves it, so a slow fork cannot push the reap
	 * past the dispatcher's alarm(1) by a fresh grace.  Neither
	 * fork() nor scheduling is deadline-interruptible, so the
	 * total bounds the waits, not a task the kernel will not
	 * run. */
	wall_start = mono_ns();
	kill_deadline = wall_start + (uint64_t)opts->kill_ms * 1000000ULL;
	total_deadline = kill_deadline +
		(uint64_t)opts->reap_ms * 1000000ULL;
	abandoned_deadline = wall_start +
		(uint64_t)GC_ABANDONED_WAIT_MS * 1000000ULL;
	if (abandoned_deadline > kill_deadline)
		abandoned_deadline = kill_deadline;
	if (!abandoned_clear(abandoned_deadline)) {
		result->outcome = GRANDCHILD_ABANDONED;
		result->unreapable_debit =
			__atomic_load_n(&shm->race_unreapable_debit,
					__ATOMIC_RELAXED);
		return result->outcome;
	}
	result->unreapable_debit =
		__atomic_load_n(&shm->race_unreapable_debit,
				__ATOMIC_RELAXED);
	if (opts->claim_cap && !opts->pace_denial &&
	    mono_ns() < denial_cooldown.until_ns) {
		result->outcome = denial_cooldown.outcome;
		return result->outcome;
	}
	/* The debit before the cap: it is one load, and a fleet at
	 * its unreapable bound must not claim a lease to be told no.
	 * Runs already in flight can overshoot the bound by their
	 * own wedges; no new one starts past it. */
	if (result->unreapable_debit >= GRANDCHILD_DEBIT_MAX)
		return denial(opts, result, GRANDCHILD_DEBIT_DENIED);
	cpus = grandchild_captured_affinity(&affinity)
		? (unsigned int)CPU_COUNT(&affinity) : num_online_cpus;
	if (opts->claim_cap && !slot_claim(&slot, cpus ? cpus : 1))
		return denial(opts, result, GRANDCHILD_CAP_DENIED);
	st.cpu_offset = slot.held ? slot.index
		: (unsigned int)(splitmix64_mix(seed ^
						0x9e3779b97f4a7c15ULL) %
				 RACE_INFLIGHT_MAX);

	gc_lift_for_fork(&saved);
	/* Raw and untracked: alloc_shared() would track the page
	 * containment has to keep, and poison it under ASAN besides. */
	st.report = mmap(NULL, page_size, PROT_READ | PROT_WRITE,
			 MAP_ANON | MAP_SHARED, -1, 0);
	if (st.report == MAP_FAILED) {
		result->err = errno;
		result->outcome = GRANDCHILD_SETUP_FAILED;
		gc_restore_rlimits(&saved);
		slot_release(&slot);
		return result->outcome;
	}
	__atomic_store_n(&st.report->budget_ms, GC_BUDGET_UNSTAMPED,
			 __ATOMIC_RELAXED);
	st.customer = customer;
	st.opts = *opts;
	st.opts.kill_ms = remaining_ms(kill_deadline);
	st.seed = seed;
	st.parent_pid = getpid();
	st.parent_pidfd = open_pidfd(st.parent_pid);
#ifdef __NR_close_range
	st.close_range_excluded = syscall_nr_is_excluded(__NR_close_range);
#endif

	/* SIGCHLD is fuzzable, and SIG_IGN or SA_NOCLDWAIT would
	 * autoreap the status away.  Every signal blocked before the
	 * fork, so none runs a fuzzed or trinity handler in the
	 * grandchild while shm is mapped; put back here at once. */
	gc_set_disposition(SIGCHLD, SIG_DFL);
	sigfillset(&blocked);
	(void)sigprocmask(SIG_BLOCK, &blocked, &saved_mask);
	cpu_before = rusage_children_ns();
	fork_start = mono_ns();
	pid = fork();
	fork_errno = errno;
	if (pid == 0)
		RACE_PROCESS_EXIT(gc_body(&st));
	(void)sigprocmask(SIG_SETMASK, &saved_mask, NULL);
	result->fork_ns = mono_ns() - fork_start;
	if (pid < 0) {
		result->err = fork_errno;
		if (result->err == ENOMEM)
			pidns_note_fork_enomem();
		result->outcome = GRANDCHILD_FORK_FAILED;
		gc_restore_rlimits(&saved);
		if (st.parent_pidfd >= 0)
			close(st.parent_pidfd);
		(void)munmap(st.report, page_size);
		slot_release(&slot);
		return result->outcome;
	}
	result->pid = pid;
	(void)setpgid(pid, pid);
	/* The budget the fork left, teardown out, before anything
	 * slower: the grandchild is waiting on this stamp. */
	remaining = remaining_ms(kill_deadline);
	__atomic_store_n(&st.report->budget_ms,
			 remaining > GC_TEARDOWN_MS
				 ? remaining - GC_TEARDOWN_MS : 0,
			 __ATOMIC_RELEASE);
	stamp_child(child, customer, seed, pid, true);
	pidfd = open_pidfd(pid);
	gc_restore_rlimits(&saved);
	if (st.parent_pidfd >= 0)
		close(st.parent_pidfd);

	waited = wait_observed(pid, pidfd, kill_deadline);
	if (waited == GC_WAIT_RUNNING) {
		timed_out = true;
		if (pid > 1)
			(void)kill(-pid, SIGKILL);
		(void)kill(pid, SIGKILL);
		waited = wait_observed(pid, pidfd, total_deadline);
	}
	if (waited == GC_WAIT_RUNNING) {
		/* Still there past the total: D state, SIGKILL pending.  The group again,
		 * for a tracee forked after the first kill, then the
		 * abandoned slot and the debit: the lease will expire,
		 * the debit will not. */
		if (pid > 1)
			(void)kill(-pid, SIGKILL);
		(void)kill(pid, SIGKILL);
		abandoned.pid = pid;
		/* No fd kept: the child resumes fuzzing, and a dup2
		 * could replace a low pidfd with a pool file the
		 * retry would then close. */
		if (pidfd >= 0)
			close(pidfd);
		abandoned.pidfd = -1;
		abandoned.slot = slot;
		abandoned.debited = true;
		result->outcome = GRANDCHILD_UNREAPABLE;
		clamp_report(result, customer, st.report, opts);
		result->unreapable_debit =
			debit_add(1 + result->report.unreapable_tracees);
		result->wall_ns = mono_ns() - wall_start;
		(void)munmap(st.report, page_size);
		stamp_child(child, customer, seed, pid, false);
		return result->outcome;
	}
	if (pidfd >= 0)
		close(pidfd);
	if (waited == GC_WAIT_ZOMBIE && !reap_observed(pid, &status))
		waited = GC_WAIT_GONE;
	if (waited == GC_WAIT_GONE) {
		/* No status to classify and no pid held for a group
		 * kill.  SIGCHLD was repaired and nothing else of this
		 * child waits during an op, so this is a bad exit
		 * unless the kill already named it. */
		result->outcome = timed_out ? GRANDCHILD_TIMED_OUT
					    : GRANDCHILD_BAD_EXIT;
	} else {
		classify(result, status, timed_out);
	}
	clamp_report(result, customer, st.report, opts);
	result->unreapable_debit =
		debit_add(result->report.unreapable_tracees);
	result->wall_ns = mono_ns() - wall_start;
	/* Nothing else of this child's reaps during an op, so the
	 * delta is the grandchild and what it waited for. */
	{
		uint64_t cpu_after = rusage_children_ns();

		result->cpu_ns = cpu_after > cpu_before
			? cpu_after - cpu_before : 0;
	}
	(void)munmap(st.report, page_size);
	slot_release(&slot);
	stamp_child(child, customer, seed, pid, false);
	return result->outcome;
}

/*
 * A fuzzed timer slack -- procfs-writer reaches /proc/self/timerslack_ns
 * with values up to 2^64-1 -- stretches every sleep and poll timeout the
 * op bounds its waits with, and the fork would take it as its default
 * slack too.  Run the op at the kernel's default and hand the child its
 * own slack back.  The raw call reads it whole, where glibc's prctl()
 * returns an int; a value in the top 4095 reads as -1, which restores
 * as ULONG_MAX, as unbounded as what it stands for.
 */
enum grandchild_outcome grandchild_run(struct childdata *child,
				       const struct race_customer_ops *customer,
				       uint64_t seed,
				       const struct grandchild_options *opts,
				       struct grandchild_result *result)
{
	long slack = syscall(SYS_prctl, PR_GET_TIMERSLACK, 0, 0, 0, 0);
	enum grandchild_outcome outcome;

	(void)prctl(PR_SET_TIMERSLACK, GC_TIMER_SLACK_NS, 0, 0, 0);
	outcome = grandchild_run_op(child, customer, seed, opts, result);
	(void)prctl(PR_SET_TIMERSLACK, (unsigned long)slack, 0, 0, 0);
	return outcome;
}
