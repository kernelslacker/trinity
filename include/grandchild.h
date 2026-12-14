#pragma once

/*
 * The race grandchild: one contained fork per invocation
 * (lib/grandchild-containment.c states what containment proves
 * and what stays mapped), whose threads race sacrificial
 * anonymous objects and report over one private page.  Customers
 * see only this header.
 */

#include <sched.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#include "mono-time.h"
#include "splitmix.h"

struct childdata;
struct race_ctx;
struct race_thread;

enum race_customer_id {
	RACE_CUSTOMER_RANDOM = 0,	/* --race-customer only, never a run */
	RACE_CUSTOMER_MM,
	RACE_CUSTOMER_USERFAULTFD,
	RACE_CUSTOMER_SECCOMP,
	RACE_CUSTOMER_EPOLL,
	RACE_CUSTOMER_FUTEX,
	RACE_CUSTOMER_LIFECYCLE,
	NR_RACE_CUSTOMERS,
};

/* --race-customer, defined with the other parameter state. */
extern enum race_customer_id race_customer;

const char *race_customer_name(enum race_customer_id id);

/*
 * Report-page counters.  A customer's causal subset (its descriptor
 * names them) holds only events another thread had to cause: a fault
 * the mutator's unmap produced, a notification the supervisor
 * answered.  The rest are activity, so a run that spun without ever
 * overlapping is visible as such.
 */
enum race_counter {
	RC_MM_FAULTS,		/* causal: SIGSEGV/SIGBUS a toucher took */
	RC_MM_COPY_EFAULT,	/* causal: kernel copy into a gone slot */
	RC_MM_MUTATIONS,
	RC_MM_TOUCHES,
	RC_MM_COPIES,
	RC_UFFD_FAULTS_SERVED,	/* causal */
	RC_UFFD_EVENT_REMOVE,	/* causal */
	RC_UFFD_EVENT_UNMAP,	/* causal */
	RC_UFFD_EVENT_REMAP,	/* causal */
	RC_UFFD_MUTATIONS,
	RC_UFFD_TOUCHES,
	RC_SECCOMP_NOTIFS,	/* causal */
	RC_SECCOMP_REWRITTEN,	/* activity: changed check-to-send, CONTINUE sent */
	RC_SECCOMP_ADDFD,
	RC_SECCOMP_CONTINUES,
	RC_SECCOMP_INTERRUPTS,
	RC_EPOLL_EVENTS,	/* causal: round-stamped events collected */
	RC_EPOLL_READ_WAKES,	/* activity: blocking read returned */
	RC_EPOLL_CTL,
	RC_EPOLL_REUSED,
	RC_FUTEX_PI_CONTENDED,	/* causal: PI lock another task held */
	RC_FUTEX_EDEADLK,	/* causal */
	RC_FUTEX_OWNER_DIED,	/* causal */
	RC_FUTEX_REQUEUED,	/* causal */
	RC_FUTEX_WAITV_WOKEN,	/* causal */
	RC_FUTEX_OPS,
	RC_LIFE_STOPS,
	RC_LIFE_KILLS_MID_STOP,	/* causal: helper-caused, tracer collected */
	RC_LIFE_PIDFD_GETFD,	/* causal in bursts: only the helper does it */
	RC_LIFE_EXECS,
	RC_LIFE_CLONES,
	RC_LIFE_SEIZES,
	RC_LIFE_EXEC_SKIPPED,	/* no ELF for the arch, or exec refused */
	RC_NR_COUNTERS,
};

/*
 * The one untracked MAP_SHARED page a grandchild reports over.  A
 * pipe would lose the crashing runs; this survives them.  Every field
 * is written RELAXED by the grandchild and clamped by the child
 * before it is believed, since a kernel bug can scribble the page.
 */
struct grandchild_report {
	uint64_t counters[RC_NR_COUNTERS];
	uint64_t containment_ns;	/* fork return to contained */
	uint64_t customer_ns;		/* customer setup plus prologue */
	uint64_t causal_before_bursts;
	uint64_t direct_calls;
	uint64_t regions_unmapped;
	uint32_t threads;
	uint32_t rounds;
	uint32_t rounds_proved;
	uint32_t ready;			/* customer objects exist */
	uint32_t bursts_started;
	uint32_t affinity_failed;
	int32_t setup_errno;
	uint32_t setup_stage;
	uint32_t budget_ms;	/* child-stamped after fork: ms to the kill,
				 * teardown grace already out */
	uint32_t unreapable_tracees; /* debits the child must add */
};
_Static_assert(sizeof(struct grandchild_report) <= 4096,
	       "the report must fit the one page mapped for it");

/* Where a setup failure stopped, for the report and the tests. */
enum grandchild_setup_stage {
	GC_STAGE_NONE = 0,
	GC_STAGE_PARENT_GONE,
	GC_STAGE_CONTAINMENT,	/* dumpable, PDEATHSIG, group, budget */
	GC_STAGE_STDIO,
	GC_STAGE_UNMAP,
	GC_STAGE_CUSTOMER,
};

/* Unreapable tasks the fleet tolerates before race runs are refused:
 * a non-expiring debit, so the expiring in-flight leases cannot
 * accumulate D-state grandchildren and tracees for the run.  Runs
 * already in flight can overshoot it by their own wedges. */
#define GRANDCHILD_DEBIT_MAX	8U

/* A dedicated slot sleeps an instant refusal out at about run rate,
 * in the harness for the cap and the debit and in the op wrapper
 * for the refusals that precede it. */
#define GRANDCHILD_DENIAL_PACE_MS	200U

enum race_body_result {
	RACE_BODY_OK = 0,
	RACE_BODY_SETUP_FAILED,
	RACE_BODY_PROLOGUE_FAILED,
};

struct race_customer_ops {
	enum race_customer_id id;
	const char *name;
	enum race_body_result (*run)(struct race_ctx *ctx);
	/* Raw syscall() numbers the customer issues.  Checked against
	 * -x before the fork: inside, syscall_nr_is_excluded() would
	 * read the unmapped syscall tables. */
	const int *raw_syscalls;
	unsigned int nr_raw_syscalls;
	const enum race_counter *causal;
	unsigned int nr_causal;
};

/* Every customer, in enum order; the op wrapper picks from it. */
extern const struct race_customer_ops *const race_customers[];
extern const unsigned int nr_race_customers;

struct race_ctx {
	struct grandchild_report *report;
	const struct race_customer_ops *customer;
	uint64_t seed;
	uint64_t rnd;		/* the main thread's own stream */
	uint64_t entry_ns;	/* grandchild CLOCK_MONOTONIC at entry */
	uint64_t customer_start_ns;
	uint64_t deadline_ns;	/* burst deadline, set by race_run_roles */
	uint64_t hard_deadline_ns; /* prologues and long waits stop here */
	unsigned int cpu_offset; /* in-flight slot, so pinned roles spread */
	void *arg;		/* test bodies only; NULL in the fuzzer */
	unsigned int burst_ms;
	unsigned int kill_ms;
	unsigned int page_size;
	cpu_set_t affinity;	/* mask the roles were given */
	bool pin_roles;
};

struct race_sync;

struct race_thread {
	struct race_ctx *ctx;
	void *state;		/* the customer's shared object state */
	uint64_t rnd;
	unsigned int role;
	/* Harness-owned below: the pthread handle stays opaque so no
	 * customer needs pthread.h, and only the harness creates one. */
	uintptr_t handle;
	void (*fn)(struct race_thread *t);
	void (*burst)(struct race_thread *t, unsigned int round);
	struct race_sync *sync;
	bool worker;
	bool started;
};

struct race_role {
	void (*burst)(struct race_thread *t, unsigned int round);
	/* A worker's burst is a bounded quota.  The one non-worker, if
	 * any, is the monitor: it serves until race_workers_done() and
	 * so drains last, which is what lets a faulting worker finish
	 * its quota instead of wedging at the end barrier. */
	bool worker;
};

#define RACE_MAX_ROLES	8

/* Report bumps are RELAXED: counters order against nothing.  The
 * child usually reads the page after the reap, but an unreapable
 * grandchild (or a tracee that inherited it) may still be writing,
 * so it copies every field with a RELAXED atomic load and clamps it. */
static inline void race_count(struct race_ctx *ctx, enum race_counter c,
			      uint64_t n)
{
	__atomic_add_fetch(&ctx->report->counters[c], n, __ATOMIC_RELAXED);
}

static inline uint64_t race_counter_read(struct race_ctx *ctx,
					 enum race_counter c)
{
	return __atomic_load_n(&ctx->report->counters[c], __ATOMIC_RELAXED);
}

static inline void race_direct_calls(struct race_ctx *ctx, uint64_t n)
{
	__atomic_add_fetch(&ctx->report->direct_calls, n, __ATOMIC_RELAXED);
}

/* A customer stores 1 to report->ready once its objects exist, so
 * the run's setup was accepted whatever the prologue then does. */

/* Record @err as the refusal and answer the body result for it.  A
 * setup failure is counted and never latched: landlock, a namespace
 * or a hard rlimit disqualifies this child, not the customer. */
enum race_body_result race_setup_failed(struct race_ctx *ctx, int err);

/* One thread besides the caller, for a prologue that needs a second
 * task.  @distinguisher separates its random stream from the roles'.
 * Returns 0 or the pthread_create errno. */
int race_spawn(struct race_ctx *ctx, struct race_thread *t,
	       void (*fn)(struct race_thread *t), void *state,
	       unsigned int distinguisher);
void race_join(struct race_thread *t);

/*
 * Run @n roles in barrier-aligned rounds until the burst budget or
 * @max_rounds runs out: barrier, a drawn burst, barrier again.  Role
 * 0 runs on the calling thread and judges each finished round, so no
 * role decides the stop alone.  Returns 0, or the errno of a thread
 * that could not be created, with every role that did start joined.
 */
int race_run_roles(struct race_ctx *ctx, const struct race_role *roles,
		   unsigned int n, void *state, unsigned int max_rounds);

/* Has every worker finished @round's quota?  The monitor's exit
 * test; workers_done only grows, so this cannot miss a round. */
bool race_workers_done(struct race_thread *t, unsigned int round);

/* End the rounds after this one: a customer whose object is gone
 * (filter refused, uffd closed on a persistent error, a tracee
 * unreapable) must not spin the rest of its round budget. */
void race_stop_rounds(struct race_thread *t);

/* The burst quota for @round, drawn from the seed and the round so
 * every role derives the same number without sharing a stream. */
unsigned int race_round_quota(struct race_ctx *ctx, unsigned int round,
			      unsigned int lo, unsigned int hi);

/* Sleep @ms, restarting on a signal a customer sent itself. */
void race_sleep_ms(unsigned int ms);

/* A burst loop's exit test, so no round runs far past its deadline
 * on quotas alone.  Blocking calls still need their own timeouts. */
bool race_past_deadline(struct race_ctx *ctx);

/* The hard deadline prologues and long waits answer to, set before
 * containment from the child's post-fork budget stamp.  Remaining
 * milliseconds caps a blocking call's timeout; 0 is past it. */
bool race_past_hard_deadline(struct race_ctx *ctx);
unsigned int race_hard_remaining_ms(struct race_ctx *ctx);

/*
 * Leave this process now.  A macro, never a noreturn function: under
 * ASAN the compiler puts __asan_handle_no_return before a noreturn
 * call, and its stack unpoison CHECK-fails on a fork whose stack
 * bounds libasan never registered (main/spawn.c).  syscall() carries
 * no such attribute, so the raw exit is what runs.
 */
#ifdef __SANITIZE_ADDRESS__
#define RACE_PROCESS_EXIT(code)						\
	do {								\
		(void)syscall(SYS_exit_group, (code));			\
		__builtin_unreachable();				\
	} while (0)
#else
#define RACE_PROCESS_EXIT(code)	_exit(code)
#endif

enum grandchild_outcome {
	GRANDCHILD_CLEAN = 0,
	GRANDCHILD_SETUP_FAILED,
	GRANDCHILD_PROLOGUE_FAILED,
	GRANDCHILD_SIGNALLED,	/* a fatal signal the harness did not send */
	GRANDCHILD_BAD_EXIT,	/* an exit code no body result names */
	GRANDCHILD_TIMED_OUT,	/* the harness kill, and it reaped */
	GRANDCHILD_UNREAPABLE,	/* still there after the kill: D state */
	GRANDCHILD_FORK_FAILED,
	GRANDCHILD_CAP_DENIED,
	GRANDCHILD_DEBIT_DENIED, /* unreapable debit at its bound */
	GRANDCHILD_ABANDONED,	/* the abandoned slot is still occupied */
};

struct grandchild_options {
	unsigned int burst_ms;	/* 0 runs the prologue alone */
	unsigned int kill_ms;	/* fork to SIGKILL of the group */
	unsigned int reap_ms;	/* kill to abandoned */
	bool claim_cap;		/* the shm in-flight slots */
	bool pace_denial;	/* dedicated slot: sleep a denial out */
	void *arg;
};

struct grandchild_result {
	enum grandchild_outcome outcome;
	struct grandchild_report report;	/* clamped copy */
	uint64_t fork_ns;
	uint64_t wall_ns;
	uint64_t cpu_ns;	/* RUSAGE_CHILDREN delta, so a kill keeps it */
	pid_t pid;
	int signo;
	int err;
	bool causal_moved;	/* causal counters moved, a round proved */
	uint32_t unreapable_debit; /* the shm debit after this run */
};

/*
 * Fork one contained grandchild running @customer and reap it inside
 * the caller's alarm(1).  @child may be NULL only in the test binary,
 * where there is no childdata to stamp.
 */
enum grandchild_outcome grandchild_run(struct childdata *child,
				       const struct race_customer_ops *customer,
				       uint64_t seed,
				       const struct grandchild_options *opts,
				       struct grandchild_result *result);

/* The mask this child inherited, captured before bind_child_to_cpu()
 * could pin it to one CPU.  Private memory: childdata is shared and
 * scribbleable, and no sibling needs it. */
void grandchild_capture_affinity(void);
bool grandchild_captured_affinity(cpu_set_t *out);

/* Concurrency the shm slots admit for a mask of @cpus.  No canary
 * floor: a dedicated child denied is paced, and the window counts
 * claimed runs alone. */
unsigned int grandchild_inflight_cap(unsigned int cpus);

/* There is no portable D-state fixture and SIGKILL takes a stopped
 * task, so the abandoned-slot test plants a live pid of its own. */
void grandchild_plant_abandoned_for_test(pid_t pid, int pidfd);

/* Render @child's race stamp (" race=mm seed=0x.. pid=.. op_nr=..
 * active=1") into @buf, or 0 for no valid stamp.  Bounded and
 * sequence-checked, since childdata is scribbleable and the child
 * may be restamping it: parent diagnostics and kmsg bracketing are
 * the readers. */
int race_stamp_snprintf(char *buf, size_t buflen,
			const struct childdata *child);

/* Non-blocking abandoned-grandchild retry for the child's periodic
 * tick, so a demoted op does not leave a zombie for the child's
 * lifetime.  No-op with no abandoned slot. */
void grandchild_retry_abandoned(void);
