/*
 * Threads and barrier alignment for the race grandchild: the one
 * place in the tree a thread is created, and the deadlines the
 * roles and their customers answer to.  Its threads run contained,
 * so it includes no bookkeeping header.
 */

#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

#include "grandchild.h"
#include "grandchild-internal.h"

#define GC_THREAD_STACK		(256U * 1024U)

enum race_body_result race_setup_failed(struct race_ctx *ctx, int err)
{
	ctx->report->setup_stage = GC_STAGE_CUSTOMER;
	ctx->report->setup_errno = err;
	return RACE_BODY_SETUP_FAILED;
}

void race_sleep_ms(unsigned int ms)
{
	struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };

	while (nanosleep(&ts, &ts) != 0 && errno == EINTR)
		;
}

bool race_past_deadline(struct race_ctx *ctx)
{
	return ctx->deadline_ns != 0 && mono_ns() >= ctx->deadline_ns;
}

bool race_past_hard_deadline(struct race_ctx *ctx)
{
	return ctx->hard_deadline_ns != 0 &&
		mono_ns() >= ctx->hard_deadline_ns;
}

unsigned int race_hard_remaining_ms(struct race_ctx *ctx)
{
	uint64_t now = mono_ns();
	uint64_t ms;

	if (ctx->hard_deadline_ns == 0 || now >= ctx->hard_deadline_ns)
		return 0;
	ms = (ctx->hard_deadline_ns - now) / 1000000ULL;
	/* 0 is past it, so a sub-millisecond remainder is 1. */
	return ms != 0 ? (unsigned int)ms : 1;
}

static uint64_t causal_sum(struct race_ctx *ctx)
{
	uint64_t sum = 0;
	unsigned int i;

	for (i = 0; i < ctx->customer->nr_causal; i++)
		sum += race_counter_read(ctx, ctx->customer->causal[i]);
	return sum;
}

static void *thread_trampoline(void *arg)
{
	struct race_thread *t = arg;

	t->fn(t);
	return NULL;
}

static int spawn_thread(struct race_ctx *ctx, struct race_thread *t)
{
	pthread_attr_t attr;
	pthread_t handle;
	int err;

	err = pthread_attr_init(&attr);
	if (err != 0)
		return err;
	/* Explicit, since the child's RLIMIT_STACK may be a fuzzed
	 * 8 KiB and a role's buffers are sized against this. */
	(void)pthread_attr_setstacksize(&attr, GC_THREAD_STACK);
	err = pthread_create(&handle, &attr, thread_trampoline, t);
	(void)pthread_attr_destroy(&attr);
	if (err != 0)
		return err;
	t->handle = (uintptr_t)handle;
	t->started = true;
	__atomic_add_fetch(&ctx->report->threads, 1, __ATOMIC_RELAXED);
	return 0;
}

int race_spawn(struct race_ctx *ctx, struct race_thread *t,
	       void (*fn)(struct race_thread *t), void *state,
	       unsigned int distinguisher)
{
	memset(t, 0, sizeof(*t));
	t->ctx = ctx;
	t->state = state;
	t->fn = fn;
	t->role = distinguisher;
	t->rnd = splitmix64_mix(ctx->seed ^ (0x100000001b3ULL *
					     (distinguisher + 1)));
	return spawn_thread(ctx, t);
}

void race_join(struct race_thread *t)
{
	uint64_t deadline;
	int err;

	if (!t->started)
		return;
	/* Bounded by the hard deadline and half the teardown: a
	 * thread wedged in a blocking call its customer could not
	 * time out must not hang the join until the child's kill
	 * reads it as a signal.  Leaving the process is the only
	 * way out of a join, and code 5 is the timeout it is.  A
	 * wedged main role never reaches a join; the kill bounds
	 * that one. */
	deadline = t->ctx->hard_deadline_ns +
		GC_JOIN_GRACE_MS * 1000000ULL;
	for (;;) {
		err = pthread_tryjoin_np((pthread_t)t->handle, NULL);
		if (err != EBUSY)
			break;
		if (t->ctx->hard_deadline_ns != 0 && mono_ns() >= deadline)
			RACE_PROCESS_EXIT(GC_EXIT_TIMED_OUT);
		race_sleep_ms(1);
	}
	t->started = false;
}

struct race_sync {
	struct {
		uint32_t arrived;
		uint32_t state;
	} barrier[2];
	uint32_t local_sense[2][RACE_MAX_ROLES];
	uint32_t aborted;
	uint32_t stop;
	uint64_t workers_done;
	uint64_t deadline_ns;
	uint64_t causal_snapshot;
	struct race_ctx *ctx;
	unsigned int n;
	unsigned int workers;
	unsigned int max_rounds;
	int cpu_start[RACE_MAX_ROLES];
	int cpu_end[RACE_MAX_ROLES];
};

/* A barrier's state: the sense its last release set, and the abort
 * that ends it instead. */
#define BARRIER_SENSE	1U
#define BARRIER_ABORTED	2U

/*
 * End the barrier's open generation aborted, unless its last arrival
 * released it first.  One compare-and-swap on the state decides
 * between the two, so every role at the barrier takes the same
 * answer; answers it as barrier_wait() does.
 */
static bool barrier_abort(struct race_sync *sync, unsigned int which,
			  uint32_t open)
{
	uint32_t state = open;

	if (!__atomic_compare_exchange_n(&sync->barrier[which].state, &state,
					 open | BARRIER_ABORTED, false,
					 __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE) &&
	    !(state & BARRIER_ABORTED))
		return true;
	__atomic_store_n(&sync->aborted, 1, __ATOMIC_RELEASE);
	return false;
}

/*
 * Sense-reversing, so a role cannot lap one still leaving the last
 * round.  Aborted for a thread that could not be created, which
 * would otherwise leave the rest at the first barrier, and past
 * the hard deadline, so a role wedged in its burst does not hold
 * the others at a barrier until the kill.  An aborted role leaves
 * the rounds; the join then bounds the wedged one.  A role that
 * finds the deadline passed as the last arrival releases the round
 * takes the release if it landed first: a role leaving a round its
 * partners run strands any of them that waits on it.
 */
static bool barrier_wait(struct race_sync *sync, unsigned int which,
			 unsigned int role)
{
	uint32_t mine = sync->local_sense[which][role];
	uint32_t open = mine ^ BARRIER_SENSE;
	unsigned int spins = 0;

	/* Not arrived, so no release can land before the abort. */
	if (__atomic_load_n(&sync->aborted, __ATOMIC_ACQUIRE) ||
	    race_past_hard_deadline(sync->ctx)) {
		(void)barrier_abort(sync, which, open);
		return false;
	}
	if (__atomic_add_fetch(&sync->barrier[which].arrived, 1,
			       __ATOMIC_ACQ_REL) == sync->n) {
		uint32_t state = open;

		__atomic_store_n(&sync->barrier[which].arrived, 0,
				 __ATOMIC_RELAXED);
		if (!__atomic_compare_exchange_n(&sync->barrier[which].state,
						 &state, mine, false,
						 __ATOMIC_RELEASE,
						 __ATOMIC_ACQUIRE))
			return false;
	} else {
		for (;;) {
			uint32_t state = __atomic_load_n(
				&sync->barrier[which].state, __ATOMIC_ACQUIRE);

			if (state & BARRIER_ABORTED)
				return false;
			if (state == mine)
				break;
			if (__atomic_load_n(&sync->aborted, __ATOMIC_ACQUIRE)) {
				if (!barrier_abort(sync, which, open))
					return false;
				break;
			}
			if (++spins % 512 == 0) {
				if (race_past_hard_deadline(sync->ctx)) {
					if (!barrier_abort(sync, which, open))
						return false;
					break;
				}
				(void)sched_yield();
			}
		}
	}
	sync->local_sense[which][role] = open;
	return true;
}

bool race_workers_done(struct race_thread *t, unsigned int round)
{
	return __atomic_load_n(&t->sync->workers_done, __ATOMIC_ACQUIRE) >=
		(uint64_t)(round + 1) * t->sync->workers;
}

void race_stop_rounds(struct race_thread *t)
{
	/* Read only past the next start barrier, as the judge's stop
	 * is, so this round still ends with every role accounted. */
	if (t->sync != NULL)
		__atomic_store_n(&t->sync->stop, 1, __ATOMIC_RELEASE);
}

unsigned int race_round_quota(struct race_ctx *ctx, unsigned int round,
			      unsigned int lo, unsigned int hi)
{
	uint64_t state = splitmix64_mix(ctx->seed ^
					(0x9e3779b97f4a7c15ULL * (round + 1)));

	if (hi <= lo)
		return lo;
	return lo + (unsigned int)splitmix64_below(&state, hi - lo + 1);
}

static void pin_role(struct race_thread *t)
{
	struct race_ctx *ctx = t->ctx;
	cpu_set_t set;
	int cpus = CPU_COUNT(&ctx->affinity);
	int cpu, nth;

	if (!ctx->pin_roles || cpus < 2)
		return;
	/* Roles apart, and grandchildren apart: the in-flight slot
	 * offsets the whole role block, so the pinned half of a fleet
	 * does not pile every role 0 onto the mask's first CPU.
	 * Round-robin where the mask is narrower than the blocks.
	 * The other half of runs leave the scheduler to migrate the
	 * roles, which is its own race surface. */
	nth = (int)((ctx->cpu_offset * t->sync->n + t->role) %
		    (unsigned int)cpus);
	for (cpu = 0; cpu < CPU_SETSIZE; cpu++) {
		if (!CPU_ISSET(cpu, &ctx->affinity))
			continue;
		if (nth-- == 0)
			break;
	}
	CPU_ZERO(&set);
	CPU_SET(cpu, &set);
	/* Reported, never believed: the sched_getcpu() samples at
	 * both edges of a round are what prove it, so a failed pin
	 * costs proof only where the scheduler then serialised. */
	if (sched_setaffinity(0, sizeof(set), &set) != 0)
		__atomic_store_n(&ctx->report->affinity_failed, 1,
				 __ATOMIC_RELAXED);
}

static bool distinct_cpus(const int *cpu, unsigned int n)
{
	unsigned int i, j;

	for (i = 0; i < n; i++) {
		for (j = i + 1; j < n; j++) {
			if (cpu[i] >= 0 && cpu[j] >= 0 && cpu[i] != cpu[j])
				return true;
		}
	}
	return false;
}

/*
 * Role 0 alone, after the end barrier and before the next start one
 * can release: every role reached both barriers by construction, so
 * a proved round still needs distinct CPUs at both edges of the
 * burst and round-stamped causal counters that moved in it.  That
 * is not continuous overlap -- no sample here can show two roles
 * running at one instant -- it is roles that started and ended the
 * round apart, with an event another role had to cause between.
 * It also decides the stop, which the others read only past that
 * next barrier, so no role leaves a barrier short a partner.
 */
static void judge_round(struct race_sync *sync, unsigned int round)
{
	struct grandchild_report *report = sync->ctx->report;
	uint64_t causal = causal_sum(sync->ctx);

	__atomic_add_fetch(&report->rounds, 1, __ATOMIC_RELAXED);
	if (distinct_cpus(sync->cpu_start, sync->n) &&
	    distinct_cpus(sync->cpu_end, sync->n) &&
	    causal > sync->causal_snapshot)
		__atomic_add_fetch(&report->rounds_proved, 1,
				   __ATOMIC_RELAXED);
	sync->causal_snapshot = causal;
	if (round + 1 >= sync->max_rounds || mono_ns() >= sync->deadline_ns)
		__atomic_store_n(&sync->stop, 1, __ATOMIC_RELEASE);
}

static void role_main(struct race_thread *t)
{
	struct race_sync *sync = t->sync;
	unsigned int round;

	pin_role(t);
	for (round = 0; ; round++) {
		if (!barrier_wait(sync, 0, t->role))
			return;
		if (__atomic_load_n(&sync->stop, __ATOMIC_ACQUIRE))
			return;
		sync->cpu_start[t->role] = sched_getcpu();
		t->burst(t, round);
		sync->cpu_end[t->role] = sched_getcpu();
		if (t->worker)
			__atomic_add_fetch(&sync->workers_done, 1,
					   __ATOMIC_ACQ_REL);
		if (!barrier_wait(sync, 1, t->role))
			return;
		if (t->role == 0)
			judge_round(sync, round);
	}
}

int race_run_roles(struct race_ctx *ctx, const struct race_role *roles,
		   unsigned int n, void *state, unsigned int max_rounds)
{
	struct race_sync sync;
	struct race_thread threads[RACE_MAX_ROLES];
	unsigned int i;
	int err = 0;

	if (n == 0 || n > RACE_MAX_ROLES || max_rounds == 0)
		return EINVAL;
	memset(&sync, 0, sizeof(sync));
	memset(threads, 0, sizeof(threads));
	sync.ctx = ctx;
	sync.n = n;
	sync.max_rounds = max_rounds;
	for (i = 0; i < n; i++) {
		sync.local_sense[0][i] = 1;
		sync.local_sense[1][i] = 1;
		sync.cpu_start[i] = -1;
		sync.cpu_end[i] = -1;
		if (roles[i].worker)
			sync.workers++;
		threads[i].ctx = ctx;
		threads[i].state = state;
		threads[i].role = i;
		threads[i].fn = role_main;
		threads[i].burst = roles[i].burst;
		threads[i].sync = &sync;
		threads[i].worker = roles[i].worker;
		threads[i].rnd = splitmix64_mix(ctx->seed ^
						(0x100000001b3ULL * (i + 1)));
	}
	sync.deadline_ns = mono_ns() + (uint64_t)ctx->burst_ms * 1000000ULL;
	/* Never past the hard deadline, whatever the setup cost was:
	 * the teardown is already out of that one. */
	if (ctx->hard_deadline_ns != 0 &&
	    sync.deadline_ns > ctx->hard_deadline_ns)
		sync.deadline_ns = ctx->hard_deadline_ns;
	ctx->deadline_ns = sync.deadline_ns;
	sync.causal_snapshot = causal_sum(ctx);
	ctx->report->causal_before_bursts = sync.causal_snapshot;
	ctx->report->customer_ns = mono_ns() - ctx->customer_start_ns;
	__atomic_store_n(&ctx->report->bursts_started, 1, __ATOMIC_RELAXED);
	if (mono_ns() >= sync.deadline_ns)
		return 0;	/* setup ate the budget; no round at all */

	for (i = 1; i < n && err == 0; i++)
		err = spawn_thread(ctx, &threads[i]);
	if (err != 0) {
		__atomic_store_n(&sync.aborted, 1, __ATOMIC_RELEASE);
	} else {
		role_main(&threads[0]);
	}
	for (i = 1; i < n; i++)
		race_join(&threads[i]);
	return err;
}
