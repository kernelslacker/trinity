/*
 * Self-check for futex's sanitiser and final-slot hook: a call whose final
 * op is a timed wait reaches the kernel with the short timeout utime is
 * clamped to, whichever futex words were picked and whatever op the
 * sanitiser built, never the address the generator drew, whose bytes the
 * kernel would take as a wait of any length; an op the kernel reads an
 * absolute time for gets that clock's now plus the clamp.  FUTEX_WAIT
 * never carries FUTEX_CLOCK_REALTIME, which do_futex() refuses on it, and
 * FUTEX_WAIT_BITSET and FUTEX_LOCK_PI2 sometimes do.  A
 * FUTEX_WAKE_OP's op word is laid out as FUTEX_OP() lays it, and a
 * FUTEX_CMP_REQUEUE_PI mostly wakes the one waiter futex_requeue() allows.
 * A compat call reads the
 * slot as its low 32 bits, and a time32 one the timeout as an
 * old_timespec32, so the clamp must sit below 4 GiB in that layout for
 * one, and so must the futex words, where a mapping there can hold them.
 * A PI op is told by its command, as the kernel decodes the op, and the
 * nice value the sanitiser sets for one is reset by what it set, whatever
 * the op became.
 */

#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "arg_coupling.h"	/* validate_arg_coupling */
#include "child.h"		/* struct childdata */
#include "debug.h"		/* BUG */
#include "arch.h"		/* page_size */
#include "fake_objects.h"	/* fake_get_objhead, fake_no_objhead */
#include "kernel/compat.h"	/* struct old_timespec32 */
#include "kernel/futex.h"	/* FUTEX_UNLOCK_PI_LIST64 */
#include "maps.h"		/* struct map */
#include "objects.h"		/* struct objhead */
#include "syscall.h"		/* struct syscallrecord */
#include "syscalls/syscalls.h"	/* syscall_futex */
#include "utils.h"		/* waitpid_eintr */

extern struct childdata *fake_this_child;	/* fake_shm.c */
extern bool (*fake_clock_read_hook)(clockid_t clk,
				    struct timespec *ts);	/* fake_parent.c */
extern unsigned long fake_heap_start, fake_heap_size;	/* fake_shm.c */

/* futex on i386, which takes time32. */
#define NR_FUTEX_TIME32	240

uint32_t *get_shared_futex_word(void)
{
	return NULL;
}

/* setpriority() stand-in: armed, it counts the nice values set and the
 * resets to 0 and leaves the task's alone; else it forwards. */
static bool nice_armed;
static unsigned int nice_sets, nice_resets;

int __real_setpriority(int which, id_t who, int prio);
int __wrap_setpriority(int which, id_t who, int prio);
int __wrap_setpriority(int which, id_t who, int prio)
{
	if (!nice_armed)
		return __real_setpriority(which, who, prio);
	if (prio == 0)
		nice_resets++;
	else
		nice_sets++;
	return 0;
}

/* A child's mappings, one past 4 GiB and one below, which the futex
 * words are drawn from; no lock pool still.  HIGH_MAP is the pool's
 * first entry, so a pool cut to one entry holds only it. */
#define HIGH_MAP	0x7e0000000000UL
#define LOW_MAP		0x40000000UL

static struct objhead anon_pool;

/* The heap probe takes this, so the pool readers accept it as storage. */
static struct {
	struct object *array[2];
	struct object objs[2];
} store;

static struct objhead *maps_only(enum obj_scope scope, enum objecttype type)
{
	if (scope == OBJ_LOCAL && type == OBJ_MMAP_ANON)
		return &anon_pool;
	return NULL;
}

static void fill_anon_pool(void)
{
	unsigned long ptrs[2] = { HIGH_MAP, LOW_MAP };
	unsigned int i;

	memset(&store, 0, sizeof(store));
	for (i = 0; i < 2; i++) {
		store.objs[i].obj_type = OBJ_MMAP_ANON;
		store.objs[i].map.ptr = (void *) ptrs[i];
		store.objs[i].map.size = 16 * page_size;
		store.array[i] = &store.objs[i];
	}
	anon_pool.array = store.array;
	anon_pool.num_entries = 2;
	anon_pool.array_capacity = 2;
}

/* Runs, which take the rarest branch, one in four, all but one time in
 * about 10^8. */
#define RUNS	64

/* A futex lock pool of two words, both held, so the sanitiser's trylock
 * finds them contended. */
static struct objhead lock_pool;
static struct object *lock_array[2];
static struct object lock_objs[2];

static struct objhead *held_locks(enum obj_scope scope, enum objecttype type)
{
	(void) scope;
	return type == OBJ_FUTEX ? &lock_pool : NULL;
}

/* Runs that reach the contended trylock, one in eight, a hundred times
 * or more. */
#define PI_RUNS	1024

/*
 * FUTEX_UNLOCK_PI_LIST64 is a PI op: a contended trylock turns it into
 * FUTEX_LOCK_PI, never the FUTEX_WAIT a non-PI op may become, and one the
 * sanitiser leaves as it is is held to the 0 futex_unlock_pi() returns.
 * Run in a child: the sanitiser renices the task it runs in for a PI op,
 * which an unprivileged one cannot take back.
 */
static void pi_composite_judged_by_command(void)
{
	unsigned int i;
	int status;
	pid_t pid;

	pid = fork();
	if (pid < 0)
		BUG("futex: fork failed");
	if (pid > 0) {
		if (waitpid_eintr(pid, &status, 0) != pid)
			BUG("futex: cannot reap the PI op child");
		if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
			BUG("futex: a PI op was judged by its raw op");
		return;
	}

	for (i = 0; i < 2; i++) {
		lock_objs[i].obj_type = OBJ_FUTEX;
		lock_objs[i].lock.futex = 1;	/* held */
		lock_array[i] = &lock_objs[i];
	}
	lock_pool.array = lock_array;
	lock_pool.num_entries = 2;
	lock_pool.array_capacity = 2;
	fake_get_objhead = held_locks;
	for (i = 0; i < PI_RUNS; i++) {
		struct syscallrecord rec;

		memset(&rec, 0, sizeof(rec));
		rec.a2 = FUTEX_UNLOCK_PI_LIST64;
		syscall_futex.sanitise(&rec);
		if ((rec.a2 & ~(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME)) ==
		    FUTEX_WAIT) {
			fprintf(stderr, "futex: a contended FUTEX_UNLOCK_PI_LIST64 became a FUTEX_WAIT\n");
			_exit(1);
		}
		if (rec.a2 == FUTEX_UNLOCK_PI_LIST64 &&
		    rec.rettype != RET_ZERO_SUCCESS) {
			fprintf(stderr, "futex: a FUTEX_UNLOCK_PI_LIST64 was not held to a zero return\n");
			_exit(1);
		}
	}
	_exit(0);
}

/*
 * A PI op the sanitiser set a nice value for, which a rewrite then turns
 * into a FUTEX_WAKE, still has that nice value reset at the call's end,
 * as the dispatcher ends it; a WAKE it built and a rewrite turned into a
 * PI op has none to reset.
 */
static void nice_reset_by_what_was_set(void)
{
	struct syscallrecord rec;
	unsigned int i;

	fake_get_objhead = fake_no_objhead;
	nice_armed = true;
	/* The value the sanitiser draws can be 0, which the stand-in counts
	 * as a reset: wait for any call from it, then count the call's end
	 * afresh. */
	for (i = 0; i < RUNS && nice_sets + nice_resets == 0; i++) {
		memset(&rec, 0, sizeof(rec));
		rec.a2 = FUTEX_LOCK_PI;
		syscall_futex.sanitise(&rec);
	}
	if (nice_sets + nice_resets == 0)
		BUG("futex: the sanitiser never set a nice value for a PI op");
	nice_sets = nice_resets = 0;
	rec.a2 = FUTEX_WAKE;
	if (syscall_futex.post != NULL)
		syscall_futex.post(&rec);
	if (syscall_futex.cleanup != NULL)
		syscall_futex.cleanup(&rec);
	if (nice_sets != 0 || nice_resets != 1)
		BUG("futex: a PI op rewritten to a WAKE kept the nice value its sanitiser set");

	nice_sets = nice_resets = 0;
	memset(&rec, 0, sizeof(rec));
	rec.a2 = FUTEX_WAKE;
	syscall_futex.sanitise(&rec);
	rec.a2 = FUTEX_LOCK_PI;
	if (syscall_futex.post != NULL)
		syscall_futex.post(&rec);
	if (syscall_futex.cleanup != NULL)
		syscall_futex.cleanup(&rec);
	if (nice_sets != 0 || nice_resets != 0)
		BUG("futex: a WAKE rewritten to a PI op touched the nice value");
	nice_armed = false;
	fake_get_objhead = NULL;
}

/* What the two clocks an absolute futex timeout is read on say, a few
 * microseconds short of a second, so the clamp carries into tv_sec. */
static const struct timespec realtime_now = { 1800000000, 999996000 };
static const struct timespec monotonic_now = { 123456, 999999000 };

static bool pinned_clocks(clockid_t clk, struct timespec *ts)
{
	if (clk == CLOCK_REALTIME)
		*ts = realtime_now;
	else if (clk == CLOCK_MONOTONIC)
		*ts = monotonic_now;
	else
		return false;
	return true;
}

/* Whether @ts lies no earlier than @now and no more than the clamp, a
 * second and 5 ms, past it, a normalised timespec. */
static bool deadline_within_clamp(const struct timespec *ts,
				  const struct timespec *now)
{
	long long ns = (long long) (ts->tv_sec - now->tv_sec) * 1000000000LL +
		       (ts->tv_nsec - now->tv_nsec);

	return ts->tv_nsec >= 0 && ts->tv_nsec < 1000000000L &&
	       ns >= 0 && ns <= 1005000000LL;
}

/* Runs over which a lock pool held by someone else sends one sanitiser
 * draw in eight to WAKE_OP and one in sixteen to CMP_REQUEUE_PI. */
#define OP_RUNS	8192

/*
 * futex_atomic_op_inuser() reads FUTEX_WAKE_OP's op from bits 28-30, the
 * shift flag from bit 31, the comparison from bits 24-27, oparg from 12-23
 * and cmparg from 0-11: the op word draws every op and comparison there,
 * and a shifted oparg stays inside 0 to 31 most of the time, past which
 * the kernel logs it.  futex_requeue() refuses a FUTEX_CMP_REQUEUE_PI that
 * wakes other than one waiter, which most of them ask for.
 */
static void wake_op_and_requeue_pi_drawn(void)
{
	unsigned int ops_seen = 0, cmps_seen = 0;
	unsigned int shifted = 0, shift_in_range = 0;
	unsigned int requeue_pi = 0, wake_one = 0;
	unsigned int i;

	for (i = 0; i < 2; i++) {
		lock_objs[i].obj_type = OBJ_FUTEX;
		lock_objs[i].lock.futex = 1;	/* held */
		lock_array[i] = &lock_objs[i];
	}
	lock_pool.array = lock_array;
	lock_pool.num_entries = 2;
	lock_pool.array_capacity = 2;
	fake_get_objhead = held_locks;
	for (i = 0; i < OP_RUNS; i++) {
		struct syscallrecord rec;
		uint32_t word;

		memset(&rec, 0, sizeof(rec));
		rec.a2 = FUTEX_WAKE;
		syscall_futex.sanitise(&rec);
		if (rec.a2 == FUTEX_CMP_REQUEUE_PI) {
			requeue_pi++;
			wake_one += rec.a3 == 1;
			continue;
		}
		if (rec.a2 != FUTEX_WAKE_OP)
			continue;
		word = (uint32_t) rec.a6;
		if (((word >> 28) & 7) > FUTEX_OP_XOR ||
		    ((word >> 24) & 0xf) > FUTEX_OP_CMP_GE)
			BUG("futex: a WAKE_OP op word names no op or comparison");
		ops_seen |= 1u << ((word >> 28) & 7);
		cmps_seen |= 1u << ((word >> 24) & 0xf);
		if (word >> 31) {
			shifted++;
			shift_in_range += ((word >> 12) & 0xfff) <= 31;
		}
	}
	fake_get_objhead = NULL;
	if (ops_seen != 0x1f || cmps_seen != 0x3f)
		BUG("futex: a WAKE_OP op word never drew some op or comparison");
	if (shifted < 100 || shift_in_range * 4 < shifted * 3 ||
	    shift_in_range == shifted)
		BUG("futex: a shifted WAKE_OP oparg is not in 0 to 31 most of the time");
	if (requeue_pi < 100 || wake_one * 4 < requeue_pi * 3 ||
	    wake_one == requeue_pi)
		BUG("futex: a CMP_REQUEUE_PI does not mostly wake the one waiter it may");
}

void futex_self_check(void);
void futex_self_check(void)
{
	static const struct timespec drawn = { .tv_sec = LONG_MAX };
	/* The clock the kernel reads each op's timeout on, futex_init_timeout()
	 * and do_futex(); none for FUTEX_WAIT's relative one. */
	static const struct {
		unsigned long op;
		const struct timespec *clock;
	} rewritten_to[] = {
		{ FUTEX_WAIT, NULL },
		{ FUTEX_WAIT_BITSET | FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME,
		  &realtime_now },
		{ FUTEX_WAIT_BITSET, &monotonic_now },
		{ FUTEX_WAIT_REQUEUE_PI | FUTEX_CLOCK_REALTIME, &realtime_now },
		{ FUTEX_LOCK_PI, &realtime_now },
		{ FUTEX_LOCK_PI2, &monotonic_now },
		{ FUTEX_LOCK_PI2 | FUTEX_CLOCK_REALTIME, &realtime_now },
	};
	static struct childdata compat;
	struct syscallrecord rec, *crec = &compat.syscall;
	unsigned int i, realtime_bitsets = 0, realtime_pi2[2] = { 0, 0 };
	bool armed = false;

	/* The lock and mapping pools stay empty, as does the shared word
	 * pool, so every branch of the sanitiser finds no futex word to
	 * use. */
	fake_get_objhead = fake_no_objhead;
	for (i = 0; i < RUNS; i++) {
		const struct timespec *ts;

		memset(&rec, 0, sizeof(rec));
		rec.a2 = FUTEX_WAIT;
		rec.a4 = (unsigned long) &drawn;
		syscall_futex.sanitise(&rec);
		if (validate_arg_coupling(&rec, &syscall_futex) != 0)
			BUG("futex: a FUTEX_WAIT was refused");

		ts = (const struct timespec *) rec.a4;
		if (ts == &drawn || ts->tv_sec > 1 || ts->tv_nsec >= 5000000)
			BUG("futex: a FUTEX_WAIT kept the timeout the generator drew");
		if (rec.a2 & FUTEX_CLOCK_REALTIME)
			BUG("futex: a FUTEX_WAIT took FUTEX_CLOCK_REALTIME, which do_futex() refuses");
	}
	for (i = 0; i < RUNS; i++) {
		memset(&rec, 0, sizeof(rec));
		rec.a2 = FUTEX_WAIT_BITSET;
		syscall_futex.sanitise(&rec);
		realtime_bitsets += (rec.a2 & FUTEX_CLOCK_REALTIME) != 0;
	}
	if (realtime_bitsets == 0)
		BUG("futex: no FUTEX_WAIT_BITSET took FUTEX_CLOCK_REALTIME");
	/* LOCK_PI2 takes it too, shared and private alike.  A PI op's
	 * sanitiser may set a nice value, which goes to the stand-in. */
	nice_armed = true;
	for (i = 0; i < RUNS; i++) {
		bool private;

		memset(&rec, 0, sizeof(rec));
		rec.a2 = i & 1 ? FUTEX_LOCK_PI2_PRIVATE : FUTEX_LOCK_PI2;
		syscall_futex.sanitise(&rec);
		private = (rec.a2 & FUTEX_PRIVATE_FLAG) != 0;
		realtime_pi2[private] += (rec.a2 & FUTEX_CLOCK_REALTIME) != 0;
		syscall_futex.cleanup(&rec);
	}
	nice_armed = false;
	nice_sets = nice_resets = 0;
	if (realtime_pi2[0] == 0 || realtime_pi2[1] == 0)
		BUG("futex: no FUTEX_LOCK_PI2 took FUTEX_CLOCK_REALTIME");

	/* A WAKE the sanitiser built and a rewrite turned into a timed wait,
	 * by the command whatever modifiers it carries, is clamped all the
	 * same, an absolute timeout on its own clock; one left a CMP_REQUEUE
	 * keeps its slot, nr_requeue to it. */
	fake_clock_read_hook = pinned_clocks;
	for (i = 0; i < ARRAY_SIZE(rewritten_to); i++) {
		const struct timespec *ts;

		memset(&rec, 0, sizeof(rec));
		rec.a2 = FUTEX_WAKE;
		syscall_futex.sanitise(&rec);
		rec.a2 = rewritten_to[i].op;
		rec.a4 = (unsigned long) &drawn;
		if (validate_arg_coupling(&rec, &syscall_futex) != 0)
			BUG("futex: a rewritten op was refused");

		ts = (const struct timespec *) rec.a4;
		if (ts == &drawn)
			BUG("futex: a rewrite onto a timed wait kept the timeout the generator drew");
		if (rewritten_to[i].clock == NULL ?
		    ts->tv_sec > 1 || ts->tv_nsec >= 5000000 :
		    !deadline_within_clamp(ts, rewritten_to[i].clock)) {
			fprintf(stderr, "futex: op %#lx: timeout %ld.%09ld\n",
				rewritten_to[i].op, (long) ts->tv_sec,
				(long) ts->tv_nsec);
			BUG("futex: a timed wait's deadline is not the clamp past its clock's now");
		}
	}
	fake_clock_read_hook = NULL;
	memset(&rec, 0, sizeof(rec));
	rec.a2 = FUTEX_WAKE;
	syscall_futex.sanitise(&rec);
	rec.a2 = FUTEX_CMP_REQUEUE;
	rec.a4 = 3;
	if (validate_arg_coupling(&rec, &syscall_futex) != 0 || rec.a4 != 3)
		BUG("futex: a CMP_REQUEUE's nr_requeue was taken for a timeout");

	/* A sanitiser builds the call in this_child()'s record, whose
	 * being compat sends its buffers to the low pool. */
	fake_this_child = &compat;
	for (i = 0; i < RUNS && !armed; i++) {
		const struct old_timespec32 *ts32;

		memset(crec, 0, sizeof(*crec));
		crec->do32bit = true;
		crec->nr = NR_FUTEX_TIME32;
		crec->a2 = FUTEX_WAIT;
		crec->a4 = (unsigned long) &drawn;
		syscall_futex.sanitise(crec);
		if (validate_arg_coupling(crec, &syscall_futex) != 0)
			BUG("futex: a compat FUTEX_WAIT was refused");

		if (crec->a4 > UINT32_MAX)
			BUG("futex: a compat call's timeout lies past 4 GiB");
		ts32 = (const struct old_timespec32 *) crec->a4;
		armed = ts32->tv_sec <= 1 && ts32->tv_nsec > 0 &&
			ts32->tv_nsec < 5000000;
	}
	fake_this_child = NULL;
	/* tv_nsec is 0 one time in 5 million, but every time where the
	 * native layout puts tv_sec's high half. */
	if (!armed)
		BUG("futex: a time32 call never read the clamp's nanoseconds");

	fill_anon_pool();
	fake_heap_start = (unsigned long) &store;
	fake_heap_size = sizeof(store);
	fake_get_objhead = maps_only;
	compat.mmap_pool_nonempty_mask = 1u << 0;	/* the ANON pool */
	fake_this_child = &compat;
	for (i = 0; i < RUNS; i++) {
		memset(crec, 0, sizeof(*crec));
		crec->do32bit = true;
		crec->nr = NR_FUTEX_TIME32;
		crec->a2 = FUTEX_WAKE;
		syscall_futex.sanitise(crec);

		if (crec->a1 != LOW_MAP || crec->a5 != LOW_MAP)
			BUG("futex: a compat call went without futex words below 4 GiB");
	}

	/* With only the high mapping to draw, a compat call's words must
	 * still lie below 4 GiB, not at an address its kernel truncates. */
	anon_pool.num_entries = 1;
	for (i = 0; i < RUNS; i++) {
		memset(crec, 0, sizeof(*crec));
		crec->do32bit = true;
		crec->nr = NR_FUTEX_TIME32;
		crec->a2 = FUTEX_WAKE;
		syscall_futex.sanitise(crec);

		if (crec->a1 > UINT32_MAX || crec->a5 > UINT32_MAX)
			BUG("futex: a compat call took a futex word past 4 GiB");
	}
	fake_this_child = NULL;
	fake_heap_size = 0;
	fake_get_objhead = NULL;

	pi_composite_judged_by_command();
	nice_reset_by_what_was_set();
	wake_op_and_requeue_pi_drawn();
}
