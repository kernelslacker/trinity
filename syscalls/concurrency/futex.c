/*
 * SYSCALL_DEFINE6(futex, u32 __user *, uaddr, int, op, u32, val,
	 struct timespec __user *, utime, u32 __user *, uaddr2, u32, val3)
 */
#include <limits.h>
#include <sys/time.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <inttypes.h>
#include "futex.h"
#include "kernel/futex.h"
#include "maps.h"
#include "objects.h"
#include "random.h"
#include "rnd.h"
#include "sanitise.h"
#include "shm.h"
#include "pids.h"

#define FUTEX_UNLOCKED (0)
#define FUTEX_LOCKED (!FUTEX_UNLOCKED)
#define NFUTEXES (5 * num_online_cpus)

/*
 * The kernel's FUTEX_CMD_MASK.  A uapi header that predates the robust
 * unlock modifiers defines it without their bits, which then stay in the
 * command a *_LIST* composite masks to.
 */
#define FUTEX_OP_CMD_MASK	~(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME | \
				  FUTEX_ROBUST_UNLOCK | FUTEX_ROBUST_LIST32)

static unsigned long futex_ops[] = {
	FUTEX_WAIT, FUTEX_WAKE, FUTEX_FD, FUTEX_REQUEUE,
	FUTEX_CMP_REQUEUE, FUTEX_WAKE_OP, FUTEX_LOCK_PI,
	FUTEX_UNLOCK_PI, FUTEX_TRYLOCK_PI, FUTEX_WAIT_BITSET,
	FUTEX_WAKE_BITSET, FUTEX_WAIT_REQUEUE_PI, FUTEX_CMP_REQUEUE_PI,
	FUTEX_WAIT_PRIVATE, FUTEX_WAKE_PRIVATE, FUTEX_REQUEUE_PRIVATE,
	FUTEX_CMP_REQUEUE_PRIVATE, FUTEX_WAKE_OP_PRIVATE, FUTEX_LOCK_PI_PRIVATE,
	FUTEX_UNLOCK_PI_PRIVATE, FUTEX_TRYLOCK_PI_PRIVATE,
	FUTEX_WAIT_BITSET_PRIVATE, FUTEX_WAKE_BITSET_PRIVATE,
	FUTEX_WAIT_REQUEUE_PI_PRIVATE, FUTEX_CMP_REQUEUE_PI_PRIVATE,
	FUTEX_LOCK_PI2, FUTEX_LOCK_PI2_PRIVATE,
	FUTEX_UNLOCK_PI_LIST64, FUTEX_UNLOCK_PI_LIST64_PRIVATE,
	FUTEX_UNLOCK_PI_LIST32, FUTEX_UNLOCK_PI_LIST32_PRIVATE,
	FUTEX_UNLOCK_WAKE_LIST64, FUTEX_UNLOCK_WAKE_LIST64_PRIVATE,
	FUTEX_UNLOCK_WAKE_LIST32, FUTEX_UNLOCK_WAKE_LIST32_PRIVATE,
	FUTEX_UNLOCK_BITSET_LIST64, FUTEX_UNLOCK_BITSET_LIST64_PRIVATE,
	FUTEX_UNLOCK_BITSET_LIST32, FUTEX_UNLOCK_BITSET_LIST32_PRIVATE,
};

/* By the command, as the kernel decodes the op, so that a *_PRIVATE,
 * FUTEX_CLOCK_REALTIME or *_LIST* variant counts as its base op. */
static inline bool futex_pi_cmd(int op)
{
	switch (op & FUTEX_OP_CMD_MASK) {
	case FUTEX_LOCK_PI:
	case FUTEX_LOCK_PI2:
	case FUTEX_TRYLOCK_PI:
	case FUTEX_UNLOCK_PI:
	case FUTEX_CMP_REQUEUE_PI:
	case FUTEX_WAIT_REQUEUE_PI:
		return true;
	default:
		return false;
	}
}

struct __lock * get_random_lock(void)
{
	struct object *obj;
	enum obj_scope scope;

	/*
	 * If a child creates a futex, it should add it to OBJ_LOCAL
	 * list instead, because if it segfaults, we'll end up with
	 * a stale address in a global list.
	 */
	if (this_child() == NULL)
		scope = OBJ_GLOBAL;
	else
		scope = OBJ_LOCAL;

	obj = get_random_object(OBJ_FUTEX, scope);
	/*
	 * objpool_check() is the source-of-truth gate: it filters out
	 * NULL, wild VAs (deferred-free aliased the slot to a recycled
	 * chunk between the picker's snapshot and the indexed load),
	 * and entries whose obj_type tag no longer reads as OBJ_FUTEX
	 * (the slot was reused for a different pool, or its in-pool
	 * memory was scribbled by a sibling fuzzed value-result
	 * syscall).  Without this gate &obj->lock was a stale interior
	 * pointer the caller dereferenced inside futex_trylock_or_wait
	 * -- the __cmpxchg on thislock->futex SIGSEGV'd in the
	 * 20260630-1603 run (15 reports, all rooted at futex.c:248 ->
	 * futex.c:256).  Mirrors the OBJ_FD_BPF_* /
	 * OBJ_FD_EPOLL get_random_object() consumers that already gate
	 * on objpool_check() before touching obj.
	 */
	if (!objpool_check(obj, OBJ_FUTEX))
		return NULL;

	return &obj->lock;
}

/*
 * A futex word at the start of a mapping get_map_handle() picks: it hands
 * a compat call, which reads each slot as its low 32 bits, a mapping below
 * 4 GiB when the pools hold one, and runs the pool guards on the way.
 */
static uint32_t * get_futex_mmap(const struct syscallrecord *rec)
{
	struct map_handle h;

	if (!get_map_handle(&h))
		return NULL;
	/* With no low mapping drawn, get_map_handle() hands a compat call
	 * one past 4 GiB, whose address the kernel would truncate onto
	 * whatever lies below and write through: take a low-pool word. */
	if (rec->do32bit &&
	    (unsigned long) h.map->ptr + sizeof(uint32_t) > (1UL << 32))
		return get_writable_struct(sizeof(uint32_t));
	return (uint32_t *) h.map->ptr;
}

/*
 * Ok, so futexes aren't actually created/destroyed, at least not in the
 * traditional way, such how we handle fds.
 *
 * However, create a special area in the shared memory playground dedicated
 * to futexes; such that we have "clean" (zero-initialized) list of aligned
 * 32-bit uaddresses to provide to futex(2).
 */
static inline void futex_init_lock(struct __lock *thislock)
{
	thislock->futex = 0;
	thislock->owner_pid = 0;
}

static void dump_futex(struct object *obj, __unused__ enum obj_scope scope)
{
	output(0, "futex: %x owner:%d scope:%d\n", obj->lock.futex, obj->lock.owner_pid, scope);
}

void create_futexes(void)
{
	struct objhead *head;
	unsigned int i;

	head = get_objhead(OBJ_GLOBAL, OBJ_FUTEX);
	head->dump = dump_futex;

	for (i = 0; i < NFUTEXES; i++) {
		struct object *obj = alloc_object();
		struct __lock *thislock = &obj->lock;

		futex_init_lock(thislock);
		add_object(obj, OBJ_GLOBAL, OBJ_FUTEX);
	}

	output(0, "Reserved/initialized %d futexes.\n", NFUTEXES);
}

REG_GLOBAL_OBJ(futexes, create_futexes);

/*
 * Seed a child's local OBJ_FUTEX pool from the global pool at fork time.
 * Mirrors init_child_mappings(): walk the global list under a capacity cap,
 * allocate a fresh local object per entry, copy the lock fields, and add to
 * OBJ_LOCAL.  Children then read only their own pool — no global list access,
 * no shm->objlock from child context.
 */
void init_child_futexes(void)
{
	struct objhead *head, *globalhead;
	struct object *globalobj;
	unsigned int idx;

	head = get_objhead(OBJ_LOCAL, OBJ_FUTEX);
	if (head == NULL)
		return;
	head->dump = dump_futex;

	globalhead = get_objhead(OBJ_GLOBAL, OBJ_FUTEX);
	if (globalhead == NULL || globalhead->array == NULL)
		return;

	for_each_obj(globalhead, globalobj, idx) {
		struct object *newobj;
		struct __lock *src, *dst;

		src = &globalobj->lock;

		newobj = alloc_object();
		dst = &newobj->lock;
		dst->futex = src->futex;
		dst->owner_pid = src->owner_pid;
		add_object(newobj, OBJ_LOCAL, OBJ_FUTEX);
	}
}

static inline uint32_t
__cmpxchg(uint32_t *uaddr, uint32_t oldval, uint32_t newval)
{
	return __sync_val_compare_and_swap(uaddr, oldval, newval);
}

static bool futex_trylock_or_wait(struct __lock *thislock, struct syscallrecord *rec)
{
	int status = thislock->futex;

	if (status == FUTEX_UNLOCKED) {
		status = __cmpxchg(&thislock->futex, FUTEX_UNLOCKED, FUTEX_LOCKED);
		if (status == FUTEX_UNLOCKED) {
			/*
			 * Boring scenario: uncontended lock, acquired it in
			 * userspace; so do whatever trinity was going to do
			 * anyway in the first place.
			 */
			thislock->owner_pid = mypid();
			return true;
		}
	}

	/*
	 * The lock condition could have raced by the time we are here, but
	 * whatever, this is a fuzzy tester and a concurrency is part of the mix.
	 * For the FUTEX_LOCK_PI, we'd be setting the waiters bit.
	 */
	if (!futex_pi_cmd(rec->a2) && RAND_BOOL()) {
		rec->a2 = RAND_BOOL() ? FUTEX_WAIT : FUTEX_WAIT_PRIVATE;
		rec->a3 = FUTEX_LOCKED;
	} else
		rec->a2 = FUTEX_LOCK_PI;

	return false;
}

static inline void futex_unlock(struct __lock *thislock)
{
	int status = thislock->futex;

	if (status == FUTEX_LOCKED) {
		thislock->owner_pid = 0;
		__cmpxchg(&thislock->futex, FUTEX_LOCKED, FUTEX_UNLOCKED);

		/*
		 * Blindly wakeup anyone blocked waiting on the lock.
		 *
		 * Could perfectly well be a bogus wakeup; don't even bother
		 * checking return val...
		 */
		syscall(SYS_futex, &thislock->futex, FUTEX_WAKE, 1, NULL, 0, 0);
		syscall(SYS_futex, &thislock->futex, FUTEX_UNLOCK_PI, 1, NULL, 0, 0);
	}
}

/*
 * FUTEX_OP() lays the op word out as futex_atomic_op_inuser() reads it:
 * the op in bits 28-30, FUTEX_OP_OPARG_SHIFT in 31, the comparison in
 * 24-27 and the 12-bit oparg and cmparg in 12-23 and 0-11.  A shifted op
 * takes 1 << oparg, which the kernel allows for an oparg of 0 to 31 and
 * logs, then masks, for any other, so most shifted draws keep it there.
 */
static inline unsigned int random_futex_wake_op(void)
{
	const unsigned int op_flags[] = {
		FUTEX_OP_SET, FUTEX_OP_ADD, FUTEX_OP_OR,
		FUTEX_OP_ANDN, FUTEX_OP_XOR,
	};
	const unsigned int cmp_flags[] = {
		FUTEX_OP_CMP_EQ, FUTEX_OP_CMP_NE, FUTEX_OP_CMP_LT,
		FUTEX_OP_CMP_LE, FUTEX_OP_CMP_GT, FUTEX_OP_CMP_GE,
	};
	unsigned int op = RAND_ARRAY(op_flags);
	unsigned int oparg = rnd_u32() & 0xfff;

	if (RAND_BOOL()) {
		op |= FUTEX_OP_OPARG_SHIFT;
		if (!ONE_IN(8))
			oparg = rnd_modulo_u32(32);
	}
	return FUTEX_OP(op, oparg, RAND_ARRAY(cmp_flags), rnd_u32() & 0xfff);
}

/*
 * Roughly half the calls will use the generic arguments,
 * with the occasional exception of using CLOCK_REALTIME,
 * when applicable to the correct cmd (avoid -ENOSYS).
 *
 * The other half can perform anyone of the following
 * operations, each with a ~25% chance, acting on at most
 * two uaddresses from a small pool selected randomly.
 *
 * (1) Perform a pseudo trylock/unlock. Contended scenarios
 * involve immediately blocking or doing a pi lock.
 *
 * (2) Wait/requeue, which pairs with one of the below wakes.

 * (3) WAKE_OP, or,
 * (4) a regular wake or directly requeueing.
 */
/*
 * Whether sanitise_futex() set a nice value that cleanup_futex() has not
 * reset yet.  The reset goes by this and not by the op, which a chain
 * substitution or RedQueen pin can rewrite between the two.
 */
static bool futex_niced;

static void sanitise_futex(struct syscallrecord *rec)
{
	struct __lock *lock1, *lock2;

	if (RAND_BOOL() && futex_pi_cmd(rec->a2)) {
		setpriority(PRIO_PROCESS, 0,
			    RAND_RANGE(PRIO_MIN, PRIO_MAX - 1));
		futex_niced = true;
	}

	/*
	 * We can either use one of our reserved futexes, or grab an
	 * address from the mmap playground -- which spices things up
	 * from a memory point of view, but should still be pretty
	 * trivial for the actual futex subsystem.
	 *
	 * A compat call, which reads each slot as its low 32 bits, always
	 * takes the playground: the reserved futexes sit in the objpool
	 * arena and the shared words in a shared mapping, both past 4 GiB.
	 */
	if (!rec->do32bit && RAND_BOOL()) {
		lock1 = get_random_lock();
		lock2 = get_random_lock();
		if (!lock1 || !lock2)
			goto out_setclock;

		rec->a1 = (unsigned long) &lock1->futex; /* uaddr */
		/* ^^ no, we do not have 64-bit futexes :P */
		rec->a5 = (unsigned long) &lock2->futex; /* uaddr2 */
	} else if (!rec->do32bit && RAND_BOOL()) {
		/*
		 * Pull from the shared cross-child futex word pool.  Same VA
		 * across children, so two unrelated children passing these
		 * addresses to FUTEX_WAIT / FUTEX_WAKE actually contend on
		 * the same kernel futex hash bucket -- something the
		 * per-child COW-private OBJ_FUTEX pool above can't reach.
		 *
		 * The shared futex-word mapping is mprotect PROT_READ
		 * post-freeze, so userspace cmpxchg on these words would
		 * SIGSEGV in the child.  We jump to out_setclock here,
		 * bypassing the userspace trylock branch (case 0 below)
		 * that would do exactly that.  Kernel-side writes from
		 * FUTEX_LOCK_PI / WAKE_OP simply return -EFAULT, which is
		 * acceptable fuzz.
		 */
		uint32_t *w1 = get_shared_futex_word();
		uint32_t *w2 = get_shared_futex_word();
		if (w1 == NULL || w2 == NULL)
			goto out_setclock;
		rec->a1 = (unsigned long) w1;
		rec->a5 = (unsigned long) w2;
		/*
		 * The shared pool is the whole reason these words exist:
		 * children share the VA and contend on the same kernel hash
		 * bucket.  *_PRIVATE ops route through the per-mm bucket and
		 * defeat that -- two children with the same shared uaddr but
		 * a _PRIVATE op never collide.  Strip FUTEX_PRIVATE_FLAG so
		 * the op picked from futex_ops[] (which mixes shared and
		 * _PRIVATE variants) reverts to its shared form.
		 */
		rec->a2 &= ~FUTEX_PRIVATE_FLAG;
		goto out_setclock;
	} else {
		rec->a1 = (unsigned long) get_futex_mmap(rec);
		rec->a5 = (unsigned long) get_futex_mmap(rec);
		goto out_setclock;
	}

	switch (rnd_modulo_u32(4)) {
	case 0:
		if (futex_trylock_or_wait(lock1, rec))
			futex_unlock(lock1);
		break;
	case 1:
		rec->a2 = FUTEX_WAIT_REQUEUE_PI;
		rec->a3 = 0;
		break;
	case 2:
		rec->a2 = FUTEX_WAKE_OP;
		rec->a3 = 1;
		rec->a6 = random_futex_wake_op();
		break;
	case 3:
		if (RAND_BOOL()) {
			rec->a2 = FUTEX_WAKE;
			rec->a3 = INT_MAX;
		} else  {
			/* futex_requeue() refuses a PI requeue that wakes other
			 * than one waiter: keep a naughty count now and then. */
			rec->a2 = FUTEX_CMP_REQUEUE_PI;
			rec->a3 = ONE_IN(8) ? INT_MAX : 1;
		}
		break;
	default:
		break;
	}

out_setclock:
	/* do_futex() takes FUTEX_CLOCK_REALTIME with WAIT_BITSET,
	 * WAIT_REQUEUE_PI and LOCK_PI2 alone, and refuses it on FUTEX_WAIT
	 * with -ENOSYS. */
	switch (rec->a2) {
	case FUTEX_WAIT_BITSET:
	case FUTEX_WAIT_BITSET_PRIVATE:
	case FUTEX_WAIT_REQUEUE_PI:
	case FUTEX_WAIT_REQUEUE_PI_PRIVATE:
	case FUTEX_LOCK_PI2:
	case FUTEX_LOCK_PI2_PRIVATE:
		if (RAND_BOOL())
			rec->a2 |= FUTEX_CLOCK_REALTIME;
		break;
	default:
		break;
	}
	/*
	 * Per-cmd rec->rettype publication for the dispatcher-level
	 * reject_corrupt_retfd / rzs gates.  FUTEX_FD is the only cmd
	 * that returns a fd; the FUTEX_WAIT* / FUTEX_LOCK_PI* /
	 * FUTEX_UNLOCK_PI / FUTEX_WAIT_REQUEUE_PI family returns 0 on
	 * success, but the FUTEX_WAKE* / FUTEX_REQUEUE / FUTEX_CMP_REQUEUE
	 * / FUTEX_WAKE_OP / FUTEX_CMP_REQUEUE_PI family returns a
	 * non-negative count (waiters woken / requeued).  Tagging the
	 * count-returning ops as RET_ZERO_SUCCESS misfires the rzs gate
	 * on every successful wake / requeue, coercing the legitimate
	 * count back to -1/EINVAL.  Leave those at entry->rettype
	 * (RET_NONE) so the gate skips them; the kernel-side bound is
	 * the caller-supplied nr/nr_wake/nr_requeue, which is too far
	 * from this site to cheaply enforce here.
	 */
	switch (rec->a2 & FUTEX_OP_CMD_MASK) {
	case FUTEX_FD:
		rec->rettype = RET_FD;
		break;
	case FUTEX_WAIT:
	case FUTEX_WAIT_BITSET:
	case FUTEX_LOCK_PI:
#ifdef FUTEX_LOCK_PI2
	case FUTEX_LOCK_PI2:
#endif
	case FUTEX_TRYLOCK_PI:
	case FUTEX_UNLOCK_PI:
	case FUTEX_WAIT_REQUEUE_PI:
		rec->rettype = RET_ZERO_SUCCESS;
		break;
	default:
		/* FUTEX_WAKE, FUTEX_WAKE_BITSET, FUTEX_REQUEUE,
		 * FUTEX_CMP_REQUEUE, FUTEX_WAKE_OP, FUTEX_CMP_REQUEUE_PI,
		 * and any FUTEX_PRIVATE-stripped variant that isn't enumerated
		 * above return a non-negative count.  Leave rec->rettype at
		 * RET_NONE so the rzs gate skips. */
		break;
	}
}

/*
 * utime (a4) is declared ARG_ADDRESS, so the generic generator points it
 * at an arbitrary VA, which SKIP_BLANKET_SCRUB leaves there.  The timed
 * waits (futex_cmd_has_timeout()) read those bytes as struct timespec;
 * tv_sec is treated as a time_t and is >2^31 about half the time, parking
 * the child in FUTEX_WAIT past the in-child alarm(1) dodges (alarm-syscall
 * race, rt-mutex PI paths, transient D-state) until the parent's 30s
 * SIGKILL.  So a call whose final op is one of them gets a timeout at
 * most a second and 5 ms out instead.  futex_init_timeout() reads only
 * FUTEX_WAIT's as relative: the others take an absolute time, FUTEX_LOCK_PI
 * on CLOCK_REALTIME, the rest on CLOCK_REALTIME under FUTEX_CLOCK_REALTIME
 * and on CLOCK_MONOTONIC otherwise, so the delta goes on that clock's now;
 * a deadline near boot or in 1970 times out at once and leaves no waiter
 * queued for a wake, a requeue or a PI boost to find.  The final op, not
 * the one the sanitiser built: chain substitution or a RedQueen pin can
 * rewrite a2 after it, and the commonest substitute, 0, is FUTEX_WAIT.
 */
static int vet_final_futex(struct syscallrecord *rec,
			   const struct syscallentry *entry __unused__)
{
	static __thread struct timespec utime_clamp;
	struct timespec *utime, now;
	clockid_t clock = CLOCK_MONOTONIC;
	int op = (int) rec->a2;
	bool absolute = true;

	switch (op & FUTEX_OP_CMD_MASK) {
	case FUTEX_WAIT:
		absolute = false;
		break;
	case FUTEX_LOCK_PI:
		clock = CLOCK_REALTIME;
		break;
	case FUTEX_WAIT_BITSET:
	case FUTEX_WAIT_REQUEUE_PI:
	case FUTEX_LOCK_PI2:
		if (op & FUTEX_CLOCK_REALTIME)
			clock = CLOCK_REALTIME;
		break;
	default:
		return 0;
	}

	/*
	 * From the call's pool, which a compat call, reading the slot as its
	 * low 32 bits, can reach; the per-thread scratch only when the pool
	 * has none to give.
	 */
	utime = get_writable_struct(sizeof(*utime));
	if (utime == NULL)
		utime = &utime_clamp;
	utime->tv_sec = rnd_modulo_u32(2);
	utime->tv_nsec = rnd_modulo_u32(5 * 1000 * 1000);
	if (absolute && clock_gettime(clock, &now) == 0) {
		utime->tv_sec += now.tv_sec;
		utime->tv_nsec += now.tv_nsec;
		if (utime->tv_nsec >= 1000000000L) {
			utime->tv_sec++;
			utime->tv_nsec -= 1000000000L;
		}
	}
	time_struct_for_abi(rec, utime, 1);
	rec->a4 = (unsigned long) utime;
	return 0;
}

static void cleanup_futex(struct syscallrecord *rec __unused__)
{
	/*
	 * Restore back to original priority; only useful
	 * if root, otherwise the prio cannot be set back
	 * (lowered) to zero.
	 */
	if (futex_niced) {
		setpriority(PRIO_PROCESS, 0, 0);
		futex_niced = false;
	}
}

struct syscallentry syscall_futex = {
	.name = "futex",
	.num_args = 6,
	.argtype = { [0] = ARG_NON_NULL_ADDRESS, [1] = ARG_OP, [3] = ARG_ADDRESS, [4] = ARG_ADDRESS },
	.argname = { [0] = "uaddr", [1] = "op", [2] = "val", [3] = "utime", [4] = "uaddr2", [5] = "val3" },
	.arg_params[1].list = ARGLIST(futex_ops),
	/*
	 * SKIP_BLANKET_SCRUB: sanitise_futex() places a1 / a5 at one of
	 * three curated pools (per-child OBJ_FUTEX lock words on the libc
	 * heap, the cross-child shared futex pool in alloc_shared(), or
	 * mmap-pool words) and rec->a3 carries the FUTEX_LOCKED value that
	 * must match *uaddr at the moment of dispatch.  All three pools
	 * deliberately alias either shared_regions[] or the libc heap arena
	 * -- that is what lets two unrelated children contend on the same
	 * futex hash bucket cross-child for FUTEX_WAIT / FUTEX_WAKE.
	 * Without this opt-out, blanket_address_scrub() relocates the
	 * curated VA to a fresh page underneath the kernel: the FUTEX_WAIT
	 * comparison reads pool garbage and returns -EAGAIN, the
	 * cross-child shared word pool is silently disabled, and the
	 * per-child private OBJ_FUTEX path is broken in the same way.
	 */
	/* Not REEXEC_SANITISE_OK: calls setpriority() + may acquire a futex lock (futex_trylock_or_wait). */
	.flags = NEED_ALARM | IGNORE_ENOSYS | SKIP_BLANKET_SCRUB,
	.sanitise = sanitise_futex,
	.vet_final = vet_final_futex,
	.cleanup = cleanup_futex,
	.group = GROUP_IPC,
};
