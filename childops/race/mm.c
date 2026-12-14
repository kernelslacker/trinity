/* Per-VMA-lock faults against an mmap_lock writer: touchers and
 * kernel copies work slots of one reservation while a mutator cycles
 * them through mmap, mprotect, madvise, munmap, mremap and truncate.
 * lock_vma_under_rcu() against mmap_write_lock is the target. */

#include <errno.h>
#include <sched.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

#include "race-internal.h"
#include "utils-macros.h"

#include "kernel/mman.h"

#define MM_SLOTS	16
#define MM_SLOT_PAGES	4
#define MM_SHARED_FIRST	12	/* restored memfd-backed each round */

enum mm_backing {
	MM_ANON,
	MM_SHARED,
	MM_HOLE,	/* a reservation after munmap/mremap failed */
};

struct mm_slot {
	uint32_t fault_gen;
	uint32_t copy_gen;
	enum mm_backing backing;	/* mutator only below */
	int prot;
};

struct mm_state {
	unsigned char *base;
	unsigned char *spare;	/* mremap landing pad, never touched */
	size_t len;
	size_t slot_len;
	size_t file_len;	/* mutator only, and the prologue */
	int memfd;
	uint32_t hole_mask;
	uint32_t mutator_done;	/* last finished round, plus one */
	struct mm_slot slots[MM_SLOTS];
};

struct mm_mutator {
	struct mm_state *st;
	unsigned int round;
	uint64_t mutations;	/* successful arms */
	uint64_t calls;		/* syscalls actually issued */
};

/*
 * Causal generations.  A slot's level is 2 writable, 1 readable, 0
 * PROT_NONE, past EOF or a hole.  Its generation words hold round+1
 * only after a successful arm dropped that level this round, and are
 * cleared before any arm that may raise it, so a generation a
 * consumer snapshots before its access proves the slot has not been
 * as accessible since the drop: a fault or EFAULT then is that drop's
 * doing, never a leftover PROT_NONE or a no-op madvise.  Fault and
 * copy claim separate words by CAS, so two touchers cannot starve
 * the copier and one transition counts once a counter.  Madvise
 * never changes a level (DONTNEED anon refaults zero), so it is
 * activity alone.
 */
static unsigned int mm_level(struct mm_state *st, unsigned int slot,
			     enum mm_backing backing, int prot)
{
	if (backing == MM_HOLE || prot == PROT_NONE)
		return 0;
	if (backing == MM_SHARED &&
	    (size_t)slot * st->slot_len >= st->file_len)
		return 0;
	return prot == PROT_READ ? 1 : 2;
}

static unsigned int mm_arm_begin(struct mm_state *st, unsigned int slot,
				 unsigned int intended)
{
	struct mm_slot *sl = &st->slots[slot];
	unsigned int before = mm_level(st, slot, sl->backing, sl->prot);

	if (intended > before) {
		__atomic_store_n(&sl->fault_gen, 0, __ATOMIC_RELEASE);
		__atomic_store_n(&sl->copy_gen, 0, __ATOMIC_RELEASE);
	}
	return before;
}

static void mm_arm_end(struct mm_mutator *m, unsigned int slot,
		       unsigned int before)
{
	struct mm_slot *sl = &m->st->slots[slot];

	if (mm_level(m->st, slot, sl->backing, sl->prot) < before) {
		__atomic_store_n(&sl->fault_gen, m->round + 1,
				 __ATOMIC_RELEASE);
		__atomic_store_n(&sl->copy_gen, m->round + 1,
				 __ATOMIC_RELEASE);
	}
}

static bool mm_restore(struct mm_mutator *m, unsigned int slot, bool shared)
{
	struct mm_state *st = m->st;
	unsigned char *addr = st->base + (size_t)slot * st->slot_len;
	unsigned int before;

	/* A shared slot past EOF is a SIGBUS, not a restore. */
	if (shared && (size_t)(slot + 1) * st->slot_len > st->file_len)
		return false;
	before = mm_arm_begin(st, slot, 2);
	m->calls++;
	if (mmap(addr, st->slot_len, PROT_READ | PROT_WRITE,
		 MAP_FIXED | (shared ? MAP_SHARED
				     : MAP_ANON | MAP_PRIVATE),
		 shared ? st->memfd : -1,
		 shared ? (off_t)slot * (off_t)st->slot_len : 0) == MAP_FAILED)
		return false;
	st->slots[slot].backing = shared ? MM_SHARED : MM_ANON;
	st->slots[slot].prot = PROT_READ | PROT_WRITE;
	__atomic_fetch_and(&st->hole_mask, ~(1U << slot), __ATOMIC_ACQ_REL);
	m->mutations++;
	mm_arm_end(m, slot, before);
	return true;
}

static void mm_mprotect(struct mm_mutator *m, unsigned int slot, int prot)
{
	struct mm_state *st = m->st;
	struct mm_slot *sl = &st->slots[slot];
	unsigned int before;

	if (sl->backing == MM_HOLE || sl->prot == prot)
		return;		/* a no-op must not clear a generation */
	before = mm_arm_begin(st, slot, mm_level(st, slot, sl->backing, prot));
	m->calls++;
	if (mprotect(st->base + (size_t)slot * st->slot_len, st->slot_len,
		     prot) != 0)
		return;
	sl->prot = prot;
	m->mutations++;
	mm_arm_end(m, slot, before);
}

static void mm_replace_none(struct mm_mutator *m, unsigned int slot)
{
	struct mm_state *st = m->st;
	unsigned int before = mm_arm_begin(st, slot, 0);

	m->calls++;
	if (mmap(st->base + (size_t)slot * st->slot_len, st->slot_len,
		 PROT_NONE, MAP_ANON | MAP_PRIVATE | MAP_FIXED,
		 -1, 0) == MAP_FAILED)
		return;
	st->slots[slot].backing = MM_ANON;
	st->slots[slot].prot = PROT_NONE;
	__atomic_fetch_and(&st->hole_mask, ~(1U << slot), __ATOMIC_ACQ_REL);
	m->mutations++;
	mm_arm_end(m, slot, before);
}

/* Reserve a slot its munmap or mremap just holed, in the same arm and
 * before any generation is published.  No role allocates and the
 * stacks predate the bursts, but a libc or ASAN internal allocation
 * landing in the one-syscall window cannot be ruled out; a toucher
 * would then scribble a byte of this grandchild's own arena and the
 * run would die signalled, its shm long unmapped.  That self-crash
 * is the residual; a standing hole would make it likely. */
static void mm_reserve_hole(struct mm_mutator *m, unsigned int slot,
			    unsigned int before)
{
	struct mm_state *st = m->st;
	struct mm_slot *sl = &st->slots[slot];

	m->calls++;
	if (mmap(st->base + (size_t)slot * st->slot_len, st->slot_len,
		 PROT_NONE, MAP_ANON | MAP_PRIVATE | MAP_FIXED,
		 -1, 0) == MAP_FAILED) {
		sl->backing = MM_HOLE;
		sl->prot = PROT_NONE;
		__atomic_store_n(&sl->fault_gen, 0, __ATOMIC_RELEASE);
		__atomic_store_n(&sl->copy_gen, 0, __ATOMIC_RELEASE);
		__atomic_fetch_or(&st->hole_mask, 1U << slot,
				  __ATOMIC_ACQ_REL);
		return;
	}
	sl->backing = MM_ANON;
	sl->prot = PROT_NONE;
	mm_arm_end(m, slot, before);
}

static void mm_munmap_arm(struct mm_mutator *m, unsigned int slot)
{
	struct mm_state *st = m->st;
	unsigned int before;

	if (st->slots[slot].backing == MM_HOLE)
		return;
	before = mm_arm_begin(st, slot, 0);
	m->calls++;
	if (munmap(st->base + (size_t)slot * st->slot_len,
		   st->slot_len) != 0)
		return;
	m->mutations++;
	mm_reserve_hole(m, slot, before);
}

static void mm_mremap_arm(struct mm_mutator *m, unsigned int slot)
{
	struct mm_state *st = m->st;
	unsigned int before;

	if (st->slots[slot].backing == MM_HOLE)
		return;
	before = mm_arm_begin(st, slot, 0);
	m->calls++;
	/* Onto the spare, never another slot: a shared VMA carries its
	 * own file offset, so the destination slot's tracked backing
	 * and truncation would both lie. */
	if (mremap(st->base + (size_t)slot * st->slot_len, st->slot_len,
		   st->slot_len, MREMAP_MAYMOVE | MREMAP_FIXED,
		   st->spare) == MAP_FAILED)
		return;
	m->mutations++;
	mm_reserve_hole(m, slot, before);
}

/* Shrink or grow the memfd at a slot boundary, so a shared slot is
 * wholly inside the file or wholly past it.  Only shared slots the
 * mutator knows of can drop or rise; an anon slot is untouched. */
static void mm_truncate(struct mm_mutator *m, size_t new_len)
{
	struct mm_state *st = m->st;
	unsigned int before[MM_SLOTS];
	unsigned int slot;

	if (new_len == st->file_len)
		return;
	for (slot = 0; slot < MM_SLOTS; slot++) {
		struct mm_slot *sl = &st->slots[slot];

		before[slot] = mm_level(st, slot, sl->backing, sl->prot);
		if (new_len > st->file_len && sl->backing == MM_SHARED &&
		    sl->prot != PROT_NONE &&
		    (size_t)slot * st->slot_len >= st->file_len &&
		    (size_t)slot * st->slot_len < new_len) {
			__atomic_store_n(&sl->fault_gen, 0, __ATOMIC_RELEASE);
			__atomic_store_n(&sl->copy_gen, 0, __ATOMIC_RELEASE);
		}
	}
	m->calls++;
	if (ftruncate(st->memfd, (off_t)new_len) != 0)
		return;
	st->file_len = new_len;
	m->mutations++;
	for (slot = 0; slot < MM_SLOTS; slot++)
		mm_arm_end(m, slot, before[slot]);
}

static void mm_mutate(struct race_thread *t, unsigned int round)
{
	struct mm_state *st = t->state;
	struct mm_mutator m = { .st = st, .round = round };
	static const int advice[] = {
		MADV_DONTNEED, MADV_FREE, MADV_COLD, MADV_PAGEOUT,
		MADV_POPULATE_READ, MADV_POPULATE_WRITE,
	};
	unsigned int quota, i, slot;

	/* Every slot accessible and known first, whatever last round
	 * left: a transition counted this round started from there.
	 * Consumers are already touching through the restore. */
	mm_truncate(&m, st->len);
	for (slot = 0; slot < MM_SLOTS && !race_past_deadline(t->ctx); slot++)
		(void)mm_restore(&m, slot, slot >= MM_SHARED_FIRST);
	/* Several drops of known kinds before the random arms, so a
	 * round's causal movement never rests on a draw.  The truncate
	 * takes the top two shared slots if their restore landed. */
	if (!race_past_deadline(t->ctx)) {
		unsigned int start = (round * 5) % MM_SHARED_FIRST;

		mm_truncate(&m, (MM_SLOTS - 2) * st->slot_len);
		for (i = 0; i < 6; i++) {
			slot = (start + i * 2) % MM_SHARED_FIRST;
			switch (i) {
			case 0:
			case 5:
				mm_mprotect(&m, slot, PROT_NONE);
				break;
			case 1:
				mm_mprotect(&m, slot, PROT_READ);
				break;
			case 2:
				mm_replace_none(&m, slot);
				break;
			case 3:
				mm_munmap_arm(&m, slot);
				break;
			default:
				mm_mremap_arm(&m, slot);
				break;
			}
		}
	}
	quota = race_round_quota(t->ctx, round, 48, 128);
	for (i = 0; i < quota && !race_past_deadline(t->ctx); i++) {
		unsigned int arm = splitmix64_below(&t->rnd, 12);

		slot = splitmix64_below(&t->rnd, MM_SLOTS);
		switch (arm) {
		case 0:
		case 1:
			(void)mm_restore(&m, slot, false);
			break;
		case 2:
			if (!mm_restore(&m, slot, true))
				mm_truncate(&m, st->len);
			break;
		case 3:
			mm_mprotect(&m, slot, PROT_NONE);
			break;
		case 4:
			mm_mprotect(&m, slot, PROT_READ);
			break;
		case 5:
			mm_mprotect(&m, slot, PROT_READ | PROT_WRITE);
			break;
		case 6:
			mm_replace_none(&m, slot);
			break;
		case 7:
			mm_munmap_arm(&m, slot);
			break;
		case 8:
			mm_mremap_arm(&m, slot);
			break;
		case 9:
		case 10:
			if (st->slots[slot].backing != MM_HOLE) {
				m.calls++;
				if (madvise(st->base +
					    (size_t)slot * st->slot_len,
					    st->slot_len,
					    advice[splitmix64_below(
						    &t->rnd,
						    ARRAY_SIZE(advice))]) == 0)
					m.mutations++;
			}
			break;
		default:
			/* Never to zero: the copier's offset 0 must
			 * stay readable, or its pread is a short read
			 * rather than a copy into the slot. */
			mm_truncate(&m, st->file_len < st->len ? st->len
				    : (1 + splitmix64_below(&t->rnd,
							    MM_SLOTS - 1)) *
					      st->slot_len);
			break;
		}
	}
	race_count(t->ctx, RC_MM_MUTATIONS, m.mutations);
	race_direct_calls(t->ctx, m.calls);
	__atomic_store_n(&st->mutator_done, round + 1, __ATOMIC_RELEASE);
}

/* A slot carrying this round's unclaimed generation for one counter,
 * or -1.  Scanned from a drawn offset so the roles spread. */
static int mm_gen_slot(struct race_thread *t, unsigned int round, bool copy)
{
	struct mm_state *st = t->state;
	uint32_t holes = __atomic_load_n(&st->hole_mask, __ATOMIC_ACQUIRE);
	unsigned int start = splitmix64_below(&t->rnd, MM_SLOTS);
	unsigned int i;

	for (i = 0; i < MM_SLOTS; i++) {
		unsigned int slot = (start + i) % MM_SLOTS;
		uint32_t *gen = copy ? &st->slots[slot].copy_gen
				     : &st->slots[slot].fault_gen;

		if (!(holes & (1U << slot)) &&
		    __atomic_load_n(gen, __ATOMIC_ACQUIRE) == round + 1)
			return (int)slot;
	}
	return -1;
}

/* One touch; true only when it faulted on a generation snapshotted
 * before it and this thread claimed that transition. */
static bool mm_touch_one(struct race_thread *t, unsigned int slot,
			 unsigned int round, bool write)
{
	struct mm_state *st = t->state;
	uint32_t gen = __atomic_load_n(&st->slots[slot].fault_gen,
				       __ATOMIC_ACQUIRE);
	uint32_t expected = round + 1;

	if (!race_touch(st->base + (size_t)slot * st->slot_len +
			splitmix64_below(&t->rnd, st->slot_len), write) ||
	    gen != round + 1)
		return false;
	return __atomic_compare_exchange_n(&st->slots[slot].fault_gen,
					   &expected, 0, false,
					   __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}

static void mm_touch(struct race_thread *t, unsigned int round)
{
	struct mm_state *st = t->state;
	unsigned int quota = race_round_quota(t->ctx, round, 512, 1536);
	uint64_t touches = 0, faults = 0;
	unsigned int i;

	/* The burst deadline is capped at the hard one by the harness,
	 * so it bounds every loop here.  Until the round's first drop,
	 * touch anyway: the mutator's restore is a race surface, and a
	 * quota burned before it was scheduled would prove nothing. */
	for (i = 0; mm_gen_slot(t, round, false) < 0 &&
		    __atomic_load_n(&st->mutator_done, __ATOMIC_ACQUIRE) <=
			    round &&
		    !race_past_deadline(t->ctx); i++) {
		unsigned int slot = splitmix64_below(&t->rnd, MM_SLOTS);

		if (!(__atomic_load_n(&st->hole_mask, __ATOMIC_ACQUIRE) &
		      (1U << slot))) {
			touches++;
			faults += mm_touch_one(t, slot, round, (i & 1) != 0);
		}
		if (i % 32 == 31)
			(void)sched_yield();
	}
	for (i = 0; i < quota && !race_past_deadline(t->ctx); i++) {
		int slot = i % 4 == 3 ? -1 : mm_gen_slot(t, round, false);

		if (slot < 0)
			slot = splitmix64_below(&t->rnd, MM_SLOTS);
		if (__atomic_load_n(&st->hole_mask, __ATOMIC_ACQUIRE) &
		    (1U << slot))
			continue;
		touches++;
		/* Mostly writes: a readable slot faults on nothing else. */
		faults += mm_touch_one(t, slot, round,
				       splitmix64_below(&t->rnd, 4) != 0);
	}
	race_count(t->ctx, RC_MM_TOUCHES, touches);
	race_count(t->ctx, RC_MM_FAULTS, faults);
}

/* A kernel copy into or out of a slot, faulting in copy_from_user or
 * GUP rather than on a user instruction.  Raw: an ASAN interceptor
 * would abort on the shadow of a gone slot before the kernel could
 * EFAULT.  The byte count, with @err 0 or the errno. */
static ssize_t mm_copy_one(struct mm_state *st, unsigned int slot,
			   unsigned int arm, size_t off, int *err)
{
	unsigned char buf[512];
	unsigned char *addr = st->base + (size_t)slot * st->slot_len + off;
	ssize_t ret;

	memset(buf, 0x5a, sizeof(buf));
	if (arm == 0) {
		ret = syscall(__NR_pread64, st->memfd, addr, sizeof(buf), 0);
	} else if (arm == 1) {
		ret = syscall(__NR_pwrite64, st->memfd, addr, sizeof(buf), 0);
	} else {
		struct iovec local = { buf, sizeof(buf) };
		struct iovec remote = { addr, sizeof(buf) };

		ret = syscall(__NR_process_vm_readv, getpid(), &local, 1,
			      &remote, 1, 0);
	}
	*err = ret < 0 ? errno : 0;
	return ret;
}

static void mm_copy(struct race_thread *t, unsigned int round)
{
	struct mm_state *st = t->state;
	unsigned int quota = race_round_quota(t->ctx, round, 64, 192);
	uint64_t copies = 0, efaults = 0;
	unsigned int i;

	while (mm_gen_slot(t, round, true) < 0 &&
	       __atomic_load_n(&st->mutator_done, __ATOMIC_ACQUIRE) <= round &&
	       !race_past_deadline(t->ctx))
		(void)sched_yield();
	for (i = 0; i < quota && !race_past_deadline(t->ctx); i++) {
		int slot = i % 4 == 3 ? -1 : mm_gen_slot(t, round, true);
		uint32_t gen, expected = round + 1;
		size_t off;
		int err;

		if (slot < 0)
			slot = splitmix64_below(&t->rnd, MM_SLOTS);
		if (__atomic_load_n(&st->hole_mask, __ATOMIC_ACQUIRE) &
		    (1U << slot))
			continue;
		gen = __atomic_load_n(&st->slots[slot].copy_gen,
				      __ATOMIC_ACQUIRE);
		off = splitmix64_below(&t->rnd, MM_SLOT_PAGES) *
			(st->slot_len / MM_SLOT_PAGES);
		copies++;
		if (mm_copy_one(st, slot, splitmix64_below(&t->rnd, 3), off,
				&err) < 0 &&
		    err == EFAULT && gen == round + 1 &&
		    __atomic_compare_exchange_n(&st->slots[slot].copy_gen,
						&expected, 0, false,
						__ATOMIC_ACQ_REL,
						__ATOMIC_ACQUIRE))
			efaults++;
	}
	race_count(t->ctx, RC_MM_COPIES, copies);
	race_count(t->ctx, RC_MM_COPY_EFAULT, efaults);
	race_direct_calls(t->ctx, copies);
}

/* Every arm once, checked, without a race: what the bursts count
 * cannot be dead here and alive there.  A host refusal (ENOMEM, a
 * process_vm the kernel will not give us) is setup; an arm that does
 * the wrong thing is this customer's failure.  Ends with every slot
 * anonymous, writable and known. */
static enum race_body_result mm_prologue(struct race_ctx *ctx,
					 struct mm_state *st)
{
	uint64_t calls = 0, mutations = 0, touches = 0, copies = 0;
	unsigned int arm, slot;
	int err = 0;

	if (race_past_hard_deadline(ctx))
		return race_setup_failed(ctx, ETIMEDOUT);
	/* The three copies on a live slot first, so an EFAULT below is
	 * the slot and not a missing syscall.  process_vm of self is
	 * allowed nondumpable: __ptrace_may_access passes a task's own
	 * thread group, so EPERM here is a host policy, not Yama. */
	for (arm = 0; arm < 3; arm++) {
		calls++;
		copies++;
		if (mm_copy_one(st, 0, arm, 0, &err) != 512)
			goto failed;
	}
	touches++;
	if (race_touch(st->base, true)) {
		err = 0;
		goto failed;
	}
	calls++;
	if (madvise(st->base + 2 * st->slot_len, st->slot_len,
		    MADV_DONTNEED) != 0) {
		err = errno;
		goto failed;
	}
	mutations++;
	calls++;	/* POPULATE is newer than some kernels: activity */
	if (madvise(st->base + 2 * st->slot_len, st->slot_len,
		    MADV_POPULATE_READ) == 0)
		mutations++;
	calls++;
	if (mprotect(st->base, st->slot_len, PROT_NONE) != 0) {
		err = errno;
		goto failed;
	}
	mutations++;
	touches++;
	if (!race_touch(st->base, false)) {
		err = 0;
		goto failed;
	}
	for (arm = 0; arm < 3; arm++) {
		calls++;
		copies++;
		if (mm_copy_one(st, 0, arm, 0, &err) >= 0 || err != EFAULT)
			goto failed;
	}
	err = 0;
	calls++;
	if (mprotect(st->base, st->slot_len, PROT_READ | PROT_WRITE) != 0) {
		err = errno;
		goto failed;
	}
	mutations++;
	/* mremap onto the spare and munmap, each reserved and restored
	 * in its own arm as the bursts do it. */
	for (slot = 1; slot <= 4; slot += 3) {
		unsigned char *addr = st->base + (size_t)slot * st->slot_len;

		calls++;
		if (slot == 1 ? mremap(addr, st->slot_len, st->slot_len,
				       MREMAP_MAYMOVE | MREMAP_FIXED,
				       st->spare) == MAP_FAILED
			      : munmap(addr, st->slot_len) != 0) {
			err = errno;
			goto failed;
		}
		mutations++;
		calls += 2;
		if (mmap(addr, st->slot_len, PROT_NONE,
			 MAP_ANON | MAP_PRIVATE | MAP_FIXED, -1, 0) ==
			    MAP_FAILED ||
		    mmap(addr, st->slot_len, PROT_READ | PROT_WRITE,
			 MAP_ANON | MAP_PRIVATE | MAP_FIXED, -1, 0) ==
			    MAP_FAILED) {
			err = errno;
			goto failed;
		}
		mutations++;
	}
	/* The memfd slot and its truncate: live, SIGBUS past EOF, live
	 * again at full length. */
	calls++;
	if (mmap(st->base + (MM_SLOTS - 1) * st->slot_len, st->slot_len,
		 PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, st->memfd,
		 (off_t)(MM_SLOTS - 1) * (off_t)st->slot_len) == MAP_FAILED) {
		err = errno;
		goto failed;
	}
	mutations++;
	touches++;
	if (race_touch(st->base + (MM_SLOTS - 1) * st->slot_len, true)) {
		err = 0;
		goto failed;
	}
	calls++;
	if (ftruncate(st->memfd, (off_t)(MM_SLOTS - 1) *
					 (off_t)st->slot_len) != 0) {
		err = errno;
		goto failed;
	}
	mutations++;
	touches++;
	if (!race_touch(st->base + (MM_SLOTS - 1) * st->slot_len, false)) {
		err = 0;
		goto failed;
	}
	calls++;
	if (ftruncate(st->memfd, (off_t)st->len) != 0) {
		err = errno;
		goto failed;
	}
	mutations++;
	st->file_len = st->len;
	touches++;
	if (race_touch(st->base + (MM_SLOTS - 1) * st->slot_len, true)) {
		err = 0;
		goto failed;
	}
	for (slot = 0; slot < MM_SLOTS; slot++) {
		calls++;
		if (mmap(st->base + (size_t)slot * st->slot_len, st->slot_len,
			 PROT_READ | PROT_WRITE,
			 MAP_ANON | MAP_PRIVATE | MAP_FIXED, -1, 0) ==
		    MAP_FAILED) {
			err = errno;
			goto failed;
		}
		mutations++;
		st->slots[slot].backing = MM_ANON;
		st->slots[slot].prot = PROT_READ | PROT_WRITE;
	}
	if (race_past_hard_deadline(ctx))
		return race_setup_failed(ctx, ETIMEDOUT);
	race_count(ctx, RC_MM_FAULTS, 2);
	race_count(ctx, RC_MM_COPY_EFAULT, 3);
	race_count(ctx, RC_MM_TOUCHES, touches);
	race_count(ctx, RC_MM_COPIES, copies);
	race_count(ctx, RC_MM_MUTATIONS, mutations);
	race_direct_calls(ctx, calls);
	return RACE_BODY_OK;

failed:
	return race_host_refusal(err) ? race_setup_failed(ctx, err)
				      : RACE_BODY_PROLOGUE_FAILED;
}

static enum race_body_result mm_run(struct race_ctx *ctx)
{
	static const struct race_role roles[] = {
		{ mm_mutate, true },
		{ mm_touch, true },
		{ mm_touch, true },
		{ mm_copy, true },
	};
	struct mm_state st;
	struct race_range range;
	enum race_body_result result;
	unsigned int slot;
	int err;

	memset(&st, 0, sizeof(st));
	st.slot_len = (size_t)MM_SLOT_PAGES * ctx->page_size;
	st.len = st.slot_len * MM_SLOTS;
	st.file_len = st.len;
	st.memfd = race_memfd("trinity-race-mm", st.len);
	if (st.memfd < 0)
		return race_setup_failed(ctx, errno);
	/* Accessible from the first byte: a fault counted in a burst
	 * is a drop the mutator made, never the reservation itself. */
	st.base = mmap(NULL, st.len, PROT_READ | PROT_WRITE,
		       MAP_ANON | MAP_PRIVATE, -1, 0);
	st.spare = mmap(NULL, st.slot_len, PROT_NONE,
			MAP_ANON | MAP_PRIVATE, -1, 0);
	if (st.base == MAP_FAILED || st.spare == MAP_FAILED)
		return race_setup_failed(ctx, errno);
	for (slot = 0; slot < MM_SLOTS; slot++) {
		st.slots[slot].backing = MM_ANON;
		st.slots[slot].prot = PROT_READ | PROT_WRITE;
	}
	range.lo = (uintptr_t)st.base;
	range.hi = range.lo + st.len;
	if (!race_fault_guard_install(&range, 1))
		return race_setup_failed(ctx, errno);
	__atomic_store_n(&ctx->report->ready, 1, __ATOMIC_RELAXED);
	result = mm_prologue(ctx, &st);
	if (result != RACE_BODY_OK || ctx->burst_ms == 0)
		return result;
	err = race_run_roles(ctx, roles, ARRAY_SIZE(roles), &st, 256);
	return err != 0 ? race_setup_failed(ctx, err) : RACE_BODY_OK;
}

static const enum race_counter mm_causal[] = {
	RC_MM_FAULTS, RC_MM_COPY_EFAULT,
};

static const int mm_raw[] = {
	__NR_pread64, __NR_pwrite64, __NR_process_vm_readv,
};

const struct race_customer_ops race_mm_ops = {
	.id = RACE_CUSTOMER_MM,
	.name = "mm",
	.run = mm_run,
	.raw_syscalls = mm_raw,
	.nr_raw_syscalls = ARRAY_SIZE(mm_raw),
	.causal = mm_causal,
	.nr_causal = ARRAY_SIZE(mm_causal),
};
