/* userfaultfd with a monitor: faulters touch missing and write-
 * protected pages, a monitor answers COPY, ZEROPAGE, WRITEPROTECT
 * and WAKE, and a mutator blocks in userfaultfd_event_wait_completion()
 * until it reads the REMOVE, UNMAP and REMAP events.  USER_MODE_ONLY. */

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "race-internal.h"
#include "utils-macros.h"

#include "kernel/userfaultfd.h"

#define UFFD_SLOTS	8
#define UFFD_SLOT_PAGES	4
#define UFFD_FAIL_SAME	8	/* parked fault attempts, one address */
#define UFFD_FAIL_TOTAL	32	/* and consecutive, any address */
#define UFFD_DRAIN_MSGS	64	/* a drain is a pass, never a residence */

struct uffd_state {
	unsigned char *anon;
	unsigned char *shared;
	unsigned char *spare;
	size_t anon_len;
	size_t shared_len;
	size_t slot_len;
	int uffd;
	int memfd;
	bool wp;		/* the arch and kernel gave us WP */
	uint32_t monitor_stop;
	uint32_t abandoned;
	int abandon_errno;	/* stored before abandoned, RELEASE */
	uint64_t monitor_rnd;	/* monitor only below */
	struct uffd_msg pending[8];
	unsigned int nr_pending;
	uint64_t fail_addr;
	unsigned int fail_same;
	unsigned int fail_consecutive;
	bool registered[UFFD_SLOTS];	/* mutator and prologue */
	bool spare_occupied;
};

struct uffd_mutator {
	struct uffd_state *st;
	uint64_t mutations;
	uint64_t calls;
	bool stop;
};

/*
 * Causal by construction, and inside the round: a faulter blocks in
 * handle_userfault() until the monitor fills or wakes its page, and
 * the mutator blocks in userfaultfd_event_wait_completion() until
 * the monitor reads its event, so every fault or event the monitor
 * counts was caused by a worker of the round it is counted in, and
 * neither can leak across a barrier the worker has not reached.
 * The monitor drains last for the same reason.  A hard-deadline or
 * persistent-error abandon closes the fd instead: release clears
 * the registrations and wakes faulters and events alike, and the
 * rounds stop.
 */
static void uffd_abandon(struct uffd_state *st, int err)
{
	if (__atomic_load_n(&st->abandoned, __ATOMIC_ACQUIRE))
		return;
	st->abandon_errno = err;
	__atomic_store_n(&st->abandoned, 1, __ATOMIC_RELEASE);
	st->nr_pending = 0;
	/* No role opens an fd in a burst, so a mutator ioctl already
	 * past its abandoned check meets EBADF, never a reused number.
	 * One in the syscall holds the file, so release waits for it. */
	close(st->uffd);
}

static int uffd_register(struct uffd_state *st, void *addr, size_t len,
			 uint64_t mode)
{
	struct uffdio_register reg;

	memset(&reg, 0, sizeof(reg));
	reg.range.start = (uint64_t)(uintptr_t)addr;
	reg.range.len = len;
	reg.mode = mode;
	return ioctl(st->uffd, UFFDIO_REGISTER, &reg) == 0 ? 0 : errno;
}

static void uffd_wake(struct race_ctx *ctx, struct uffd_state *st,
		      uint64_t addr)
{
	struct uffdio_range range = { .start = addr, .len = ctx->page_size };

	race_direct_calls(ctx, 1);
	(void)ioctl(st->uffd, UFFDIO_WAKE, &range);
}

/* Answer one page fault: 0 done, 1 parked for another attempt.  A
 * slot gone or past EOF (ENOENT, EFAULT) is woken to take its guarded
 * SIGSEGV or SIGBUS; ENOMEM filling a shmem page is not, since waking
 * it would refault and fail forever under exactly the memory pressure
 * a fuzzer makes.  Parked attempts are capped, then the fd closes. */
static int uffd_serve_fault(struct race_ctx *ctx, struct uffd_state *st,
			    const struct uffd_msg *msg)
{
	uint64_t addr = msg->arg.pagefault.address &
		~((uint64_t)ctx->page_size - 1);
	unsigned int arm = splitmix64_below(&st->monitor_rnd, 8);
	bool dontwake = false;
	int ret, err;

	if (arm == 0 && !race_past_hard_deadline(ctx))
		race_sleep_ms(1);	/* late, so the mutator gets in */
	race_direct_calls(ctx, 1);
	if (msg->arg.pagefault.flags & UFFD_PAGEFAULT_FLAG_WP) {
		struct uffdio_writeprotect wp;

		memset(&wp, 0, sizeof(wp));
		wp.range.start = addr;
		wp.range.len = ctx->page_size;
		dontwake = arm < 2;
		wp.mode = dontwake ? UFFDIO_WRITEPROTECT_MODE_DONTWAKE : 0;
		ret = ioctl(st->uffd, UFFDIO_WRITEPROTECT, &wp);
	} else if (arm < 4) {
		static const unsigned char page[65536] = { 0 };
		struct uffdio_copy copy;

		memset(&copy, 0, sizeof(copy));
		copy.dst = addr;
		copy.src = (uint64_t)(uintptr_t)page;
		copy.len = ctx->page_size;
		dontwake = arm == 1;
		copy.mode = dontwake ? UFFDIO_COPY_MODE_DONTWAKE : 0;
		ret = ioctl(st->uffd, UFFDIO_COPY, &copy);
	} else {
		struct uffdio_zeropage zero;

		memset(&zero, 0, sizeof(zero));
		zero.range.start = addr;
		zero.range.len = ctx->page_size;
		dontwake = arm == 5;
		zero.mode = dontwake ? UFFDIO_ZEROPAGE_MODE_DONTWAKE : 0;
		ret = ioctl(st->uffd, UFFDIO_ZEROPAGE, &zero);
	}
	err = ret < 0 ? errno : 0;
	if (err == EAGAIN)
		return 1;	/* mmap_changing: the event goes first */
	if (ret >= 0 || err == EEXIST) {
		st->fail_same = 0;
		st->fail_consecutive = 0;
		if (ret < 0 || dontwake)
			uffd_wake(ctx, st, addr);
		race_count(ctx, RC_UFFD_FAULTS_SERVED, 1);
		return 0;
	}
	if (err == ENOENT || err == EFAULT) {
		uffd_wake(ctx, st, addr);
		return 0;
	}
	st->fail_same = addr == st->fail_addr ? st->fail_same + 1 : 1;
	st->fail_addr = addr;
	if (st->fail_same >= UFFD_FAIL_SAME ||
	    ++st->fail_consecutive >= UFFD_FAIL_TOTAL)
		uffd_abandon(st, err);
	return 1;
}

/* One pass over the parked faults.  Waking one unserved would refault
 * it ahead of the event in the kernel's read order (faults first) and
 * starve the event; retrying only at a drain's start starved the
 * faulter behind the other one's quota instead, so every event read
 * is followed by a pass. */
static void uffd_retry_pending(struct race_ctx *ctx, struct uffd_state *st)
{
	unsigned int i = 0;

	while (i < st->nr_pending &&
	       !__atomic_load_n(&st->abandoned, __ATOMIC_ACQUIRE)) {
		if (uffd_serve_fault(ctx, st, &st->pending[i]) != 0) {
			i++;
			continue;
		}
		st->pending[i] = st->pending[--st->nr_pending];
	}
}

static void uffd_drain(struct race_ctx *ctx, struct uffd_state *st,
		       unsigned int wanted_ms)
{
	struct pollfd pfd = { .fd = st->uffd, .events = POLLIN };
	unsigned int timeout, msgs;

	if (__atomic_load_n(&st->abandoned, __ATOMIC_ACQUIRE))
		return;
	uffd_retry_pending(ctx, st);
	if (__atomic_load_n(&st->abandoned, __ATOMIC_ACQUIRE))
		return;
	timeout = race_hard_remaining_ms(ctx);
	if (timeout > wanted_ms)
		timeout = wanted_ms;
	race_direct_calls(ctx, 1);
	if (poll(&pfd, 1, (int)timeout) <= 0)
		return;
	for (msgs = 0; msgs < UFFD_DRAIN_MSGS &&
		       !race_past_hard_deadline(ctx); msgs++) {
		struct uffd_msg msg;
		ssize_t ret;

		race_direct_calls(ctx, 1);
		ret = read(st->uffd, &msg, sizeof(msg));
		if (ret != (ssize_t)sizeof(msg))
			return;
		if (msg.event == UFFD_EVENT_PAGEFAULT) {
			if (uffd_serve_fault(ctx, st, &msg) != 0 &&
			    !__atomic_load_n(&st->abandoned,
					     __ATOMIC_ACQUIRE)) {
				/* Two faulters block on at most two
				 * faults, so a full queue is a bug of
				 * ours; close rather than drop one. */
				if (st->nr_pending == ARRAY_SIZE(st->pending))
					uffd_abandon(st, EOVERFLOW);
				else
					st->pending[st->nr_pending++] = msg;
			}
		} else {
			if (msg.event == UFFD_EVENT_REMOVE)
				race_count(ctx, RC_UFFD_EVENT_REMOVE, 1);
			else if (msg.event == UFFD_EVENT_UNMAP)
				race_count(ctx, RC_UFFD_EVENT_UNMAP, 1);
			else if (msg.event == UFFD_EVENT_REMAP)
				race_count(ctx, RC_UFFD_EVENT_REMAP, 1);
			uffd_retry_pending(ctx, st);
		}
		if (__atomic_load_n(&st->abandoned, __ATOMIC_ACQUIRE))
			return;
	}
}

static void uffd_monitor(struct race_thread *t, unsigned int round)
{
	struct uffd_state *st = t->state;

	while (!race_workers_done(t, round) &&
	       !__atomic_load_n(&st->abandoned, __ATOMIC_ACQUIRE)) {
		if (race_past_hard_deadline(t->ctx)) {
			/* Releasing the fd is what lets a wedged
			 * faulter or mutator reach the barrier. */
			uffd_abandon(st, ETIMEDOUT);
			break;
		}
		uffd_drain(t->ctx, st, 2);
	}
	uffd_drain(t->ctx, st, 0);
	if (__atomic_load_n(&st->abandoned, __ATOMIC_ACQUIRE))
		race_stop_rounds(t);
}

static void uffd_monitor_thread(struct race_thread *t)
{
	struct uffd_state *st = t->state;

	while (!__atomic_load_n(&st->monitor_stop, __ATOMIC_ACQUIRE) &&
	       !__atomic_load_n(&st->abandoned, __ATOMIC_ACQUIRE)) {
		if (race_past_hard_deadline(t->ctx)) {
			uffd_abandon(st, ETIMEDOUT);
			break;
		}
		uffd_drain(t->ctx, st, 2);
	}
	uffd_drain(t->ctx, st, 0);
}

static void uffd_fault(struct race_thread *t, unsigned int round)
{
	struct uffd_state *st = t->state;
	unsigned int quota = race_round_quota(t->ctx, round, 32, 96);
	unsigned int i;

	for (i = 0; i < quota && !race_past_deadline(t->ctx) &&
		    !__atomic_load_n(&st->abandoned, __ATOMIC_ACQUIRE); i++) {
		unsigned char *base = splitmix64_below(&t->rnd, 4) == 0
					      ? st->shared
					      : st->anon;
		size_t len = base == st->shared ? st->shared_len
						: st->anon_len;
		size_t off = splitmix64_below(&t->rnd,
					      len / t->ctx->page_size) *
			     t->ctx->page_size;

		/* Guarded, since the slot can be gone or past EOF by
		 * the time the kernel looks, and an abandon wakes the
		 * touch onto whatever the slot then is. */
		(void)race_touch(base + off, (i & 1) != 0);
	}
	race_count(t->ctx, RC_UFFD_TOUCHES, i);
}

static bool uffd_recreate_slot(struct uffd_mutator *m, unsigned int slot)
{
	struct uffd_state *st = m->st;
	unsigned char *addr = st->anon + (size_t)slot * st->slot_len;

	m->calls++;
	if (mmap(addr, st->slot_len, PROT_READ | PROT_WRITE,
		 MAP_ANON | MAP_PRIVATE | MAP_FIXED, -1, 0) == MAP_FAILED)
		return false;
	m->calls++;
	st->registered[slot] =
		uffd_register(st, addr, st->slot_len,
			      UFFDIO_REGISTER_MODE_MISSING |
				      (st->wp ? UFFDIO_REGISTER_MODE_WP
					      : 0)) == 0;
	return true;
}

/* There and back through the spare, two REMAP events, each hole
 * reserved in the same arm so nothing of libc's can be MAP_FIXED over
 * later.  A failed second mremap leaves the registered VMA at the
 * spare, tracked: the slot is recreated and the spare is cleared by
 * its own UNMAP before it is used again, never overwritten blind. */
static void uffd_remap_arm(struct uffd_mutator *m, unsigned int slot)
{
	struct uffd_state *st = m->st;
	unsigned char *addr = st->anon + (size_t)slot * st->slot_len;

	if (st->spare_occupied) {
		m->calls++;
		if (mmap(st->spare, st->slot_len, PROT_NONE,
			 MAP_ANON | MAP_PRIVATE | MAP_FIXED, -1, 0) ==
		    MAP_FAILED) {
			m->stop = true;
			return;
		}
		st->spare_occupied = false;
	}
	m->calls++;
	if (mremap(addr, st->slot_len, st->slot_len,
		   MREMAP_MAYMOVE | MREMAP_FIXED, st->spare) == MAP_FAILED)
		return;
	m->mutations++;
	st->spare_occupied = true;
	m->calls++;
	(void)mmap(addr, st->slot_len, PROT_NONE,
		   MAP_ANON | MAP_PRIVATE | MAP_FIXED, -1, 0);
	m->calls++;
	if (mremap(st->spare, st->slot_len, st->slot_len,
		   MREMAP_MAYMOVE | MREMAP_FIXED, addr) == MAP_FAILED) {
		if (!uffd_recreate_slot(m, slot))
			m->stop = true;
		return;
	}
	m->mutations++;
	st->spare_occupied = false;
	m->calls++;
	if (mmap(st->spare, st->slot_len, PROT_NONE,
		 MAP_ANON | MAP_PRIVATE | MAP_FIXED, -1, 0) == MAP_FAILED)
		m->stop = true;	/* a standing spare hole is not reused */
}

static void uffd_mutate(struct race_thread *t, unsigned int round)
{
	struct uffd_state *st = t->state;
	struct uffd_mutator m = { .st = st };
	unsigned int quota = race_round_quota(t->ctx, round, 8, 24);
	unsigned int i, slot;

	for (slot = 0; slot < UFFD_SLOTS; slot++) {
		if (st->registered[slot] ||
		    __atomic_load_n(&st->abandoned, __ATOMIC_ACQUIRE))
			continue;
		m.calls++;
		st->registered[slot] =
			uffd_register(st,
				      st->anon + (size_t)slot * st->slot_len,
				      st->slot_len,
				      UFFDIO_REGISTER_MODE_MISSING |
					      (st->wp ? UFFDIO_REGISTER_MODE_WP
						      : 0)) == 0;
	}
	/* One REMOVE of a known registered slot before the random arms:
	 * the mutator blocks on it until the monitor reads it, so the
	 * round's causal movement never rests on a draw. */
	for (i = 0; i < UFFD_SLOTS && !race_past_deadline(t->ctx) &&
		    !__atomic_load_n(&st->abandoned, __ATOMIC_ACQUIRE); i++) {
		slot = (round + i) % UFFD_SLOTS;
		if (!st->registered[slot])
			continue;
		m.calls++;
		if (madvise(st->anon + (size_t)slot * st->slot_len,
			    st->slot_len, MADV_DONTNEED) == 0)
			m.mutations++;
		break;
	}
	for (i = 0; i < quota && !m.stop && !race_past_deadline(t->ctx) &&
		    !__atomic_load_n(&st->abandoned, __ATOMIC_ACQUIRE); i++) {
		unsigned char *addr;
		unsigned int arm = splitmix64_below(&t->rnd, 5);

		slot = splitmix64_below(&t->rnd, UFFD_SLOTS);
		addr = st->anon + (size_t)slot * st->slot_len;
		if (arm == 0 ||
		    (arm == 1 && (!st->wp || !st->registered[slot]))) {
			m.calls++;
			if (madvise(addr, st->slot_len, MADV_DONTNEED) == 0)
				m.mutations++;
		} else if (arm == 1) {
			struct uffdio_writeprotect wp;

			memset(&wp, 0, sizeof(wp));
			wp.range.start = (uint64_t)(uintptr_t)addr;
			wp.range.len = st->slot_len;
			wp.mode = UFFDIO_WRITEPROTECT_MODE_WP;
			m.calls++;
			if (ioctl(st->uffd, UFFDIO_WRITEPROTECT, &wp) == 0)
				m.mutations++;
		} else if (arm == 2) {
			/* MAP_FIXED, not munmap: do_vmi_munmap raises
			 * the same UNMAP and blocks on it, with the
			 * new VMA already in place and no hole for a
			 * faulter or an arena.  The prologue proves
			 * the munmap syscall itself. */
			if (uffd_recreate_slot(&m, slot))
				m.mutations++;
			else
				m.stop = true;
		} else if (arm == 3) {
			uffd_remap_arm(&m, slot);
		} else {
			/* Truncate, not DONTNEED: the pagecache would
			 * stay and no missing fault would follow. */
			m.calls++;
			if (ftruncate(st->memfd, 0) != 0)
				continue;
			m.calls++;
			if (ftruncate(st->memfd, (off_t)st->shared_len) == 0)
				m.mutations++;
			else
				m.stop = true;	/* shared standing past EOF */
		}
	}
	race_count(t->ctx, RC_UFFD_MUTATIONS, m.mutations);
	race_direct_calls(t->ctx, m.calls);
	if (m.stop || __atomic_load_n(&st->abandoned, __ATOMIC_ACQUIRE))
		race_stop_rounds(t);
}

/* Every counter once, checked, with the monitor up: missing anon and
 * memfd pages, a write-protected write where the arch has WP (a third
 * missing page where it has not), REMOVE, a munmap UNMAP, both REMAPs
 * and the truncate arm.  Each event blocks this thread until the
 * monitor has read and counted it, so the checks below are exact, and
 * the slots end registered in their own places. */
static enum race_body_result uffd_prologue(struct race_ctx *ctx,
					   struct uffd_state *st)
{
	struct uffd_mutator m = { .st = st };
	struct race_thread monitor;
	uint64_t touches = 0;
	bool bad = false;
	int err = 0;

	if (race_past_hard_deadline(ctx))
		return race_setup_failed(ctx, ETIMEDOUT);
	err = race_spawn(ctx, &monitor, uffd_monitor_thread, st, 100);
	if (err != 0)
		return race_setup_failed(ctx, err);
	err = 0;
	touches += 2;
	if (race_touch(st->anon, true) || race_touch(st->shared, true)) {
		bad = true;
		goto out;
	}
	if (st->wp) {
		struct uffdio_writeprotect wp;

		memset(&wp, 0, sizeof(wp));
		wp.range.start = (uint64_t)(uintptr_t)st->anon;
		wp.range.len = ctx->page_size;
		wp.mode = UFFDIO_WRITEPROTECT_MODE_WP;
		m.calls++;
		if (ioctl(st->uffd, UFFDIO_WRITEPROTECT, &wp) != 0) {
			err = errno;
			bad = true;
			goto out;
		}
		m.mutations++;
	}
	touches++;
	if (race_touch(st->wp ? st->anon : st->anon + ctx->page_size, true)) {
		bad = true;
		goto out;
	}
	m.calls++;
	if (madvise(st->anon + st->slot_len, st->slot_len,
		    MADV_DONTNEED) != 0) {
		err = errno;
		bad = true;
		goto out;
	}
	m.mutations++;
	m.calls++;
	if (munmap(st->anon + 2 * st->slot_len, st->slot_len) != 0) {
		err = errno;
		bad = true;
		goto out;
	}
	m.mutations++;
	if (!uffd_recreate_slot(&m, 2) || !st->registered[2]) {
		err = errno;
		bad = true;
		goto out;
	}
	m.mutations++;
	m.calls += 4;
	if (mremap(st->anon + 3 * st->slot_len, st->slot_len, st->slot_len,
		   MREMAP_MAYMOVE | MREMAP_FIXED, st->spare) == MAP_FAILED ||
	    mmap(st->anon + 3 * st->slot_len, st->slot_len, PROT_NONE,
		 MAP_ANON | MAP_PRIVATE | MAP_FIXED, -1, 0) == MAP_FAILED ||
	    mremap(st->spare, st->slot_len, st->slot_len,
		   MREMAP_MAYMOVE | MREMAP_FIXED,
		   st->anon + 3 * st->slot_len) == MAP_FAILED ||
	    mmap(st->spare, st->slot_len, PROT_NONE,
		 MAP_ANON | MAP_PRIVATE | MAP_FIXED, -1, 0) == MAP_FAILED) {
		err = errno;
		bad = true;
		goto out;
	}
	m.mutations += 2;
	m.calls += 2;
	if (ftruncate(st->memfd, 0) != 0 ||
	    ftruncate(st->memfd, (off_t)st->shared_len) != 0) {
		err = errno;
		bad = true;
		goto out;
	}
	m.mutations++;
	touches++;
	if (race_touch(st->shared, true))
		bad = true;
out:
	__atomic_store_n(&st->monitor_stop, 1, __ATOMIC_RELEASE);
	race_join(&monitor);
	race_count(ctx, RC_UFFD_TOUCHES, touches);
	race_count(ctx, RC_UFFD_MUTATIONS, m.mutations);
	race_direct_calls(ctx, m.calls);
	if (__atomic_load_n(&st->abandoned, __ATOMIC_ACQUIRE))
		return race_setup_failed(ctx, st->abandon_errno
						      ? st->abandon_errno
						      : ETIMEDOUT);
	if (bad)
		return race_host_refusal(err) ? race_setup_failed(ctx, err)
					      : RACE_BODY_PROLOGUE_FAILED;
	if (race_counter_read(ctx, RC_UFFD_FAULTS_SERVED) < 3 ||
	    race_counter_read(ctx, RC_UFFD_EVENT_REMOVE) < 1 ||
	    race_counter_read(ctx, RC_UFFD_EVENT_UNMAP) < 1 ||
	    race_counter_read(ctx, RC_UFFD_EVENT_REMAP) < 2)
		return RACE_BODY_PROLOGUE_FAILED;
	return RACE_BODY_OK;
}

static int uffd_open(void)
{
#ifdef __NR_userfaultfd
	return (int)syscall(__NR_userfaultfd,
			    O_CLOEXEC | O_NONBLOCK | UFFD_USER_MODE_ONLY);
#else
	errno = ENOSYS;
	return -1;
#endif
}

/* Probe on a throwaway fd, then request a subset on the real one: a
 * failed UFFDIO_API zeroes the feature mask it returns and a
 * successful one initialises the context, so neither can be asked
 * twice on one fd.  WP is the optional bit -- an arch without pgtable
 * uffd support loses the WP arms, not the customer -- and no SIGBUS
 * feature or EVENT_FORK is ever wanted. */
static int uffd_open_api(struct uffd_state *st)
{
	const uint64_t required = UFFD_FEATURE_EVENT_REMAP |
				  UFFD_FEATURE_EVENT_REMOVE |
				  UFFD_FEATURE_EVENT_UNMAP;
	const uint64_t wanted = required | UFFD_FEATURE_PAGEFAULT_FLAG_WP |
				UFFD_FEATURE_THREAD_ID;
	struct uffdio_api api;
	uint64_t available;
	int fd, err;

	fd = uffd_open();
	if (fd < 0)
		return errno;
	memset(&api, 0, sizeof(api));
	api.api = UFFD_API;
	if (ioctl(fd, UFFDIO_API, &api) != 0) {
		err = errno;
		close(fd);
		return err;
	}
	available = api.features;
	close(fd);
	if ((available & required) != required)
		return EOPNOTSUPP;
	st->wp = (available & UFFD_FEATURE_PAGEFAULT_FLAG_WP) != 0;
	fd = uffd_open();
	if (fd < 0)
		return errno;
	memset(&api, 0, sizeof(api));
	api.api = UFFD_API;
	api.features = wanted & available;
	if (ioctl(fd, UFFDIO_API, &api) != 0) {
		err = errno;
		close(fd);
		return err;
	}
	st->uffd = fd;
	return 0;
}

static enum race_body_result uffd_run(struct race_ctx *ctx)
{
	static const struct race_role roles[] = {
		{ uffd_monitor, false },
		{ uffd_fault, true },
		{ uffd_fault, true },
		{ uffd_mutate, true },
	};
	struct uffd_state st;
	struct race_range ranges[2];
	enum race_body_result result;
	unsigned int slot;
	int err;

	memset(&st, 0, sizeof(st));
	if (ctx->page_size > 65536)
		return race_setup_failed(ctx, EINVAL);	/* the COPY page */
	st.slot_len = (size_t)UFFD_SLOT_PAGES * ctx->page_size;
	st.anon_len = st.slot_len * UFFD_SLOTS;
	st.shared_len = st.slot_len * 4;
	st.monitor_rnd = splitmix64_mix(ctx->seed ^ 0x79666ULL);
	err = uffd_open_api(&st);
	if (err != 0)
		return race_setup_failed(ctx, err);
	st.memfd = race_memfd("trinity-race-uffd", st.shared_len);
	if (st.memfd < 0)
		return race_setup_failed(ctx, errno);
	st.anon = mmap(NULL, st.anon_len, PROT_READ | PROT_WRITE,
		       MAP_ANON | MAP_PRIVATE, -1, 0);
	st.shared = mmap(NULL, st.shared_len, PROT_READ | PROT_WRITE,
			 MAP_SHARED, st.memfd, 0);
	st.spare = mmap(NULL, st.slot_len, PROT_NONE,
			MAP_ANON | MAP_PRIVATE, -1, 0);
	if (st.anon == MAP_FAILED || st.shared == MAP_FAILED ||
	    st.spare == MAP_FAILED)
		return race_setup_failed(ctx, errno);
	err = uffd_register(&st, st.anon, st.anon_len,
			    UFFDIO_REGISTER_MODE_MISSING |
				    (st.wp ? UFFDIO_REGISTER_MODE_WP : 0));
	if (err == EINVAL && st.wp) {
		/* An older kernel advertises WP in UFFD_API_FEATURES
		 * and still rejects the register without pgtable uffd
		 * support; the addresses are known good, so this is WP. */
		st.wp = false;
		err = uffd_register(&st, st.anon, st.anon_len,
				    UFFDIO_REGISTER_MODE_MISSING);
	}
	if (err == 0)
		err = uffd_register(&st, st.shared, st.shared_len,
				    UFFDIO_REGISTER_MODE_MISSING);
	if (err != 0)
		return race_setup_failed(ctx, err);
	for (slot = 0; slot < UFFD_SLOTS; slot++)
		st.registered[slot] = true;
	ranges[0].lo = (uintptr_t)st.anon;
	ranges[0].hi = ranges[0].lo + st.anon_len;
	ranges[1].lo = (uintptr_t)st.shared;
	ranges[1].hi = ranges[1].lo + st.shared_len;
	if (!race_fault_guard_install(ranges, 2))
		return race_setup_failed(ctx, errno);
	__atomic_store_n(&ctx->report->ready, 1, __ATOMIC_RELAXED);
	result = uffd_prologue(ctx, &st);
	if (result != RACE_BODY_OK || ctx->burst_ms == 0)
		return result;
	err = race_run_roles(ctx, roles, ARRAY_SIZE(roles), &st, 128);
	return err != 0 ? race_setup_failed(ctx, err) : RACE_BODY_OK;
}

static const enum race_counter uffd_causal[] = {
	RC_UFFD_FAULTS_SERVED, RC_UFFD_EVENT_REMOVE, RC_UFFD_EVENT_UNMAP,
	RC_UFFD_EVENT_REMAP,
};
#ifdef __NR_userfaultfd
static const int uffd_raw[] = { __NR_userfaultfd };
#endif

const struct race_customer_ops race_userfaultfd_ops = {
	.id = RACE_CUSTOMER_USERFAULTFD,
	.name = "userfaultfd",
	.run = uffd_run,
#ifdef __NR_userfaultfd
	.raw_syscalls = uffd_raw,
	.nr_raw_syscalls = ARRAY_SIZE(uffd_raw),
#endif
	.causal = uffd_causal,
	.nr_causal = ARRAY_SIZE(uffd_causal),
};
