/*
 * Self-check for the writable-pool exemption in asb_relocate(), reached
 * through avoid_shared_buffer_out(): a range that starts inside the pool
 * stays, any other flagged range moves into it (one whose end wraps the
 * address space included), and a length the pool cannot hold zeroes the
 * pointer, so the call fails instead of writing through it.
 * get_writable_address() refuses such a size, a wrapping round-up included.
 * A pointer that starts in the low pool, a compat call's, stays too.
 * An array alloc_iovec() made lies in the iovec pool, which neither
 * exemption covers, so avoid_shared_buffer_inout() moves it into the call's
 * pool with its bytes.
 * The iovec scrub leaves the entries asb_relocate() would leave, where it
 * zeroes any other flagged one.  get_non_null_address() draws a buffer of
 * its own every time.
 */

#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "arch.h"		/* page_size */
#include "child.h"		/* struct childdata */
#include "debug.h"		/* BUG */
#include "fake_objects.h"	/* fake_get_objhead, fake_no_objhead */
#include "maps.h"		/* mapping_sizes */
#include "sanitise.h"		/* writable and low pools, avoid_shared_buffer_out,
				   the iovec scrubs, struct compat_iovec */
#include "utils-macros.h"	/* ARRAY_SIZE, MB, GB */

/* Region tracking in tests/fake_shm.c. */
void fake_track_region(unsigned long addr, unsigned long size);
void fake_untrack_regions(void);
extern struct childdata *fake_this_child;	/* fake_shm.c */

static char outside[64];

struct asb_case {
	const char *what;
	unsigned long addr;
	unsigned long len;
	bool moved;
};

/* Each case's pointer moves only if it should, and only into the writable
 * pool. */
static void run_cases(const struct asb_case *cases, unsigned int nr)
{
	unsigned int i;

	for (i = 0; i < nr; i++) {
		const struct asb_case *c = &cases[i];
		unsigned long addr = c->addr;

		avoid_shared_buffer_out(&addr, c->len);

		if ((addr != c->addr) != c->moved) {
			fprintf(stderr, "%s: %s\n", c->what,
				c->moved ? "left where it was" : "moved");
			BUG("asb_relocate: wrong verdict on the pool test");
		}
		if (c->moved &&
		    !range_in_writable_pool(addr, c->len ? c->len : page_size)) {
			fprintf(stderr, "%s: moved to %#lx, outside the pool\n",
				c->what, addr);
			BUG("asb_relocate: a range moved out of the pool");
		}
	}
}

static void pool_exemption(unsigned long base)
{
	const unsigned long end = base + WRITABLE_POOL_BYTES;
	const struct asb_case cases[] = {
		/* Adding len to a wild pointer near the top of the address
		 * space wraps to a small number, which a test that adds
		 * takes for a range inside the pool. */
		{ "a range wrapping the address space",
		  ULONG_MAX - 7, 16, true },
		{ "an all-ones pointer",
		  ULONG_MAX, page_size, true },

		/* Starting inside the pool, however far the range runs: the
		 * pool ends at a guard page.  The blanket scrub judges every
		 * slot as a page. */
		{ "the middle of the pool", base + 4096, 64, false },
		{ "the last bytes of the pool", end - 64, 64, false },
		{ "the whole pool", base, WRITABLE_POOL_BYTES, false },
		{ "a range running a byte past the pool end",
		  end - 64, 65, false },
		{ "a page from the pool's last 64 bytes",
		  end - 64, page_size, false },

		/* Starting outside it. */
		{ "a range starting below the pool", base - 64, 64, true },
		{ "a range starting at the pool's end", end, 64, true },
		{ "a range outside the pool",
		  (unsigned long) outside, sizeof(outside), true },

		/* With no length the pointer alone decides. */
		{ "no length, in the pool", base + 4096, 0, false },
		{ "no length, at the pool base", base, 0, false },
		{ "no length, at the last byte of the pool", end - 1, 0, false },
		{ "no length, outside the pool",
		  (unsigned long) outside, 0, true },
	};

	run_cases(cases, ARRAY_SIZE(cases));
}

/* A length the pool cannot hold zeroes the pointer: there is no slot to
 * move it to, and leaving a protected pointer would hand the kernel the
 * range to write through.  One above ULONG_MAX - 15 rounds up to zero,
 * which is no reason to give it an empty one. */
static void oversize_zeroes(void)
{
	static const struct {
		const char *what;
		unsigned long len;
	} cases[] = {
		{ "a length a byte longer than the pool",
		  WRITABLE_POOL_BYTES + 1 },
		{ "a length whose round-up wraps to zero", ULONG_MAX - 14 },
		{ "an all-ones length", ULONG_MAX },
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		unsigned long addr = (unsigned long) outside;

		avoid_shared_buffer_out(&addr, cases[i].len);
		if (addr != 0) {
			fprintf(stderr, "%s: left %#lx standing\n",
				cases[i].what, addr);
			BUG("asb_relocate: an oversize range was not zeroed");
		}
	}
}

/* A compat call's buffer comes from the low pool, and a writable pool
 * replacement would reach its kernel cut to 32 bits, so a pointer that
 * starts in the low pool stays however far its range runs: the pool ends
 * at a guard page.  One that starts outside it moves, as before. */
static void low_pool_exemption(unsigned long base)
{
	const unsigned long end = base + WRITABLE_POOL_BYTES;
	const struct asb_case cases[] = {
		{ "the low pool's start", base, 64, false },
		{ "a range running past the low pool's end",
		  end - 64, 2 * page_size, false },
		{ "no length, at the low pool's last byte", end - 1, 0, false },
		{ "a range starting below the low pool", base - 64, 64, true },
		{ "a range starting at the low pool's end", end, 64, true },
	};

	run_cases(cases, ARRAY_SIZE(cases));
}

/*
 * io_uring_register's IORING_REGISTER_BUFFERS array is alloc_iovec()'s, a
 * slice of the iovec pool.  A compat call's kernel reads the slot holding
 * its address as the low 32 bits, so the relocation has to put the array
 * where they reach it: the low pool, where a native call's goes to the
 * writable pool.
 */
static void iovec_array_moves_into_call_pool(unsigned long low)
{
	static struct childdata compat;
	struct iovec want[2] = {
		{ (void *) 0x1000, 7 },
		{ (void *) 0x2000, 9 },
	};
	struct iovec *iov;
	unsigned long addr;

	fake_get_objhead = fake_no_objhead;
	iov = alloc_iovec(2, IOV_KERNEL_WRITE);
	fake_get_objhead = NULL;
	if (iov == NULL)
		BUG("asb_relocate: no iovec array to move");
	memcpy(iov, want, sizeof(want));
	fake_track_region((unsigned long) iov, UIO_MAXIOV * sizeof(*iov));

	addr = (unsigned long) iov;
	avoid_shared_buffer_inout(&addr, sizeof(want));
	if (!range_in_writable_pool(addr, sizeof(want)) ||
	    memcmp((void *) addr, want, sizeof(want)) != 0)
		BUG("asb_relocate: a native call's iovec array did not move into the writable pool with its bytes");

	if (low != 0) {
		compat.syscall.do32bit = true;
		fake_this_child = &compat;
		addr = (unsigned long) iov;
		avoid_shared_buffer_inout(&addr, sizeof(want));
		fake_this_child = NULL;
		if (addr < low || addr - low > WRITABLE_POOL_BYTES - sizeof(want) ||
		    memcmp((void *) addr, want, sizeof(want)) != 0)
			BUG("asb_relocate: a compat call's iovec array did not move into the low pool with its bytes");
	}
	fake_untrack_regions();
}

struct scrub_case {
	const char *what;
	unsigned long addr;
	unsigned long len;
	bool kept;
};

/* Each case's entry survives the scrub whole, or is zeroed whole, in a
 * native iovec or, with @compat, a 32-bit one. */
static void run_scrub_cases(const struct scrub_case *cases, unsigned int nr,
			    bool compat)
{
	unsigned int i;

	for (i = 0; i < nr; i++) {
		const struct scrub_case *c = &cases[i];
		unsigned long base, len;
		bool kept, zeroed;

		if (compat) {
			struct compat_iovec iov = {
				(unsigned int) c->addr, (unsigned int) c->len,
			};

			scrub_compat_iovec_for_kernel_write(&iov, 1);
			base = iov.iov_base;
			len = iov.iov_len;
		} else {
			struct iovec iov = { (void *) c->addr, c->len };

			scrub_iovec_for_kernel_write(&iov, 1);
			base = (unsigned long) iov.iov_base;
			len = iov.iov_len;
		}

		kept = base == c->addr && len == c->len;
		zeroed = base == 0 && len == 0;
		if (c->kept ? !kept : !zeroed) {
			fprintf(stderr, "%s: %s\n", c->what,
				c->kept ? "not left standing" : "not zeroed");
			BUG("iovec scrub: wrong verdict on the pool test");
		}
	}
}

/* Both pools are tracked, so every entry they vend is flagged, but both
 * are kernel-write scratch: an entry that starts in either stays, since
 * each ends at a guard page, in a compat iovec as in a native one. */
static void scrub_pool_exemption(unsigned long base, unsigned long low)
{
	const unsigned long end = base + WRITABLE_POOL_BYTES;
	const unsigned long low_end = low + WRITABLE_POOL_BYTES;
	const struct scrub_case cases[] = {
		{ "the middle of the pool", base + 4096, 64, true },
		{ "the whole pool", base, WRITABLE_POOL_BYTES, true },
		{ "a range running a byte past the pool end",
		  end - 64, 65, true },
		{ "a range starting at the pool's end", end, 64, false },
		{ "a range starting below the pool", base - 64, 64, false },
		{ "a range straddling the pool start", base - 32, 64, false },
		{ "a range outside the pools",
		  (unsigned long) outside, sizeof(outside), false },
	};
	const struct scrub_case low_cases[] = {
		{ "the low pool's start", low, 64, true },
		{ "a range running past the low pool's end",
		  low_end - 64, 2 * page_size, true },
		{ "a range starting below the low pool", low - 64, 64, false },
		{ "a range straddling the low pool's start",
		  low - 32, 64, false },
		{ "a range starting at the low pool's end", low_end, 64, false },
	};

	run_scrub_cases(cases, ARRAY_SIZE(cases), false);
	if (low != 0) {
		run_scrub_cases(low_cases, ARRAY_SIZE(low_cases), false);
		run_scrub_cases(low_cases, ARRAY_SIZE(low_cases), true);
	}
}

/* The sizes either side of the one whose round-up to the 16-byte slot
 * alignment wraps to zero, which passes a pool-size test made after the
 * rounding. */
static void oversize_refused(void)
{
	static const struct {
		const char *what;
		unsigned long size;
	} cases[] = {
		{ "a byte more than the pool", WRITABLE_POOL_BYTES + 1 },
		{ "the largest size that rounds up without wrapping",
		  ULONG_MAX - 15 },
		{ "the smallest size that rounds up to zero", ULONG_MAX - 14 },
		{ "ULONG_MAX - 1", ULONG_MAX - 1 },
		{ "ULONG_MAX", ULONG_MAX },
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		if (get_writable_address(cases[i].size) != NULL) {
			fprintf(stderr, "%s: got a slot\n", cases[i].what);
			BUG("get_writable_address: slot for a size the pool cannot hold");
		}
	}
}

/*
 * Two buffers one call draws, with mapping_sizes[] as a run sets it up:
 * the 1 GiB slot is a page in 99 runs of 100.
 */
static void non_null_address_draws(void)
{
	unsigned long saved[NR_MAPPING_SIZES];
	const unsigned long sizes[NR_MAPPING_SIZES] = {
		page_size, 64UL * 1024, 256UL * 1024, MB(1), MB(2),
		MB(4), MB(16), MB(64), page_size,
	};
	unsigned int i;

	memcpy(saved, mapping_sizes, sizeof(saved));
	memcpy(mapping_sizes, sizes, sizeof(sizes));
	for (i = 0; i < 1000; i++) {
		void *a = get_non_null_address();
		void *b = get_non_null_address();

		if (a == NULL || b == NULL)
			BUG("get_non_null_address: drew NULL");
		if (a == b)
			BUG("get_non_null_address: two draws share a buffer");
	}
	memcpy(mapping_sizes, saved, sizeof(saved));
}

void asb_relocate_self_check(void);
void asb_relocate_self_check(void)
{
	static struct childdata compat;
	unsigned long base, low;

	/* The pool is made once per process: take it as an earlier suite
	 * left it.  A request for all of it can only start at its base. */
	base = (unsigned long) get_writable_address(WRITABLE_POOL_BYTES);
	if (base == 0) {
		writable_pool_init();
		base = (unsigned long) get_writable_address(WRITABLE_POOL_BYTES);
	}

	/* Likewise for the low pool, which test_main made and a compat
	 * call's buffers come from; an arch with no compat calls has none. */
	compat.syscall.do32bit = true;
	fake_this_child = &compat;
	low = (unsigned long) get_writable_address(WRITABLE_POOL_BYTES);
	fake_this_child = NULL;

	/* Every range above overlaps something tracked, as the pool itself
	 * does in a run and a range that wraps does by definition: each pool
	 * is tracked with a page either side of it, and outside[] is too. */
	fake_track_region(base - page_size, WRITABLE_POOL_BYTES + 2 * page_size);
	if (low != 0)
		fake_track_region(low - page_size,
				  WRITABLE_POOL_BYTES + 2 * page_size);
	fake_track_region((unsigned long) outside, sizeof(outside));
	pool_exemption(base);
	oversize_zeroes();
	if (low != 0)
		low_pool_exemption(low);
	scrub_pool_exemption(base, low);
	fake_untrack_regions();

	iovec_array_moves_into_call_pool(low);
	oversize_refused();
	non_null_address_draws();
}
