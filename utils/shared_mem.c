#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "debug.h"
#include "locks.h"
#include "params.h"
#include "pc_format.h"
#include "pids.h"
#include "shared_mem-internal.h"
#include "shm.h"
#include "stats.h"
#include "trinity.h"
#include "utils.h"
#include "utils-internal.h"

/*
 * Use this allocator if you have an object a child writes to that you want
 * all other processes to see.
 *
 * Every allocation is tracked so that VM syscalls (munmap, madvise, mremap,
 * mprotect) can avoid clobbering trinity's own shared state.
 */

/*
 * shared_regions[] fields (addr, size, and under CONFIG_GUARD_SHARED
 * the guarded flag and origin tag) are declared as struct
 * shared_region_entry in include/utils-internal.h so the range_overlap
 * cluster can read the same layout without duplicating the definition.
 * The definition lives here as the authoritative registry.
 *
 * The registry is process-private (each child inherits a copy at fork),
 * and every process that touches it is single-threaded when it does:
 * the only threads in the program are the race grandchild's, created
 * after unmap_tracked_shared_regions() has walked its copy and never
 * tracking anything, the thread-creating syscalls are AVOID in all
 * modes, and no signal handler tracks or untracks.  Track and untrack
 * are therefore a single-writer stream that needs no lock; the fault
 * handler's range_in_tracked_shared() gates only ever read.
 */
struct shared_region_entry shared_regions[MAX_SHARED_ALLOCS];
unsigned int nr_shared_regions;

/*
 * Bounded overflow tail for registrations that arrive once
 * shared_regions[] is full.  Exists so range_overlaps_shared() (via the
 * bitmap, which is still updated) and range_in_tracked_shared() (via the
 * linear walk extension below) keep protecting fuzzed mm syscalls from
 * clobbering the untracked region instead of silently failing open.
 *
 * Intentionally small: 256 slots is "absorb a moderately over-budget
 * fleet host long enough to fail loudly and tell the operator to raise
 * MAX_SHARED_ALLOCS or move to dynamic resize", not "a second pool to
 * keep growing into".  Exhausting the tail BUG()s in both debug and
 * release; under-protection of a writable shared mapping is the failure
 * class the whole tracker exists to prevent and is never preferable to
 * a loud abort.
 */
/*
 * SHARED_REGIONS_OVERFLOW_TAIL and struct shared_region_entry are
 * declared in include/utils-internal.h so the range_overlap cluster
 * can walk the tail with the same layout as shared_regions[] above.
 */
struct shared_region_entry shared_regions_overflow[SHARED_REGIONS_OVERFLOW_TAIL];
unsigned int nr_shared_regions_overflow;

/*
 * Handle a registration that arrived once shared_regions[] is full.
 *
 * The previous "warn once, then silently drop the region" policy turned
 * an over-budget host into the exact failure mode this whole tracker
 * exists to prevent: range_overlaps_shared() can no longer guard an
 * untracked writable MAP_SHARED region from a fuzzed
 * munmap/mremap/madvise/mprotect, so the next call that picks an
 * unlucky address scribbles trinity's own shared state and the
 * resulting crash looks like a kernel bug.  Silent under-protection of
 * a writable shared mapping is never preferable to a loud abort.
 *
 * New policy, per call:
 *
 *   - Always emit a LOUD outputerr() naming the caller PC (resolved via
 *     pc_to_string, same idiom as log_mprotect_failure()), the offending
 *     region, and the tail occupancy.  Per-call (not cap-once): the
 *     cap-once predecessor hid how badly the cap was over budget, which
 *     is the one piece of data needed to size a real fix.
 *
 *   - Under ASAN (the developer / debug build), BUG() immediately --
 *     overflow is a tree-state bug and we want a stack trace, not a
 *     production-shaped degradation.
 *
 *   - In release, register the region in the bounded overflow tail so
 *     the bitmap stays correct (shared_bitmap_mark already covers the
 *     range) and range_in_tracked_shared() can still match precisely.
 *     Bump shm->stats.diag.shared_region_overflow so the over-budget state
 *     is visible in the periodic stats dump.
 *
 *   - If the overflow tail itself fills, BUG() in both debug and
 *     release.  Two layers of bounded storage is enough; a third would
 *     just be a slower path to the same silent-under-protection bug.
 */
static struct shared_region_entry *register_shared_overflow(const char *who, unsigned long addr,
				     unsigned long size,
#ifdef CONFIG_GUARD_SHARED
				     bool guarded,
				     const char *origin,
#endif
				     void *caller)
{
	char pcbuf[128];

	outputerr("shared_regions: %s overflow: region 0x%lx+0x%lx from %s; "
		  "MAX_SHARED_ALLOCS=%d exhausted, overflow tail at %u/%d -- "
		  "raise the cap or move shared_regions[] to dynamic resize\n",
		  who, addr, size,
		  pc_to_string(caller, pcbuf, sizeof(pcbuf)),
		  MAX_SHARED_ALLOCS,
		  nr_shared_regions_overflow, SHARED_REGIONS_OVERFLOW_TAIL);

#ifdef __SANITIZE_ADDRESS__
#ifdef CONFIG_GUARD_SHARED
	(void)guarded;
	(void)origin;
#endif
	BUG("shared_regions[] overflow (debug build)");
#else
	if (nr_shared_regions_overflow >= SHARED_REGIONS_OVERFLOW_TAIL) {
		outputerr("shared_regions: overflow tail also exhausted "
			  "(%d slots); refusing to leave region 0x%lx+0x%lx "
			  "untracked\n",
			  SHARED_REGIONS_OVERFLOW_TAIL, addr, size);
		BUG("shared_regions overflow tail exhausted");
	}

	{
		struct shared_region_entry *r =
			&shared_regions_overflow[nr_shared_regions_overflow];

		r->addr = addr;
		r->size = size;
		r->unmap_len = size;
		r->holed = false;
		r->image = false;
#ifdef CONFIG_GUARD_SHARED
		r->guarded = guarded ? 1 : 0;
		r->origin = origin;
#endif
		shared_bitmap_mark(addr, size);
		tracked_size_mark(size);
		nr_shared_regions_overflow++;

		if (shm != NULL)
			__atomic_add_fetch(
				&shm->stats.diag.shared_region_overflow, 1,
				__ATOMIC_RELAXED);
		return r;
	}
#endif
}

/*
 * Shared register-with-optional-origin core.  Plain track_shared_region
 * forwards origin=NULL so the existing call sites stay byte-identical;
 * track_shared_region_tagged plumbs through a short string used by the
 * diagnostic audit (range_overlaps_shared_slow) and the in-handler
 * dumps to name the offending region.  @guarded records a
 * guard_pages_alloc() layout for guard_pages_classify() to find the
 * guard pages by; @who and @caller name the registration if it lands
 * in the overflow tail.  Answers the entry just written, so a caller
 * stamping more on it never searches for an exact pair an earlier
 * duplicate would win.
 */
static struct shared_region_entry *
track_shared_region_inner(unsigned long addr, unsigned long size,
			  bool guarded, const char *origin,
			  const char *who, void *caller)
{
	struct shared_region_entry *r;

	if (nr_shared_regions >= MAX_SHARED_ALLOCS) {
		return register_shared_overflow(who, addr, size,
#ifdef CONFIG_GUARD_SHARED
						guarded, origin,
#endif
						caller);
	}
	r = &shared_regions[nr_shared_regions];
	r->addr = addr;
	r->size = size;
	r->unmap_len = size;
	r->holed = false;
	r->image = false;
#ifdef CONFIG_GUARD_SHARED
	r->guarded = guarded ? 1 : 0;
	r->origin = origin;
#else
	(void) guarded;
	(void) origin;
#endif
	shared_bitmap_mark(addr, size);
	tracked_size_mark(size);
	nr_shared_regions++;
	return r;
}

/*
 * Poison a fresh shared mapping with independently-random bytes, to
 * expose uninitialised reads, and register it.  The allocators share
 * the poison so their consumers see the same clear-before-use contract.
 */
static void fill_and_register(void *ret, size_t size, bool guarded,
			      const char *who, void *caller)
{
	unsigned char *p = ret;
	size_t i;

	for (i = 0; i + sizeof(unsigned int) <= size; i += sizeof(unsigned int)) {
		unsigned int r = rnd_u32();
		memcpy(p + i, &r, sizeof(r));
	}
	for (; i < size; i++)
		p[i] = (unsigned char)rnd_u32();

	track_shared_region_inner((unsigned long) ret, size, guarded, NULL,
				  who, caller);
}

#ifdef CONFIG_GUARD_SHARED
/*
 * Primary shared-region allocator under CONFIG_GUARD_SHARED.  is_pool
 * tags long-lived regions (kcov_shm, shared str heap, childdata) so
 * --guard-shared=pools picks them up without dragging every per-child
 * tiny alloc into the VMA budget.  alloc_shared() below is the no-pool
 * entry point most call sites use; the three pool sites call
 * alloc_shared_pool() (a thin wrapper) which routes here with
 * is_pool=true.
 *
 * Behaviour matrix:
 *
 *   scope == OFF             -> single-mmap path (one runtime branch,
 *                               no extra syscalls).
 *   scope covers is_pool     -> guarded layout from guard_pages_alloc();
 *                               a guard-alloc failure logs and falls
 *                               back to the non-guarded path so the
 *                               run continues.
 *
 * Either path registers the INNER (ret, size) with shared_regions[] and
 * the bitmap; the guard pages are deliberately NOT tracked so the mm-
 * syscall sanitisers don't reject fuzzed calls against unrelated VA
 * that happens to share a 2 MiB bitmap chunk with a guard.  The guarded
 * flag stored alongside is what lets guard_pages_classify() find them.
 */
void * __alloc_shared(size_t size, bool is_pool)
{
	void *ret;
	bool guarded = false;

	if (guard_scope_covers(is_pool)) {
		ret = guard_pages_alloc(size);
		if (ret != MAP_FAILED)
			guarded = true;
	} else {
		ret = MAP_FAILED;
	}

	if (ret == MAP_FAILED) {
		ret = mmap(NULL, size, PROT_READ | PROT_WRITE,
			   MAP_ANON | MAP_SHARED, -1, 0);
	}
	if (ret == MAP_FAILED) {
		outputerr("mmap %zu failure\n", size);
		trinity_exit(EXIT_FAILURE);
	}
	fill_and_register(ret, size, guarded, "alloc_shared",
			  __builtin_return_address(0));
	return ret;
}

void * alloc_shared(size_t size)
{
	return __alloc_shared(size, false);
}

void * alloc_shared_pool(size_t size)
{
	return __alloc_shared(size, true);
}

#else	/* !CONFIG_GUARD_SHARED */

/*
 * Legacy single-mmap path.  Byte-identical to pre-guard-armor trinity.
 */
void * alloc_shared(size_t size)
{
	void *ret;

	ret = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_ANON | MAP_SHARED, -1, 0);
	if (ret == MAP_FAILED) {
		outputerr("mmap %zu failure\n", size);
		trinity_exit(EXIT_FAILURE);
	}
	fill_and_register(ret, size, false, "alloc_shared",
			  __builtin_return_address(0));
	return ret;
}

#endif	/* CONFIG_GUARD_SHARED */

/*
 * Add an externally-mmap'd region to the shared_regions tracker so the
 * range_overlaps_shared() guards in the mm-syscall sanitisers refuse
 * fuzzed munmap/mremap/madvise/mprotect calls that target it.  Used by
 * code that mmaps via something other than alloc_shared() and still
 * needs the region protected from the fuzzer -- e.g., the per-child
 * kcov ring buffer mapped from /sys/kernel/debug/kcov.  Externally
 * mmap'd means never guarded by __alloc_shared.
 */
void track_shared_region(unsigned long addr, unsigned long size)
{
	track_shared_region_inner(addr, size, false, NULL,
				  "track_shared_region",
				  __builtin_return_address(0));
}

static struct shared_region_entry *find_shared_region(unsigned long addr,
						      unsigned long size)
{
	unsigned int i;
	struct shared_region_entry *r;

	for_each_shared_region(i, r) {
		if (r->addr == addr && r->size == size)
			return r;
	}
	return NULL;
}

void track_shared_region_vma(unsigned long addr, unsigned long size,
			     unsigned long unmap_len)
{
	struct shared_region_entry *r = track_shared_region_inner(
		addr, size, false, NULL, "track_shared_region_vma",
		__builtin_return_address(0));

	if (unmap_len > size)
		r->unmap_len = unmap_len;
}

void track_shared_region_image(unsigned long addr, unsigned long size)
{
	struct shared_region_entry *r = track_shared_region_inner(
		addr, size, false, NULL, "track_shared_region_image",
		__builtin_return_address(0));

	r->image = true;
}

void mark_shared_region_holed(unsigned long addr, unsigned long size)
{
	struct shared_region_entry *r = find_shared_region(addr, size);

	if (r != NULL)
		r->holed = true;
}

#ifdef CONFIG_GUARD_SHARED
void track_shared_region_tagged(unsigned long addr, unsigned long size,
				const char *origin)
{
	track_shared_region_inner(addr, size, false, origin,
				  "track_shared_region",
				  __builtin_return_address(0));
}
#endif

/*
 * Inverse of track_shared_region() / alloc_shared() registration.
 * Removes the matching shared_regions[] entry (exact addr+size match)
 * and undoes the bitmap refcount/bit it contributed, so providers that
 * munmap their region on destructor (io_uring rings) stop accumulating
 * stale slots and stop holding the bitmap bit
 * set after their VA has been recycled to something unrelated.
 *
 * Slot reuse uses swap-with-last compaction: the freed slot inherits
 * the array tail, nr_shared_regions decrements.  Nothing depends on
 * shared_regions[] order beyond shared_bitmap_self_check() peeking at
 * slot 0, and that runs once at init -- well before any destructor can
 * fire -- so the order disturbance is invisible to live code paths
 * (range_overlaps_shared and range_in_tracked_shared both walk the
 * whole array).
 *
 * Walks the overflow tail too: a provider whose registration was
 * parked there is no less tracked from the caller's perspective and
 * must be unregistered the same way; otherwise the tail would only
 * ever grow.
 *
 * A miss returns false rather than BUG()ing: a caller may
 * legitimately untrack a region whose original track call was a no-op
 * (e.g. size==0), or whose addr+size pair doesn't exactly match a
 * registration (the slot allocator is exact-match only).  Silent miss
 * is the same shape as Linux's __ClearPageReserved on a non-Reserved
 * page -- the inverse of a "best effort" registration is best effort.
 */
bool untrack_shared_region(unsigned long addr, unsigned long size)
{
	unsigned int i;

	for (i = 0; i < nr_shared_regions; i++) {
		if (shared_regions[i].addr != addr ||
		    shared_regions[i].size != size)
			continue;
		shared_bitmap_unmark(addr, size);
		tracked_size_unmark(size);
		shared_regions[i] = shared_regions[nr_shared_regions - 1];
		nr_shared_regions--;
		return true;
	}

	for (i = 0; i < nr_shared_regions_overflow; i++) {
		if (shared_regions_overflow[i].addr != addr ||
		    shared_regions_overflow[i].size != size)
			continue;
		shared_bitmap_unmark(addr, size);
		tracked_size_unmark(size);
		shared_regions_overflow[i] =
			shared_regions_overflow[nr_shared_regions_overflow - 1];
		nr_shared_regions_overflow--;
		return true;
	}
	return false;
}

/*
 * Dedicated allocator for shared regions whose start MUST be page
 * aligned.  The general alloc_shared_pool() path under CONFIG_GUARD_
 * SHARED with --guard-shared=pools routes through guard_pages_alloc(),
 * which END-aligns the inner buffer against the trailing guard.  A
 * consumer that later calls mprotect() on the region -- freeze_sibling_
 * childdata over each sibling's childdata -- then hits mprotect's page-
 * boundary precondition on the start address and returns EINVAL.  The
 * silent failure left every sibling's childdata unprotected against
 * wild kernel writes, which was the mechanism behind the self-SIGSEGV
 * cluster in add_object / kcov_collect / addr_in_local_runtime_map.
 *
 * This path pins a page-aligned start unconditionally: the returned
 * mapping starts at an address mmap chose (page-aligned by
 * construction), spans inner_size rounded up to a page multiple, and
 * is registered with shared_regions[] using that same rounded length
 * so downstream mprotect() and range-guard queries see the true VMA
 * footprint.  Guard pages are deliberately not layered on -- losing
 * the trailing-guard trap for this region is the trade for having a
 * working freeze, which is the primary defence for callers that route
 * here.
 *
 * *out_rounded_len is written before return so the freeze site can
 * mprotect exactly the span the mapping covers -- passing raw
 * inner_size to mprotect works too (the kernel rounds up), but keeping
 * the two lengths locked together makes the "same span" contract
 * self-evident and lets range_in_tracked_shared match without
 * arithmetic.
 */
void *alloc_shared_page_aligned(size_t inner_size, size_t *out_rounded_len)
{
	size_t rounded;
	void *ret;

	if (inner_size == 0 || page_size == 0) {
		outputerr("alloc_shared_page_aligned: bad args inner=%zu page_size=%u\n",
			  inner_size, (unsigned int)page_size);
		exit(EXIT_FAILURE);
	}

	/* Fail a size that wraps the round-up: the caller treats the
	 * mapping as inner_size bytes, not the rounded length. */
	if (__builtin_add_overflow(inner_size, (size_t)page_size - 1, &rounded)) {
		outputerr("alloc_shared_page_aligned: inner=%zu wraps the page round-up\n",
			  inner_size);
		exit(EXIT_FAILURE);
	}
	rounded &= (size_t)PAGE_MASK;

	ret = mmap(NULL, rounded, PROT_READ | PROT_WRITE,
		   MAP_ANON | MAP_SHARED, -1, 0);
	if (ret == MAP_FAILED) {
		outputerr("alloc_shared_page_aligned: mmap %zu failure\n",
			  rounded);
		exit(EXIT_FAILURE);
	}

	fill_and_register(ret, rounded, false, "alloc_shared_page_aligned",
			  __builtin_return_address(0));

	if (out_rounded_len != NULL)
		*out_rounded_len = rounded;
	return ret;
}

bool shared_size_mul(size_t a, size_t b, size_t *out)
{
	return !__builtin_mul_overflow(a, b, out);
}

struct unmap_bounds {
	unsigned long keep_addr;
	unsigned long keep_len;
	unsigned long stack_lo;
	unsigned long stack_hi;
};

enum region_verdict {
	REGION_SKIP,
	REGION_UNMAP,
	REGION_INVALID,
};

/*
 * The final page-rounded range of one entry, or why there is none.
 * The registry is scribbleable BSS and an entry can be stale, so
 * the range that would be unmapped -- hugetlb rounding and page
 * rounding in, not the size that was tracked -- is what is proved:
 * user VA, no wrap, at most 16 GiB (a 1 GiB mapping on an
 * 8 GiB huge page, the largest mm/hugepages.c probes, and room
 * past it), an unmap_len that is the size or a hugetlb rounding
 * of it (under that huge page
 * past it, on a page boundary), and no touch of the image, the
 * heap, the current stack or the kept page.  A touch is EINVAL,
 * never a silent skip: a scribbled shm extent reaching the image
 * must refuse the run, not leave shm mapped.  What this cannot
 * tell is a stale VA recycled to an untracked mapping of the
 * child's own; unmapping that here is process-local and no
 * customer object exists yet.  A scribbled holed flag likewise
 * leaves its region, which is the holed residual.
 */
static enum region_verdict region_unmap_range(
		const struct shared_region_entry *r,
		const struct unmap_bounds *bounds,
		unsigned long *start, unsigned long *end)
{
	if (r->size == 0 || r->holed)
		return REGION_SKIP;
	if (r->image) {
		/* The tag, checked against the table: a tag a wild
		 * write set on shm names no segment, and a wrapping
		 * extent would be claimed by the overlap test. */
		if (r->addr < 0x10000UL || r->addr > ULONG_MAX - r->size ||
		    (uint64_t)(r->addr + r->size) > 0x800000000000ULL)
			return REGION_INVALID;
		return range_overlaps_image(r->addr, r->size)
			? REGION_SKIP : REGION_INVALID;
	}
	if (r->unmap_len < r->size ||
	    (uint64_t)(r->unmap_len - r->size) >= (8ULL << 30) ||
	    (r->unmap_len > r->size && (r->unmap_len & (page_size - 1))) ||
	    r->addr > ULONG_MAX - r->unmap_len ||
	    r->addr + r->unmap_len > ULONG_MAX - (page_size - 1))
		return REGION_INVALID;
	/* Guarded regions track an end-aligned inner buffer and
	 * sizes are often unrounded, so unmap the pages. */
	*start = r->addr & PAGE_MASK;
	*end = (r->addr + r->unmap_len + page_size - 1) & PAGE_MASK;
	if (*end <= *start || (uint64_t)(*end - *start) > (16ULL << 30) ||
	    *start < 0x10000UL || (uint64_t)*end > 0x800000000000ULL)
		return REGION_INVALID;
	if (range_overlaps_image(*start, *end - *start) ||
	    range_overlaps_heap_snapshot(*start, *end - *start) ||
	    (*start < bounds->stack_hi && bounds->stack_lo < *end) ||
	    (bounds->keep_len != 0 &&
	     *start < bounds->keep_addr + bounds->keep_len &&
	     bounds->keep_addr < *end))
		return REGION_INVALID;
	return REGION_UNMAP;
}

/*
 * The registry is private BSS, so the grandchild can walk it before
 * and after shm goes, and no copy is needed.  Counts are still
 * clamped: BSS is a wild-write target like any other.  Every range
 * is proved and collected before the first unmap: the heap snapshot
 * is read whole,
 * and a refusal halfway would have unmapped for nothing.  What
 * remains mapped is the image, heap, stacks, vDSO, guard pages,
 * the rest of a holed mapping and every untracked map -- a runtime
 * MAP_SHARED or shmat is routine, not an edge.
 */
int unmap_tracked_shared_regions(unsigned long keep_addr,
				 unsigned long keep_len,
				 unsigned int *unmapped)
{
	unsigned int n = nr_shared_regions;
	unsigned int tail = nr_shared_regions_overflow;
	struct unmap_bounds bounds;
	unsigned long sp = (unsigned long)&bounds;
	unsigned int i;

	*unmapped = 0;
	if (page_size == 0)
		return EINVAL;
	if (n > MAX_SHARED_ALLOCS)
		n = MAX_SHARED_ALLOCS;
	if (tail > SHARED_REGIONS_OVERFLOW_TAIL)
		tail = SHARED_REGIONS_OVERFLOW_TAIL;
	/* The current stack band: the frames a customer will use
	 * below this one, argv and env above it.  The mmap base
	 * leaves the stack rlimit's gap below the stack, so no
	 * legitimate tracked region is this close. */
	bounds.keep_addr = keep_addr;
	bounds.keep_len = keep_len;
	bounds.stack_lo = (sp - (512UL << 10)) & PAGE_MASK;
	bounds.stack_hi = (sp + (256UL << 10) + page_size - 1) & PAGE_MASK;

	{
		/* BSS, not a stack array of the registry's whole
		 * capacity, and private to the fork. */
		static struct {
			unsigned long start;
			unsigned long end;
		} ranges[MAX_SHARED_ALLOCS + SHARED_REGIONS_OVERFLOW_TAIL];
		unsigned int nr = 0;

		for (i = 0; i < n + tail; i++) {
			const struct shared_region_entry *r = i < n
				? &shared_regions[i]
				: &shared_regions_overflow[i - n];
			unsigned long start, end;
			enum region_verdict verdict =
				region_unmap_range(r, &bounds, &start, &end);

			if (verdict == REGION_INVALID)
				return EINVAL;
			if (verdict == REGION_UNMAP) {
				ranges[nr].start = start;
				ranges[nr++].end = end;
			}
		}
		for (i = 0; i < nr; i++) {
			/* A stale or already-unmapped range succeeds;
			 * a sealed one fails, and containment that
			 * cannot prove itself is a setup failure,
			 * never permission to run. */
			if (munmap((void *)ranges[i].start,
				   ranges[i].end - ranges[i].start) != 0)
				return errno;
			(*unmapped)++;
		}
	}
	return 0;
}
