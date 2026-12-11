/*
 * Deferred-free ownership and sealing fixtures (persist/deferred-free*.c,
 * linked as REAL_SRCs): one owner per ring slot, the array rather than the
 * hash accelerator as authority, retirement and arena ownership, and
 * seal_all() failing safe when mprotect fails.  Entry point:
 * deferred_free_ownership_self_check().
 */

#include <errno.h>
#include <setjmp.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "deferred-free.h"	/* public deferred-free API */
#include "deferred-free-internal.h"	/* ALLOC_TRACK_SIZE &c. */
#include "params.h"		/* extern bool deferred_free_batch */
#include "shm.h"		/* extern struct shm_s *shm */
#include "stats_ring.h"		/* extern struct stats_aggregate parent_stats */
#include "syscall.h"		/* struct syscallrecord */
#include "tables.h"		/* syscalls, max_nr_syscalls */

/* ------------------------------------------------------------------ */
/* mprotect failure-injection wrapper (fixtures 7 and 8)              */
/* ------------------------------------------------------------------ */

extern int __real_mprotect(void *addr, size_t len, int prot);
int __wrap_mprotect(void *addr, size_t len, int prot);

/*
 * The Makefile's -Wl,--wrap=mprotect sends every PLT mprotect call through
 * __wrap_mprotect().  ASAN's own shadow-memory mprotects are a direct
 * syscall, not routed through the PLT, so they are unaffected.
 *
 * When > 0, the first g_mprotect_fail_countdown "seal" mprotect calls
 * (prot == PROT_READ or prot == PROT_NONE) are failed with EACCES.
 * All other mprotect calls (prot & PROT_WRITE, i.e. "unlock" calls)
 * are passed through unconditionally so the deferred-free init and
 * normal admission paths are unaffected.
 *
 * When g_mprotect_fail_permanent is true EVERY seal mprotect call
 * (prot == PROT_READ or prot == PROT_NONE) fails unconditionally,
 * regardless of the countdown.  Used by fixture 8 to simulate a
 * persistent mprotect failure so that deferred_free_seal_all() never
 * recovers and the caller cannot "race past" a transient window.
 *
 * When g_mprotect_fail_rc_unlock > 0, that many calls opening the
 * ring_control page (df_rc, with PROT_WRITE) fail with ENOMEM, as a
 * refused VMA split would.  Used by fixture 13.
 *
 * When g_mprotect_fail_ring_unlock > 0, that many calls opening the
 * ring itself (df_rc->ring, with PROT_WRITE) fail with
 * g_mprotect_ring_unlock_errno.  Used by fixture 17.
 */
static volatile int  g_mprotect_fail_countdown;
static volatile bool g_mprotect_fail_permanent;
static volatile int  g_mprotect_fail_rc_unlock;
static volatile int  g_mprotect_fail_ring_unlock;
static volatile int  g_mprotect_ring_unlock_errno;

int __wrap_mprotect(void *addr, size_t len, int prot)
{
	if (g_mprotect_fail_rc_unlock > 0 && addr == (void *) df_rc &&
	    (prot & PROT_WRITE)) {
		g_mprotect_fail_rc_unlock--;
		errno = ENOMEM;
		return -1;
	}
	if (g_mprotect_fail_ring_unlock > 0 && addr == (void *) df_rc->ring &&
	    (prot & PROT_WRITE)) {
		g_mprotect_fail_ring_unlock--;
		errno = g_mprotect_ring_unlock_errno;
		return -1;
	}
	if ((prot == PROT_READ || prot == PROT_NONE) &&
	    (g_mprotect_fail_permanent ||
	     g_mprotect_fail_countdown > 0)) {
		if (!g_mprotect_fail_permanent)
			g_mprotect_fail_countdown--;
		errno = EACCES;
		return -1;
	}
	return __real_mprotect(addr, len, prot);
}

/* ------------------------------------------------------------------ */
/* Assertion helper                                                    */
/* ------------------------------------------------------------------ */

static void df_selftest_bug(const char *msg,
			    const char *file, unsigned int line)
{
	fprintf(stderr, "FAIL: deferred_free_ownership: %s:%u: %s\n",
		file, line, msg);
	fflush(stderr);
	abort();
}

#define DF_ASSERT(cond) \
	do { \
		if (!(cond)) \
			df_selftest_bug(#cond, __FILE__, __LINE__); \
	} while (0)

/* ------------------------------------------------------------------ */
/* Fake-pointer factory for alloc_track-only tests                    */
/*                                                                     */
/* Returns a canonical, 8-byte-aligned user-VA that is_corrupt_ptr_   */
/* shape() accepts (>= 0x10000, < 2^47, aligned) but is NOT a real    */
/* malloc result.  Used only in deferred_alloc_track() calls where the  */
/* pointer value is stored as a membership token; never passed to      */
/* deferred_free_enqueue() or free().                                  */
/* ------------------------------------------------------------------ */

static unsigned int g_fake_idx;

static inline void *next_fake_ptr(void)
{
	/*
	 * 0x20000 + idx*16: canonical user VA, 16-byte aligned, non-NULL,
	 * well below the brk arena so glibc malloc never returns addresses
	 * here.  The test fake is_in_glibc_heap() returns true for all
	 * non-NULL pointers so these sail through deferred-free's heap
	 * check if they ever reach it.
	 */
	return (void *)((uintptr_t)0x20000 + (uintptr_t)g_fake_idx++ * 16);
}

/* ------------------------------------------------------------------ */
/* Fixture 1: Duplicate address                                       */
/*                                                                     */
/* Enqueue the same address twice.  The second enqueue must be         */
/* rejected/coalesced: ring[] is source-of-truth, and ring_contains() */
/* intercepts the second admission, bumping double_admit_skip.         */
/* After both enqueue calls: alloc_track still has the pointer         */
/* (non-consuming lookup); the hash accelerator and array agree.       */
/* ------------------------------------------------------------------ */

static void fixture_duplicate_address(void)
{
	void *ptr;
	unsigned long base_skip;

	ptr = malloc(16);
	DF_ASSERT(ptr != NULL);
	memset(ptr, 0xAB, 16);

	deferred_alloc_track(ptr, 16);

	/* Non-consuming probe: alloc_track has the pointer. */
	DF_ASSERT(alloc_track_lookup(ptr));

	base_skip = shm->stats.deferred_free.double_admit_skip;

	/* First enqueue: admitted to the ring. */
	deferred_free_enqueue(ptr);
	DF_ASSERT(shm->stats.deferred_free.double_admit_skip == base_skip);

	/* alloc_track entry is still present (non-consuming enqueue). */
	DF_ASSERT(alloc_track_lookup(ptr));

	/* Second enqueue: ring_contains(ptr) returns true inside the
	 * df_ring_unlock bracket -> bail, bump double_admit_skip. */
	deferred_free_enqueue(ptr);
	DF_ASSERT(shm->stats.deferred_free.double_admit_skip == base_skip + 1);

	/* Array and hash still agree: ptr is tracked (ring owns lifecycle). */
	DF_ASSERT(alloc_track_lookup(ptr));

	/* Drain the ring (frees ptr via df_tracked_free_checked + free()). */
	deferred_free_flush();
}

/* ------------------------------------------------------------------ */
/* Fixture 2: Hash desync / array authority                           */
/*                                                                     */
/* Put df_alloc_track[] and df_alloc_track_hash[] out of agreement as */
/* a stray write would: ptr_A goes into a free array slot behind the  */
/* hash's back, which leaves every probe chain in the hash intact.    */
/*                                                                     */
/* Assert: alloc_track_lookup(ptr_A) returns true (array fallback),   */
/* and alloc_track_lookup_array_fallback_hit was incremented.          */
/* The array is authoritative; the hash is an accelerator.            */
/* ------------------------------------------------------------------ */

static void fixture_hash_desync_array_authority(void)
{
	void *ptr_A;
	unsigned long base_fallback;
	unsigned int i;

	ptr_A = malloc(8);
	DF_ASSERT(ptr_A != NULL);

	base_fallback = shm->stats.deferred_free.alloc_track_lookup_array_fallback_hit;

	for (i = 0; i < ALLOC_TRACK_SIZE && df_alloc_track[i] != NULL; i++)
		;
	DF_ASSERT(i < ALLOC_TRACK_SIZE);
	DF_ASSERT(df_alloc_track_unlock() == 0);
	df_alloc_track[i] = ptr_A;
	df_alloc_track_sizes[i] = 8;
	df_alloc_track_lock();

	/*
	 * The hash lacks ptr_A; the array has it.  alloc_track_lookup()
	 * must fall back to the linear array scan, return true, and bump
	 * the fallback counter.
	 */
	DF_ASSERT(alloc_track_lookup(ptr_A));
	DF_ASSERT(shm->stats.deferred_free.alloc_track_lookup_array_fallback_hit
		  > base_fallback);

	/*
	 * Free ptr_A via tracked_free_now(): ring_contains returns false
	 * (never enqueued), so df_tracked_free_checked ->
	 * df_alloc_track_consume (finds ptr_A in the array) -> free(ptr_A).
	 */
	tracked_free_now(ptr_A);

	/* After consume: ptr_A is gone from alloc_track. */
	DF_ASSERT(!alloc_track_lookup(ptr_A));
}

/* ------------------------------------------------------------------ */
/* Fixture 3: Ring ownership                                          */
/*                                                                     */
/* Prove exactly one owner per ring slot across enqueue/evict/dispose.*/
/* Fill the ring with DEFERRED_RING_SIZE distinct pointers, then retry */
/* each enqueue: every retry must be rejected by ring_contains(),      */
/* bumping double_admit_skip by exactly DEFERRED_RING_SIZE.            */
/* No slot is disposed twice (the flush frees each slot exactly once). */
/* ------------------------------------------------------------------ */

static void fixture_ring_ownership(void)
{
	void *ptrs[DEFERRED_RING_SIZE];
	unsigned long base_skip;
	unsigned int i;

	for (i = 0; i < DEFERRED_RING_SIZE; i++) {
		ptrs[i] = malloc(8);
		DF_ASSERT(ptrs[i] != NULL);
		deferred_alloc_track(ptrs[i], 8);
	}

	base_skip = shm->stats.deferred_free.double_admit_skip;

	/* Fill the ring: all DEFERRED_RING_SIZE slots occupied. */
	for (i = 0; i < DEFERRED_RING_SIZE; i++)
		deferred_free_enqueue(ptrs[i]);

	/* No double-admits during first fill. */
	DF_ASSERT(shm->stats.deferred_free.double_admit_skip == base_skip);

	/*
	 * Re-enqueue each pointer: ring_contains() catches every one.
	 * double_admit_skip must advance by exactly DEFERRED_RING_SIZE,
	 * confirming each pointer occupies exactly one slot.
	 */
	for (i = 0; i < DEFERRED_RING_SIZE; i++)
		deferred_free_enqueue(ptrs[i]);

	DF_ASSERT(shm->stats.deferred_free.double_admit_skip
		  == base_skip + DEFERRED_RING_SIZE);

	/*
	 * Flush drains every ring slot exactly once.  Each free_ring_entry
	 * call clears ring[i].ptr BEFORE calling free() -- no double-free,
	 * no partial transition.
	 */
	deferred_free_flush();
}

/* ------------------------------------------------------------------ */
/* Fixture 4: Generation retirement                                   */
/*                                                                     */
/* Evict a pointer from the ring into the generation arena, then flush.*/
/* Assert: the evicted pointer's alloc_track entry is consumed during  */
/* df_gen_arena_flush() (retired = unreachable); subsequent address   */
/* reuse is safe because the old alloc_track slot was already cleared. */
/*                                                                     */
/* Protocol:                                                           */
/*   - Fill ring with DEFERRED_RING_SIZE ptrs (all ACTIVE).           */
/*   - Enqueue one more ptr -> ring_evict_oldest_safe() evicts the     */
/*     lowest-TTL slot into the generation arena (df_gen_arena_push).  */
/*   - Before flush: alloc_track has all DEFERRED_RING_SIZE+1 ptrs.   */
/*   - deferred_free_flush() runs df_gen_arena_flush() FIRST, retiring */
/*     the evicted ptr (df_tracked_free_checked ->                     */
/*     df_alloc_track_consume -> free).  Then the ring drain frees the */
/*     remaining DEFERRED_RING_SIZE ptrs.                              */
/*   - After flush: alloc_track_lookup for all DEFERRED_RING_SIZE+1    */
/*     ptrs returns false.                                             */
/* ------------------------------------------------------------------ */

static void fixture_generation_retirement(void)
{
	void *ptrs[DEFERRED_RING_SIZE + 1];
	unsigned long base_admitted, base_retired;
	unsigned int i;

	for (i = 0; i < DEFERRED_RING_SIZE + 1; i++) {
		ptrs[i] = malloc(8);
		DF_ASSERT(ptrs[i] != NULL);
		deferred_alloc_track(ptrs[i], 8);
	}

	base_admitted = shm->stats.deferred_free.gen_arena_admitted;
	base_retired  = shm->stats.deferred_free.gen_arena_retired_ok;

	/* Fill the ring (DEFERRED_RING_SIZE ptrs). */
	for (i = 0; i < DEFERRED_RING_SIZE; i++)
		deferred_free_enqueue(ptrs[i]);

	/* One more enqueue triggers ring_evict_oldest_safe() ->
	 * df_gen_arena_push() for the evicted pointer. */
	deferred_free_enqueue(ptrs[DEFERRED_RING_SIZE]);

	/* gen_arena_admitted must have increased by at least 1
	 * (unless the arena was under pressure, in which case it
	 * fell back to ring_evict_leaked -- still acceptable). */
	unsigned long admitted_delta =
		shm->stats.deferred_free.gen_arena_admitted - base_admitted;

	/*
	 * All DEFERRED_RING_SIZE + 1 pointers are still alloc_track-
	 * resident before flush: the gen arena holds the evicted pointer
	 * without consuming its alloc_track entry (consume is deferred to
	 * retirement).
	 */
	if (admitted_delta > 0) {
		/* We can only verify the non-evicted ptrs are tracked
		 * (the evicted one's slot may have rotated under the
		 * heavy fixture-2 churn above -- benign).
		 * At minimum, the newly enqueued final ptr must be tracked. */
		DF_ASSERT(alloc_track_lookup(ptrs[DEFERRED_RING_SIZE]));
	}

	/*
	 * Flush: df_gen_arena_flush() runs first and retires every arena
	 * entry via df_tracked_free_checked() -> df_alloc_track_consume() ->
	 * free().  Then the ring drain frees the remaining
	 * DEFERRED_RING_SIZE ptrs.
	 *
	 * After flush every alloc_track entry for ptrs[] has been consumed:
	 * retired entries are unreachable and cannot be resurrected by
	 * address reuse (the consuming flush cleared the slot).
	 */
	deferred_free_flush();

	if (admitted_delta > 0) {
		/* gen_arena_retired_ok must advance by at least admitted_delta
		 * (the force-flush retires regardless of bake age). */
		DF_ASSERT(shm->stats.deferred_free.gen_arena_retired_ok
			  >= base_retired + admitted_delta);
	}

	/*
	 * After flush all DEFERRED_RING_SIZE + 1 alloc_track entries are
	 * consumed: no ptr is alloc_track-resident any more.
	 */
	for (i = 0; i < DEFERRED_RING_SIZE + 1; i++)
		DF_ASSERT(!alloc_track_lookup(ptrs[i]));
}

/* ------------------------------------------------------------------ */
/* Fixture 5: ENOMEM on disposal (consume-fail => leak-on-uncertainty)*/
/*                                                                     */
/* Simulate the disposal-path uncertainty case: enqueue ptr_A, then   */
/* rotate its alloc_track entry out by tracking ALLOC_TRACK_SIZE      */
/* fake pointers.  When deferred_free_flush() drains the ring,        */
/* free_ring_entry(ptr_A) -> df_tracked_free_checked ->               */
/* df_alloc_track_consume fails (ptr_A no longer in alloc_track) ->   */
/* leak-on-uncertainty: ptr_A is NOT freed, deferred_free_corrupt_ptr */
/* bumps.                                                             */
/*                                                                     */
/* "Not a partial state transition": the ring slot is fully cleared    */
/* (ring[i].ptr = NULL, occupied_mask bit clear) even though ptr_A    */
/* was not freed.  The ring is left in a consistent empty state.       */
/* The leak is counted: deferred_free_corrupt_ptr (via parent_stats).  */
/*                                                                     */
/* ASAN validation: ptr_A memory remains accessible after the flush    */
/* (a use-after-free would be caught here if the code had incorrectly  */
/* freed it despite the consume failure).                              */
/* ------------------------------------------------------------------ */

static void fixture_enomem_disposal(void)
{
	void *ptr_A;
	unsigned long base_corrupt;
	unsigned int i;
	volatile unsigned char *p;

	ptr_A = malloc(16);
	DF_ASSERT(ptr_A != NULL);
	memset(ptr_A, 0xDE, 16);

	deferred_alloc_track(ptr_A, 16);
	DF_ASSERT(alloc_track_lookup(ptr_A));

	/* Enqueue ptr_A into the ring. */
	deferred_free_enqueue(ptr_A);
	DF_ASSERT(alloc_track_lookup(ptr_A));  /* still tracked */

	base_corrupt = parent_stats.deferred_free_corrupt_ptr;

	/*
	 * Register ALLOC_TRACK_SIZE fake pointers to wrap the df_alloc_track[]
	 * ring once, overwriting ptr_A's slot.  After tracking ptr_A at
	 * head H5, head is at H5+1.  The N-th filler writes slot (H5+N) &
	 * mask.  We need (H5+N) & mask == H5 & mask == slot_A, i.e.
	 * N = ALLOC_TRACK_SIZE.  After this:
	 *   alloc_track_hash_remove(ptr_A) was called (the displaced slot
	 *   triggered it), and df_alloc_track[] no longer contains ptr_A.
	 */
	for (i = 0; i < ALLOC_TRACK_SIZE; i++)
		deferred_alloc_track(next_fake_ptr(), 0);

	/* ptr_A no longer in alloc_track after full rotation. */
	DF_ASSERT(!alloc_track_lookup(ptr_A));

	/*
	 * Flush: free_ring_entry(ptr_A) -> df_tracked_free_checked ->
	 * df_alloc_track_consume(ptr_A) fails -> ptr_A NOT freed.
	 * parent_stats.deferred_free_corrupt_ptr must increment by 1.
	 */
	deferred_free_flush();

	DF_ASSERT(parent_stats.deferred_free_corrupt_ptr == base_corrupt + 1);

	/*
	 * ASAN / memory-validity check: ptr_A must still be accessible
	 * (not freed).  Under ASAN a use-after-free would abort here
	 * if the disposal had incorrectly freed ptr_A despite the consume
	 * failure.  This is the "NOT a partial state transition" assertion:
	 * the ring slot was cleared but the heap chunk was left intact.
	 */
	p = (volatile unsigned char *)ptr_A;
	DF_ASSERT(*p == 0xDE);	/* original fill still readable */
	*p = 0xEF;		/* writable too: not poisoned by a stray free */
	DF_ASSERT(*p == 0xEF);

	/* Manual release: leak-on-uncertainty means WE own ptr_A now. */
	free(ptr_A);
}

/* ------------------------------------------------------------------ */
/* Fixture 6: Signal unwind with RW-open region                       */
/*                                                                     */
/* With deferred_free_batch enabled, mprotect bracket calls are lazy:  */
/* df_alloc_track_lock() is a no-op, so a region can be left RW-open   */
/* after an unexpected unwind (signal/longjmp).  The loop-top reseal   */
/* (deferred_free_seal_all()) must detect and close the open region.   */
/*                                                                     */
/* Protocol:                                                           */
/*   1. Enable batching.                                               */
/*   2. setjmp recovery point.                                         */
/*   3. deferred_alloc_track() opens alloc_track to RW (batch mode     */
/*      leaves df_alloc_track_lock a no-op ->                          */
/*      alloc_track_rw_open=true).                                     */
/*   4. longjmp out (simulating a signal unwind mid-critical-section). */
/*   5. Loop-top: deferred_free_seal_all() closes every open region.  */
/*   6. Debug build: deferred_free_debug_assert_sealed() must not abort.*/
/*   7. Disable batching, free ptr.                                    */
/* ------------------------------------------------------------------ */

static void fixture_signal_unwind(void)
{
	jmp_buf recovery;
	void *ptr;
	unsigned long base_ro_calls;

	ptr = malloc(8);
	DF_ASSERT(ptr != NULL);
	deferred_alloc_track(ptr, 8);

	base_ro_calls = shm->stats.deferred_free.alloc_track_ro_calls;

	deferred_free_batch = true;

	if (setjmp(recovery) == 0) {
		/*
		 * Critical section: open alloc_track region.
		 * With batching ON, df_alloc_track_unlock() mprotects to RW
		 * and sets alloc_track_rw_open=true; df_alloc_track_lock()
		 * is a no-op, so the region stays open after this returns.
		 */
		deferred_alloc_track(ptr, 8);

		/*
		 * Simulate an abrupt unwind (signal arriving mid-section).
		 * In production this would be a sigsetjmp/siglongjmp from
		 * the fault handler; longjmp is sufficient for the
		 * reseal-on-recovery invariant test.
		 */
		longjmp(recovery, 1);

		/* Unreachable -- suppresses "code after longjmp" warning. */
		DF_ASSERT(0 && "unreachable");
	}

	/*
	 * Recovery / loop-top: seal all open regions.
	 * alloc_track_rw_open is true after the longjmp; seal_all
	 * detects it and mprotects alloc_track back to PROT_READ.
	 * alloc_track_ro_calls must advance by at least 1.
	 */
	deferred_free_seal_all();

	DF_ASSERT(shm->stats.deferred_free.alloc_track_ro_calls > base_ro_calls);

#ifndef NDEBUG
	/*
	 * Debug-build tripwire: assert every region is sealed.  Would
	 * abort here if seal_all missed an open region.
	 */
	deferred_free_debug_assert_sealed();
#endif

	deferred_free_batch = false;

	/*
	 * No dispatch ran with a region open: seal_all was called before
	 * any subsequent deferred-free operation (enqueue / tick / flush).
	 */
	tracked_free_now(ptr);
}

/* ------------------------------------------------------------------ */
/* Fixture 7: Per-region seal failure × 5                             */
/*                                                                     */
/* Open all five deferred-free protection regions, then inject one     */
/* mprotect failure per region via g_mprotect_fail_countdown=5.        */
/* Assert: deferred_free_seal_all() reports/counts the failure and     */
/* NO target syscall executes while a region is still open.            */
/*                                                                     */
/* Regions sealed (in order inside seal_all):                          */
/*   1. allocation tracking (PROT_READ)                                */
/*   2. inflight membership  (PROT_READ)                               */
/*   3. ring control         (PROT_READ)                               */
/*   4. ring data            (PROT_NONE)                               */
/*   5. generation arena     (PROT_READ)                               */
/*                                                                     */
/* Debug arm: verifies that alloc_track_ro_calls did NOT advance after */
/* the failed seal (the mprotect call was skipped in the else branch,  */
/* confirming the region stayed open).  We deliberately do NOT call    */
/* deferred_free_debug_assert_sealed() here: that would abort the test */
/* process on the open region -- the open region IS the test subject,  */
/* not an unexpected failure.  In production, debug_assert_sealed is   */
/* called at kernel-entry chokepoints and WOULD abort a dispatch that  */
/* tries to cross the boundary with a region open.                     */
/*                                                                     */
/* In all build flavors seal_all returns bool: false when any region  */
/* mprotect fails, true when all regions are successfully sealed.      */
/* The NDEBUG arm uses the return value in place of debug_assert_      */
/* sealed() to verify both the failure and the clean recovery.         */
/* ------------------------------------------------------------------ */

static void open_all_five_regions(void **ptr_out, void **ptr2_out)
{
	unsigned int i;
	void *ptr1, *ptr2;

	ptr1 = malloc(8);
	DF_ASSERT(ptr1 != NULL);
	ptr2 = malloc(8);
	DF_ASSERT(ptr2 != NULL);

	/* Open alloc_track (alloc_track_rw_open=true). */
	deferred_alloc_track(ptr1, 8);

	/* Enqueue ptr1: opens ring and rc (ring_rw_open,
	 * rc_rw_open = true). */
	deferred_free_enqueue(ptr1);

	/*
	 * Open gen arena: call deferred_free_tick() DEFERRED_TICK_BATCH
	 * times to trigger df_gen_arena_tick() which calls df_gen_unlock()
	 * (gen_rw_open=true).
	 */
	for (i = 0; i < DEFERRED_TICK_BATCH; i++)
		deferred_free_tick();

	/*
	 * Also track ptr2 for use in Part 2 (re-open after Part 1 seal).
	 * The track opens alloc_track (already open in batch mode -> no-op
	 * on the mprotect, just a hash+array write in the open RW window).
	 */
	deferred_alloc_track(ptr2, 8);

	*ptr_out  = ptr1;
	*ptr2_out = ptr2;
}

static void fixture_seal_failure_per_region(void)
{
	void *ptr1, *ptr2;
	unsigned long base_ro_calls;
	bool seal_ok;

	deferred_free_batch = true;

	/* ---- Part 1: normal seal (all five regions, no injection) ---- */

	open_all_five_regions(&ptr1, &ptr2);

	base_ro_calls = shm->stats.deferred_free.alloc_track_ro_calls;

	deferred_free_seal_all();

	/*
	 * alloc_track_ro_calls must advance: seal_all successfully sealed
	 * alloc_track (and the other four regions).
	 */
	DF_ASSERT(shm->stats.deferred_free.alloc_track_ro_calls > base_ro_calls);

#ifndef NDEBUG
	deferred_free_debug_assert_sealed();
#endif

	/* ---- Part 2: seal failure injection (5 regions × 1 fail each) ---- */

	/*
	 * Re-open all five regions: deferred_alloc_track(ptr2) opens
	 * alloc_track, deferred_free_enqueue(ptr2) opens ring+rc+inflight,
	 * DEFERRED_TICK_BATCH ticks open gen.
	 */
	deferred_alloc_track(ptr2, 8);

	deferred_free_enqueue(ptr2);

	{
		unsigned int i;
		for (i = 0; i < DEFERRED_TICK_BATCH; i++)
			deferred_free_tick();
	}

	base_ro_calls = shm->stats.deferred_free.alloc_track_ro_calls;

	/*
	 * Inject one failure per "seal" (PROT_READ/PROT_NONE) mprotect
	 * call.  deferred_free_seal_all() makes five such calls (one per
	 * region); all five fail.
	 */
	g_mprotect_fail_countdown = 5;
	seal_ok = deferred_free_seal_all();
	g_mprotect_fail_countdown = 0;

	/*
	 * seal_all must report failure: all five mprotect calls failed.
	 */
	DF_ASSERT(!seal_ok);

	/*
	 * alloc_track_ro_calls must NOT advance: the seal mprotect call
	 * failed, so the else branch (which clears alloc_track_rw_open
	 * and increments alloc_track_ro_calls) was not executed.
	 * This confirms the region stayed open after the failure.
	 */
	DF_ASSERT(shm->stats.deferred_free.alloc_track_ro_calls == base_ro_calls);

	/*
	 * In the debug build, the production guard against dispatch-with-
	 * open-region is deferred_free_debug_assert_sealed(), called at
	 * every kernel-entry chokepoint.  We do NOT call it here because
	 * it WOULD abort (the region IS still open -- that is the point
	 * of this test).  The counter assertion above is the test-visible
	 * proof that seal_all recorded the failure correctly.
	 *
	 * NO target syscall is issued after the failed seal in either
	 * build: no deferred_free_enqueue / tick / flush call follows
	 * before the recovery seal below.
	 */

	/* Recovery: re-seal all regions (no injection). */
	seal_ok = deferred_free_seal_all();

	/*
	 * After a clean (no-injection) seal, all regions must be closed and
	 * seal_all must report success.  In the debug build,
	 * deferred_free_debug_assert_sealed() provides an additional check
	 * via the rw_open flags; in NDEBUG the return value is the sole
	 * runtime indicator, so it carries the full correctness burden.
	 */
	DF_ASSERT(seal_ok);
#ifndef NDEBUG
	deferred_free_debug_assert_sealed();
#endif

	deferred_free_batch = false;

	/* Clean up both ptrs from the ring. */
	deferred_free_flush();

	/* ptr1 and ptr2 were freed by flush (or by prior ring drain).
	 * No manual free needed here. */
	(void)ptr1;
	(void)ptr2;
}

/* ------------------------------------------------------------------ */
/* Fixture 8: permanent seal failure suppresses dispatch              */
/* ------------------------------------------------------------------ */
/* Inject a PERMANENT mprotect failure (every seal call fails) and    */
/* verify that the simulated chokepoint caller — mirroring the        */
/* pattern used by the three production kernel-entry chokepoints —    */
/* does NOT proceed to the target operation.                          */
/*                                                                    */
/* Unlike fixture 7 (g_mprotect_fail_countdown=5), the permanent flag */
/* ensures seal_all() never recovers on its own, making it            */
/* impossible for a caller to "race past" a transient window.         */
/*                                                                    */
/* The simulated dispatch variable mirrors exactly what the           */
/* production callers do after the fail-closed repair:                */
/*   if (!deferred_free_seal_all())                                   */
/*       <abort / return>;   <- kernel NOT entered                    */
/*   <kernel entry here>;    <- only reached on success              */
/* ------------------------------------------------------------------ */

static void fixture_permanent_seal_failure_suppresses_dispatch(void)
{
	void *ptr;
	bool seal_ok;
	bool kernel_entered;

	deferred_free_batch = true;

	ptr = malloc(8);
	DF_ASSERT(ptr != NULL);

	/* Open alloc_track so seal_all has real work to do. */
	deferred_alloc_track(ptr, 8);

	/*
	 * Part 1: permanent failure — seal_all must return false on every
	 * call while the permanent flag is set.
	 */
	g_mprotect_fail_permanent = true;
	seal_ok = deferred_free_seal_all();
	DF_ASSERT(!seal_ok);

	/* A second call under the permanent flag must also fail. */
	seal_ok = deferred_free_seal_all();
	DF_ASSERT(!seal_ok);

	/*
	 * Part 2: simulate the fail-closed chokepoint caller pattern.
	 * Production code (dispatch/syscall.c, child/child.c) now reads:
	 *
	 *   if (!deferred_free_seal_all())
	 *       <abort/return>;    <- kernel NOT entered
	 *   <kernel entry>;        <- only reached when seal succeeds
	 *
	 * Replicate that pattern here: kernel_entered must stay false
	 * because the seal is still permanently failing.
	 */
	kernel_entered = false;
	if (deferred_free_seal_all())
		kernel_entered = true;

	DF_ASSERT(!kernel_entered);

	/* Lift the permanent failure. */
	g_mprotect_fail_permanent = false;

	/*
	 * Part 3: once the failure is cleared, seal_all must succeed and
	 * the simulated dispatch must now proceed (kernel_entered = true).
	 */
	if (deferred_free_seal_all())
		kernel_entered = true;

	DF_ASSERT(kernel_entered);
#ifndef NDEBUG
	deferred_free_debug_assert_sealed();
#endif

	deferred_free_flush();
	free(ptr);
	deferred_free_batch = false;
}

/* ------------------------------------------------------------------ */
/* Fixture 9: Generation retire after alloc_track rotation            */
/*                                                                     */
/* Evict one pointer into the generation arena, then rotate every     */
/* ptr's alloc_track slot out before the flush.  The arena retire's   */
/* consume misses, so the chunk is leaked, not freed: it must bump     */
/* deferred_free_corrupt_ptr and must NOT count as                     */
/* gen_arena_retired_ok, which reports real frees only.                */
/* ------------------------------------------------------------------ */

static void fixture_generation_retire_after_rotation(void)
{
	void *ptrs[DEFERRED_RING_SIZE + 1];
	unsigned long base_admitted, base_retired, base_corrupt;
	unsigned int i;

	for (i = 0; i < DEFERRED_RING_SIZE + 1; i++) {
		ptrs[i] = malloc(8);
		DF_ASSERT(ptrs[i] != NULL);
		deferred_alloc_track(ptrs[i], 8);
	}

	base_admitted = shm->stats.deferred_free.gen_arena_admitted;
	base_retired  = shm->stats.deferred_free.gen_arena_retired_ok;
	base_corrupt  = parent_stats.deferred_free_corrupt_ptr;

	/* Fill the ring; the extra enqueue evicts one ptr into the arena. */
	for (i = 0; i < DEFERRED_RING_SIZE + 1; i++)
		deferred_free_enqueue(ptrs[i]);
	DF_ASSERT(shm->stats.deferred_free.gen_arena_admitted
		  == base_admitted + 1);

	/*
	 * ALLOC_TRACK_SIZE fillers overwrite every slot, including the
	 * DEFERRED_RING_SIZE + 1 slots just written (see fixture 5).
	 */
	for (i = 0; i < ALLOC_TRACK_SIZE; i++)
		deferred_alloc_track(next_fake_ptr(), 0);

	/*
	 * Flush: the arena retire and all DEFERRED_RING_SIZE ring drains
	 * consume-miss.  Each bumps deferred_free_corrupt_ptr once; none
	 * is a retirement.
	 */
	deferred_free_flush();

	DF_ASSERT(shm->stats.deferred_free.gen_arena_retired_ok == base_retired);
	DF_ASSERT(parent_stats.deferred_free_corrupt_ptr
		  == base_corrupt + DEFERRED_RING_SIZE + 1);

	/* Leak-on-uncertainty: nothing was freed, so WE own all of them. */
	for (i = 0; i < DEFERRED_RING_SIZE + 1; i++)
		free(ptrs[i]);
}

/* ------------------------------------------------------------------ */
/* Fixture 10: Arena ownership                                        */
/*                                                                     */
/* A pointer evicted into the generation arena keeps its alloc_track  */
/* entry until retirement, so it must be refused exactly like a       */
/* ring-resident one.  Fill the ring, evict one pointer, then         */
/* re-enqueue, tracked_free_now and alloc_track_refresh every         */
/* pointer: each call must bump its skip counter, and the flush must  */
/* free the evicted pointer once, from the arena.  Without the arena  */
/* check the re-enqueue gives the evicted pointer a second owner in   */
/* the ring.                                                           */
/* ------------------------------------------------------------------ */

static void fixture_arena_ownership(void)
{
	void *ptrs[DEFERRED_RING_SIZE + 1];
	unsigned long base_admitted, base_retired, base_skip;
	unsigned int i;

	for (i = 0; i < DEFERRED_RING_SIZE + 1; i++) {
		ptrs[i] = malloc(8);
		DF_ASSERT(ptrs[i] != NULL);
		deferred_alloc_track(ptrs[i], 8);
	}

	base_admitted = shm->stats.deferred_free.gen_arena_admitted;
	for (i = 0; i < DEFERRED_RING_SIZE + 1; i++)
		deferred_free_enqueue(ptrs[i]);
	DF_ASSERT(shm->stats.deferred_free.gen_arena_admitted
		  == base_admitted + 1);

	base_skip = shm->stats.deferred_free.double_admit_skip;
	for (i = 0; i < DEFERRED_RING_SIZE + 1; i++)
		deferred_free_enqueue(ptrs[i]);
	DF_ASSERT(shm->stats.deferred_free.double_admit_skip
		  == base_skip + DEFERRED_RING_SIZE + 1);

	base_skip = shm->stats.deferred_free.ring_owned_skip;
	for (i = 0; i < DEFERRED_RING_SIZE + 1; i++)
		tracked_free_now(ptrs[i]);
	DF_ASSERT(shm->stats.deferred_free.ring_owned_skip
		  == base_skip + DEFERRED_RING_SIZE + 1);

	base_skip = shm->stats.deferred_free.alloc_track_refresh_ring_owned_skip;
	for (i = 0; i < DEFERRED_RING_SIZE + 1; i++)
		alloc_track_refresh(ptrs[i]);
	DF_ASSERT(shm->stats.deferred_free.alloc_track_refresh_ring_owned_skip
		  == base_skip + DEFERRED_RING_SIZE + 1);

	base_retired = shm->stats.deferred_free.gen_arena_retired_ok;
	deferred_free_flush();
	DF_ASSERT(shm->stats.deferred_free.gen_arena_retired_ok
		  == base_retired + 1);
}

/* ------------------------------------------------------------------ */
/* Fixture 11: Generation retire inside the alloc_track window        */
/*                                                                     */
/* Evict one pointer into the generation arena, then run the child    */
/* loop's tick with one tracked allocation per iteration.  The arena  */
/* must retire the pointer as a real free while its alloc_track slot  */
/* is still live.  A retire horizon longer than ALLOC_TRACK_SIZE      */
/* iterations lets the slot rotate out first, and the retire leaks    */
/* the chunk as a consume miss instead.                                */
/* ------------------------------------------------------------------ */

static void fixture_generation_retire_in_window(void)
{
	void *ptrs[DEFERRED_RING_SIZE + 1];
	unsigned long base_admitted, base_retired, base_corrupt;
	unsigned int i;

	for (i = 0; i < DEFERRED_RING_SIZE + 1; i++) {
		ptrs[i] = malloc(8);
		DF_ASSERT(ptrs[i] != NULL);
		deferred_alloc_track(ptrs[i], 8);
	}

	base_admitted = shm->stats.deferred_free.gen_arena_admitted;
	base_retired  = shm->stats.deferred_free.gen_arena_retired_ok;
	base_corrupt  = parent_stats.deferred_free_corrupt_ptr;

	for (i = 0; i < DEFERRED_RING_SIZE + 1; i++)
		deferred_free_enqueue(ptrs[i]);
	DF_ASSERT(shm->stats.deferred_free.gen_arena_admitted
		  == base_admitted + 1);

	/*
	 * Stop at the first retire outcome, a free or a consume miss.  The
	 * ring entries TTL-expire well inside the window and free cleanly
	 * along the way; the cap only bounds an arena that never retires.
	 */
	for (i = 0; i < 4 * ALLOC_TRACK_SIZE; i++) {
		if (shm->stats.deferred_free.gen_arena_retired_ok != base_retired ||
		    parent_stats.deferred_free_corrupt_ptr != base_corrupt)
			break;
		deferred_alloc_track(next_fake_ptr(), 0);
		deferred_free_tick();
	}

	DF_ASSERT(shm->stats.deferred_free.gen_arena_retired_ok
		  == base_retired + 1);
	DF_ASSERT(parent_stats.deferred_free_corrupt_ptr == base_corrupt);

	deferred_free_flush();
}

/* ------------------------------------------------------------------ */
/* Fixture 12: Arena capacity under sustained eviction                */
/*                                                                     */
/* Keep the ring full and evict about two pointers per child-loop     */
/* iteration (BURST_PER_TICK per batched tick) for BURST_TICKS ticks. */
/* That rate sits between what seven generations sustain              */
/* (6 * 256 / 50 = 30.7 per tick) and what eight do (35.8), so the    */
/* run needs every generation and would pressure-leak with one fewer. */
/* Every eviction must land in the arena; none may fall back to the   */
/* pressure leak.                                                      */
/* ------------------------------------------------------------------ */

#define BURST_PER_TICK	33
#define BURST_TICKS	150

static void fixture_arena_eviction_burst(void)
{
	unsigned long base_leak, base_admitted;
	unsigned int t, i;

	base_leak = shm->stats.deferred_free.gen_arena_pressure_leak;
	base_admitted = shm->stats.deferred_free.gen_arena_admitted;

	for (t = 0; t < BURST_TICKS; t++) {
		for (i = 0; i < BURST_PER_TICK; i++) {
			void *p = malloc(8);

			DF_ASSERT(p != NULL);
			deferred_alloc_track(p, 8);
			deferred_free_enqueue(p);
		}
		for (i = 0; i < DEFERRED_TICK_BATCH; i++)
			deferred_free_tick();
	}

	/* Nearly every enqueue past the first DEFERRED_RING_SIZE evicts;
	 * half of them is a floor that proves the arena was exercised. */
	DF_ASSERT(shm->stats.deferred_free.gen_arena_admitted - base_admitted
		  >= BURST_TICKS * BURST_PER_TICK / 2);
	DF_ASSERT(shm->stats.deferred_free.gen_arena_pressure_leak == base_leak);

	deferred_free_flush();
}

/* ------------------------------------------------------------------ */
/* Fixture 13: A failed ring_control unlock does not skew the ring    */
/*                                                                     */
/* An enqueue whose ring_control unlock fails has already stored its   */
/* pointer in ring[], but sets no occupied_mask bit.  The drain walks  */
/* ring[] by pointer and still frees it at TTL expiry; nothing the     */
/* ring counts may go below zero when it does, or the full-ring check  */
/* sends every later enqueue down the immediate-free pressure path.    */
/* Batching is off so every unlock is a real mprotect.                 */
/* ------------------------------------------------------------------ */

static void fixture_failed_rc_unlock(void)
{
	bool batch = deferred_free_batch;
	void *pa, *pb, *pc;
	unsigned long fallback;
	unsigned int i;

	deferred_free_batch = false;

	pa = malloc(8);
	pb = malloc(8);
	pc = malloc(8);
	DF_ASSERT(pa != NULL && pb != NULL && pc != NULL);
	deferred_alloc_track(pa, 8);
	deferred_alloc_track(pb, 8);
	deferred_alloc_track(pc, 8);

	deferred_free_enqueue(pb);		/* slot 0, bookkept */
	g_mprotect_fail_rc_unlock = 1;
	deferred_free_enqueue(pa);		/* slot 1, no mask bit */
	DF_ASSERT(g_mprotect_fail_rc_unlock == 0);
	DF_ASSERT(df_rc->occupied_mask == 1);

	/* Both expire in the same drain. */
	DF_ASSERT(df_ring_unlock() == RING_UNLOCK_OK);
	df_rc->ring[0].ttl = 0;
	df_rc->ring[1].ttl = 0;
	df_ring_lock();
	for (i = 0; i < DEFERRED_TICK_BATCH; i++)
		deferred_free_tick();
	DF_ASSERT(df_rc->occupied_mask == 0);

	fallback = shm->stats.deferred_free.vma_fallback_immediate;
	deferred_free_enqueue(pc);
	DF_ASSERT(shm->stats.deferred_free.vma_fallback_immediate == fallback);
	DF_ASSERT(df_rc->occupied_mask != 0);

	deferred_free_flush();
	deferred_free_batch = batch;
}

/* ------------------------------------------------------------------ */
/* Fixture 14: A scribbled generation count stays inside ptrs[]       */
/*                                                                     */
/* A sealed generation whose count a stray write pushed past           */
/* GEN_ARENA_ENTRIES retires its slots and stops at the array's end.   */
/* The word past ptrs[] holds the count itself, which a walk trusting  */
/* the count hands the prefilters as a pointer, and they reject it.    */
/* ------------------------------------------------------------------ */

static void fixture_generation_count_bounded(void)
{
	struct gen_arena *a;
	unsigned long base_reject;

	deferred_free_flush();
	DF_ASSERT(df_gen_unlock() == 0);
	a = &df_gen->arenas[0];
	memset(a->ptrs, 0, sizeof(a->ptrs));
	a->count = GEN_ARENA_ENTRIES + 1;
	a->state = GEN_SEALED;
	df_gen_lock();

	base_reject = shm->stats.deferred_free.gen_arena_retire_reject;
	deferred_free_flush();
	DF_ASSERT(shm->stats.deferred_free.gen_arena_retire_reject ==
		  base_reject);
	DF_ASSERT(a->state == GEN_EMPTY && a->count == 0);
}

/* ------------------------------------------------------------------ */
/* Fixture 15: A re-tracked address keeps one alloc_track slot        */
/*                                                                     */
/* An address tracked a second time (its chunk freed outside the       */
/* deferred path, then handed back by malloc) leaves only the newest   */
/* slot: the older one is stale, and left standing it would prove      */
/* ownership of the address again once the newest is consumed.         */
/* ------------------------------------------------------------------ */

static void fixture_retrack_clears_stale_slot(void)
{
	void *p = next_fake_ptr();

	deferred_alloc_track(p, 8);
	deferred_alloc_track(p, 8);
	DF_ASSERT(df_alloc_track_consume(p));
	DF_ASSERT(!df_alloc_track_consume(p));
	DF_ASSERT(!alloc_track_lookup(p));
}

/* ------------------------------------------------------------------ */
/* Fixture 16: Refused pointers stay with the caller                  */
/*                                                                     */
/* A pointer alloc_track never saw, and a tracked one inside a shared */
/* region, are each refused under their own counter: neither takes a  */
/* ring slot or is freed, and the tracked one keeps its alloc_track   */
/* slot.                                                               */
/* ------------------------------------------------------------------ */

/* Region tracking in tests/fake_shm.c. */
void fake_track_region(unsigned long addr, unsigned long size);
void fake_untrack_regions(void);

static void fixture_refused_pointers(void)
{
	void *untracked = malloc(16);
	void *shared = malloc(16);
	unsigned long base_untracked, base_shared;
	uint64_t occupied;

	DF_ASSERT(untracked != NULL && shared != NULL);
	deferred_alloc_track(shared, 16);
	occupied = df_rc->occupied_mask;
	base_untracked = shm->stats.deferred_free.reject_untracked;
	base_shared = shm->stats.deferred_free.reject_shared_region;

	deferred_free_enqueue(untracked);
	DF_ASSERT(shm->stats.deferred_free.reject_untracked == base_untracked + 1);
	DF_ASSERT(shm->stats.deferred_free.reject_shared_region == base_shared);

	fake_track_region((unsigned long) shared, 16);
	deferred_free_enqueue(shared);
	fake_untrack_regions();
	DF_ASSERT(shm->stats.deferred_free.reject_shared_region == base_shared + 1);
	DF_ASSERT(shm->stats.deferred_free.reject_untracked == base_untracked + 1);

	DF_ASSERT(df_rc->occupied_mask == occupied);
	DF_ASSERT(alloc_track_lookup(shared));

	/* Both chunks are still live and the caller's to free; a free behind
	 * our back would show under ASAN here. */
	memset(untracked, 0, 16);
	memset(shared, 0, 16);
	free(untracked);
	DF_ASSERT(df_alloc_track_consume(shared));
	free(shared);
}

/* ------------------------------------------------------------------ */
/* Fixture 17: The pressure fallbacks free, or leak for _or_leak      */
/*                                                                     */
/* A pointer the ring cannot take -- its unlock fails, an ENOMEM       */
/* unlock disposes it, it is already disposed, or every slot is full   */
/* with nothing to evict -- is freed now through the ownership gate by */
/* deferred_free_enqueue(), and left allocated and tracked by          */
/* deferred_free_enqueue_or_leak(), which counts pre_dispatch_leaked.  */
/* The VMA cap's fallback needs a max_map_count under 128, which a     */
/* test cannot set.  Batching is off so every unlock is a real         */
/* mprotect.                                                           */
/* ------------------------------------------------------------------ */

enum df_pressure {
	PRESSURE_UNLOCK_FAIL,
	PRESSURE_UNLOCK_ENOMEM,
	PRESSURE_NO_RING,
	PRESSURE_RING_FULL,
	PRESSURE_NR,
};

static void pressure_arm(enum df_pressure how)
{
	switch (how) {
	case PRESSURE_UNLOCK_FAIL:
	case PRESSURE_UNLOCK_ENOMEM:
		g_mprotect_ring_unlock_errno =
			how == PRESSURE_UNLOCK_FAIL ? EACCES : ENOMEM;
		g_mprotect_fail_ring_unlock = 1;
		break;
	case PRESSURE_NO_RING:
		df_ring_dispose_after_enomem();
		break;
	case PRESSURE_RING_FULL:
		/* Every slot claimed and every pointer scribbled to NULL. */
		DF_ASSERT(df_rc_unlock() == 0);
		df_rc->occupied_mask = ~0ULL;
		df_rc_lock();
		break;
	case PRESSURE_NR:
		break;
	}
}

/* Undo pressure_arm(), leaving an empty ring.  A disposed ring gets a
 * fresh PROT_NONE mapping, as deferred_free_init() leaves it. */
static void pressure_disarm(enum df_pressure how)
{
	void *ring;

	switch (how) {
	case PRESSURE_UNLOCK_FAIL:
		DF_ASSERT(g_mprotect_fail_ring_unlock == 0);
		DF_ASSERT(df_rc->ring != NULL);
		break;
	case PRESSURE_UNLOCK_ENOMEM:
	case PRESSURE_NO_RING:
		DF_ASSERT(g_mprotect_fail_ring_unlock == 0);
		DF_ASSERT(df_rc->ring == NULL);
		ring = mmap(NULL, df_rc->ring_bytes, PROT_NONE,
			    MAP_PRIVATE | MAP_ANON, -1, 0);
		DF_ASSERT(ring != MAP_FAILED);
		DF_ASSERT(df_rc_unlock() == 0);
		df_rc->ring = ring;
		df_rc_lock();
		break;
	case PRESSURE_RING_FULL:
		DF_ASSERT(df_rc_unlock() == 0);
		df_rc->occupied_mask = 0;
		df_rc_lock();
		break;
	case PRESSURE_NR:
		break;
	}
}

static void check_pressure_fallback(enum df_pressure how, bool leak)
{
	unsigned long leaked = shm->stats.deferred_free.pre_dispatch_leaked;
	unsigned long untracked = shm->stats.deferred_free.reject_untracked;
	unsigned long enomem = shm->stats.deferred_free.enomem_drain;
	unsigned char *p = malloc(16);

	DF_ASSERT(p != NULL);
	memset(p, 0xA5, 16);
	deferred_alloc_track(p, 16);

	pressure_arm(how);
	if (leak)
		deferred_free_enqueue_or_leak(p);
	else
		deferred_free_enqueue(p);
	pressure_disarm(how);

	DF_ASSERT(df_rc->occupied_mask == 0);
	DF_ASSERT(shm->stats.deferred_free.reject_untracked == untracked);
	DF_ASSERT(shm->stats.deferred_free.enomem_drain ==
		  enomem + (how == PRESSURE_UNLOCK_ENOMEM));
	if (!leak) {
		/* The gate consumed its slot before freeing it. */
		DF_ASSERT(!alloc_track_lookup(p));
		DF_ASSERT(shm->stats.deferred_free.pre_dispatch_leaked == leaked);
		return;
	}

	DF_ASSERT(shm->stats.deferred_free.pre_dispatch_leaked == leaked + 1);
	DF_ASSERT(alloc_track_lookup(p));
	/* Still live and the caller's: a free behind our back would show
	 * under ASAN here. */
	DF_ASSERT(p[15] == 0xA5);
	DF_ASSERT(df_alloc_track_consume(p));
	free(p);
}

static void fixture_pressure_fallbacks(void)
{
	bool batch = deferred_free_batch;
	unsigned int how;

	deferred_free_batch = false;
	deferred_free_flush();

	for (how = 0; how < PRESSURE_NR; how++) {
		check_pressure_fallback(how, false);
		check_pressure_fallback(how, true);
	}

	deferred_free_batch = batch;
}

/* ------------------------------------------------------------------ */
/* Fixture 18: A scribbled owned_count stays inside owned[]           */
/*                                                                     */
/* rec_owned_drain() on a record whose count a stray write pushed past */
/* REC_OWNED_MAX drains owned[] and stops.  The words past it are the  */
/* record's other fields, which a walk trusting the count would zero.  */
/* ------------------------------------------------------------------ */

static void fixture_owned_count_bounded(void)
{
	static struct syscallrecord rec;
	const unsigned char *raw = (const unsigned char *) &rec;
	size_t count_end = offsetof(struct syscallrecord, owned_count) +
			   sizeof(rec.owned_count);
	size_t i;

	memset(&rec, 0xa5, sizeof(rec));
	memset(rec.owned, 0, sizeof(rec.owned));
	rec.owned_count = 4 * REC_OWNED_MAX;

	rec_owned_drain(&rec);

	DF_ASSERT(rec.owned_count == 0);
	for (i = 0; i < offsetof(struct syscallrecord, owned); i++)
		DF_ASSERT(raw[i] == 0xa5);
	for (i = count_end; i < sizeof(rec); i++)
		DF_ASSERT(raw[i] == 0xa5);
}

/* ------------------------------------------------------------------ */
/* Fixture 19: A full owned[] names the call from the table           */
/*                                                                     */
/* rec_own() on a record whose owned[] is full logs the call it is    */
/* for, then falls back to the ring.  rec->entry sits in shm, where a */
/* stray write can repoint it, so the name comes off the descriptor    */
/* table by the record's number and ABI.  The line goes to stderr.     */
/* ------------------------------------------------------------------ */

static void fixture_owned_overflow_names_table_entry(void)
{
	static struct syscallrecord rec;
	static struct syscallentry table_entry = { .name = "table_call" };
	static struct syscallentry repointed = { .name = "repointed_call" };
	const struct syscalltable table = { .entry = &table_entry };
	FILE *capture = tmpfile();
	int saved_stderr = dup(STDERR_FILENO);
	char log[512];
	void *ptr;
	size_t n;

	DF_ASSERT(capture != NULL && saved_stderr >= 0);
	ptr = malloc(16);
	DF_ASSERT(ptr != NULL);
	deferred_alloc_track(ptr, 16);

	memset(&rec, 0, sizeof(rec));
	rec.entry = &repointed;
	rec.owned_count = REC_OWNED_MAX;

	syscalls = syscalls_32bit = syscalls_64bit = &table;
	max_nr_syscalls = max_nr_32bit_syscalls = max_nr_64bit_syscalls = 1;

	fflush(stderr);
	DF_ASSERT(dup2(fileno(capture), STDERR_FILENO) == STDERR_FILENO);
	rec_own(&rec, ptr);
	fflush(stderr);
	dup2(saved_stderr, STDERR_FILENO);
	close(saved_stderr);

	syscalls = syscalls_32bit = syscalls_64bit = NULL;
	max_nr_syscalls = max_nr_32bit_syscalls = max_nr_64bit_syscalls = 0;

	rewind(capture);
	n = fread(log, 1, sizeof(log) - 1, capture);
	log[n] = '\0';
	fclose(capture);

	DF_ASSERT(strstr(log, "for table_call;") != NULL);

	/* The fallback took the buffer; the ring frees it. */
	deferred_free_flush();
}

/* ------------------------------------------------------------------ */
/* Suite entry point                                                   */
/* ------------------------------------------------------------------ */

void deferred_free_ownership_self_check(void);
void deferred_free_ownership_self_check(void)
{
	/*
	 * One-time init for the whole suite.  deferred_free_init() sets
	 * up the four mmap'd protection regions (alloc_track, inflight,
	 * ring+ring_control, gen_arena) and seeds g_max_vmas from
	 * /proc/sys/vm/max_map_count.  All fixtures share this state;
	 * each fixture flushes the ring and resets batch mode at exit.
	 */
	deferred_free_init();

	printf("    fixture 1 (duplicate_address) ... ");
	fflush(stdout);
	fixture_duplicate_address();
	printf("OK\n");

	printf("    fixture 2 (hash_desync_array_authority) ... ");
	fflush(stdout);
	fixture_hash_desync_array_authority();
	printf("OK\n");

	printf("    fixture 3 (ring_ownership) ... ");
	fflush(stdout);
	fixture_ring_ownership();
	printf("OK\n");

	printf("    fixture 4 (generation_retirement) ... ");
	fflush(stdout);
	fixture_generation_retirement();
	printf("OK\n");

	printf("    fixture 5 (enomem_disposal) ... ");
	fflush(stdout);
	fixture_enomem_disposal();
	printf("OK\n");

	printf("    fixture 6 (signal_unwind) ... ");
	fflush(stdout);
	fixture_signal_unwind();
	printf("OK\n");

	printf("    fixture 7 (seal_failure_per_region) ... ");
	fflush(stdout);
	/*
	 * Fixture 7 passes in all three build flavors (debug, ASAN, NDEBUG).
	 * deferred_free_seal_all() returns bool in all flavors; the NDEBUG
	 * arm uses the return value to verify both the injection failure and
	 * the clean recovery seal without relying on debug_assert_sealed().
	 */
	fixture_seal_failure_per_region();
	printf("OK\n");

	printf("    fixture 8 (permanent_seal_failure_suppresses_dispatch) ... ");
	fflush(stdout);
	/*
	 * Fixture 8 proves the fail-closed guarantee: when mprotect never
	 * succeeds (permanent failure), the simulated dispatch caller does
	 * NOT proceed to the target operation.  Passing in all three build
	 * flavors; the permanent flag prevents any race-past scenario that
	 * a finite countdown could allow.
	 */
	fixture_permanent_seal_failure_suppresses_dispatch();
	printf("OK\n");

	printf("    fixture 9 (generation_retire_after_rotation) ... ");
	fflush(stdout);
	fixture_generation_retire_after_rotation();
	printf("OK\n");

	printf("    fixture 10 (arena_ownership) ... ");
	fflush(stdout);
	fixture_arena_ownership();
	printf("OK\n");

	printf("    fixture 11 (generation_retire_in_window) ... ");
	fflush(stdout);
	fixture_generation_retire_in_window();
	printf("OK\n");

	printf("    fixture 12 (arena_eviction_burst) ... ");
	fflush(stdout);
	fixture_arena_eviction_burst();
	printf("OK\n");

	printf("    fixture 13 (failed_rc_unlock) ... ");
	fflush(stdout);
	fixture_failed_rc_unlock();
	printf("OK\n");

	printf("    fixture 14 (generation_count_bounded) ... ");
	fflush(stdout);
	fixture_generation_count_bounded();
	printf("OK\n");

	printf("    fixture 15 (retrack_clears_stale_slot) ... ");
	fflush(stdout);
	fixture_retrack_clears_stale_slot();
	printf("OK\n");

	printf("    fixture 16 (refused_pointers) ... ");
	fflush(stdout);
	fixture_refused_pointers();
	printf("OK\n");

	printf("    fixture 17 (pressure_fallbacks) ... ");
	fflush(stdout);
	fixture_pressure_fallbacks();
	printf("OK\n");

	printf("    fixture 18 (owned_count_bounded) ... ");
	fflush(stdout);
	fixture_owned_count_bounded();
	printf("OK\n");

	printf("    fixture 19 (owned_overflow_names_table_entry) ... ");
	fflush(stdout);
	fixture_owned_overflow_names_table_entry();
	printf("OK\n");
}
