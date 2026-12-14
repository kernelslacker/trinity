/*
 * Test-binary shm provider: an in-process shm_s, page_size, this_child(),
 * stand-ins for production's shared-region registrations, the heap probes,
 * and the stubs that let persist/deferred-free*.c link as REAL_SRCs.  A
 * scaffold, not a mock of production: plumb a shm-derived value (a child
 * seed) through test_main.c rather than inventing a global here.
 */

#include <stddef.h>
#include <stdint.h>

#include "debug.h"		/* BUG */
#include "shm.h"		/* struct shm_s, extern shm */
#include "params.h"		/* bool deferred_free_batch */
#include "stats_ring.h"		/* struct stats_ring, enum stats_field */
#include "utils-macros.h"	/* ARRAY_SIZE */
#include "utils-alloc.h"	/* deferred_free_reject_bump,
				   looks_like_corrupted_ptr_pc,
				   log_self_corrupt_culprit */

/* ---------- Globals ------------------------------------------------------ */

/*
 * In-process substitute for the shared-memory segment.  A static,
 * zero-initialised struct is sufficient: the test binary is
 * single-process and never calls create_shm() / init_shm(), so all
 * shm->stats.* writes by the deferred-free internals go to BSS and
 * are harmlessly discarded at exit.
 */
static struct shm_s fake_shm_storage;
struct shm_s *shm = &fake_shm_storage;

/* System page size: 4 KiB placeholder.  deferred_free_init() is not
 * called by any test fixture today, so the value is never used in
 * anger; it must be non-zero so PAGE_MASK arithmetic does not
 * compute a nonsense mask. */
unsigned int page_size = 4096;

/* this_child()'s answer: NULL (parent context) unless a test installs
 * a child for the duration of the call it drives. */
struct childdata *fake_this_child;

/* ---------- Function stubs ----------------------------------------------- */

/*
 * The registrations production code makes.  utils/shared_mem.c is linked
 * with track_shared_region() and untrack_shared_region() wrapped, so what
 * their callers would track -- the pools test_main.c makes, this binary's
 * own data and BSS, the deferred-free rings -- stays out of the tracker,
 * which holds only what a test puts in with fake_track_region().  The
 * untrack stand-in records how often it was asked to release a region,
 * and the last one, and releases nothing.
 */
void __wrap_track_shared_region(unsigned long addr, unsigned long size);
void __wrap_track_shared_region(unsigned long addr, unsigned long size)
{
	(void)addr; (void)size;
}

void __wrap_track_shared_region_vma(unsigned long addr, unsigned long size,
				    unsigned long unmap_len);
void __wrap_track_shared_region_vma(unsigned long addr, unsigned long size,
				    unsigned long unmap_len)
{
	(void)addr; (void)size; (void)unmap_len;
}

void __wrap_track_shared_region_image(unsigned long addr, unsigned long size);
void __wrap_track_shared_region_image(unsigned long addr, unsigned long size)
{
	(void)addr; (void)size;
}

unsigned int fake_untracks;
unsigned long fake_untracked_addr, fake_untracked_size;

bool __wrap_untrack_shared_region(unsigned long addr, unsigned long size);
bool __wrap_untrack_shared_region(unsigned long addr, unsigned long size)
{
	fake_untracks++;
	fake_untracked_addr = addr;
	fake_untracked_size = size;
	return false;
}

void __real_track_shared_region(unsigned long addr, unsigned long size);
bool __real_untrack_shared_region(unsigned long addr, unsigned long size);

/* The regions a test has the real tracker hold, for range_overlaps_shared(),
 * range_in_tracked_shared() and shared_region_size_for() to answer from,
 * until fake_untrack_regions() takes them all out again. */
static struct {
	unsigned long addr;
	unsigned long size;
} fake_regions[4];
static unsigned int fake_nr_regions;

void fake_track_region(unsigned long addr, unsigned long size);
void fake_track_region(unsigned long addr, unsigned long size)
{
	if (fake_nr_regions >= ARRAY_SIZE(fake_regions))
		BUG("fake shm: more regions than fake_untrack_regions() can take out");
	fake_regions[fake_nr_regions].addr = addr;
	fake_regions[fake_nr_regions].size = size;
	fake_nr_regions++;
	__real_track_shared_region(addr, size);
}

void fake_untrack_regions(void);
void fake_untrack_regions(void)
{
	while (fake_nr_regions > 0) {
		fake_nr_regions--;
		if (!__real_untrack_shared_region(fake_regions[fake_nr_regions].addr,
						  fake_regions[fake_nr_regions].size))
			BUG("fake shm: a region fake_track_region() tracked was gone");
	}
}

/*
 * The heap probes.  utils/heap_bounds.c is linked with these three
 * wrapped: its snapshot is the process's own, and once taken would judge
 * every later suite's pointers against the real heap, so a suite says
 * what is heap through the stand-ins instead.  heap_bounds_test.c runs
 * the real ones in children of its own.
 */

/* What range_overlaps_libc_heap() answers. */
bool fake_overlaps_libc_heap;

bool __wrap_range_overlaps_libc_heap(unsigned long addr, unsigned long len);
bool __wrap_range_overlaps_libc_heap(unsigned long addr, unsigned long len)
{
	(void)addr; (void)len;
	return fake_overlaps_libc_heap;
}

/* What is_in_glibc_heap() answers: every pointer, so the deferred-free
 * gates do not prematurely reject addresses, unless a test sets
 * fake_heap_size to have only [fake_heap_start, +fake_heap_size) count
 * as heap, the way the real check refuses whatever lies outside it. */
unsigned long fake_heap_start;
unsigned long fake_heap_size;

bool __wrap_is_in_glibc_heap(const void *p);
bool __wrap_is_in_glibc_heap(const void *p)
{
	unsigned long v = (unsigned long)p;

	if (fake_heap_size == 0)
		return true;
	return v >= fake_heap_start && v - fake_heap_start < fake_heap_size;
}

void __wrap_heap_bounds_init(void);
void __wrap_heap_bounds_init(void)
{
}

struct childdata *this_child(void)
{
	return fake_this_child;
}

bool __wrap_stats_ring_enqueue(struct stats_ring *ring, enum stats_field field,
			       uint16_t aux, uint32_t delta);
bool __wrap_stats_ring_enqueue(struct stats_ring *ring, enum stats_field field,
			       uint16_t aux, uint32_t delta)
{
	(void)ring; (void)field; (void)aux; (void)delta;
	return true;
}

/* The bookkeeping in utils/corrupt_ptr.c, wrapped: no pointer is refused,
 * and no refusal recorded.  corrupt_ptr_attr_test.c runs the real calls
 * through __real_. */
void __wrap_deferred_free_reject_bump(void *caller_pc);
void __wrap_deferred_free_reject_bump(void *caller_pc)
{
	(void)caller_pc;
}

bool __wrap_looks_like_corrupted_ptr_pc(struct syscallrecord *rec,
					const void *p, void *caller_pc);
bool __wrap_looks_like_corrupted_ptr_pc(struct syscallrecord *rec,
					const void *p, void *caller_pc)
{
	(void)rec; (void)p; (void)caller_pc;
	return false;
}

bool __wrap_looks_like_corrupted_ptr(struct syscallrecord *rec, const void *p);
bool __wrap_looks_like_corrupted_ptr(struct syscallrecord *rec, const void *p)
{
	(void)rec; (void)p;
	return false;
}

void __wrap_log_self_corrupt_culprit(const char *site, unsigned long wild,
				     const struct syscallrecord *rec);
void __wrap_log_self_corrupt_culprit(const char *site, unsigned long wild,
				     const struct syscallrecord *rec)
{
	(void)site; (void)wild; (void)rec;
}
