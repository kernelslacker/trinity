#pragma once

#include <limits.h>
#include <stdbool.h>
#include <sys/types.h>
#include "compiler.h"
#include "types.h"
#include "list.h"
#include "object-types.h"

#define INITIAL_ANON 1
#define CHILD_ANON 2
#define MMAPED_FILE 3

struct map {
	void *ptr;
	/*
	 * OBJ_GLOBAL: owns an alloc_shared_str() string, which
	 * map_destructor_shared() frees.  OBJ_LOCAL: borrows the string of
	 * the global entry it was cloned from, or a static one, and
	 * map_destructor() never frees it.  Nothing dereferences a borrowed
	 * name once add_object() has returned (map_dump() prints it at -vv,
	 * from add_object()), so the global entry may be destroyed first,
	 * and nothing writes through one.
	 */
	char *name;
	/*
	 * size:         consumer-walkable extent (post-clamp).  Fuzzed picks
	 *               bound by this -- dirty_mapping(), get_writable_address()
	 *               and other walkers stay inside [ptr, ptr+size) to avoid
	 *               SIGBUS on file-backed maps whose VMA covers past-EOF
	 *               pages.  For an empty / unbacked file this is 0.
	 *
	 * tracked_size: VMA extent passed to track_shared_region() at create
	 *               time.  Equals the length the kernel actually mapped,
	 *               short of a hugetlb mapping's rounding (huge_size), and
	 *               is what untrack_shared_region() must be called with at
	 *               teardown -- the shared_regions[] tracker matches the
	 *               (addr, len) pair exactly; an under-sized untrack drops
	 *               the registration silently and the bitmap bits the
	 *               oversize tail claimed survive past the munmap that
	 *               released their VA.  Equals size for non-clamped
	 *               mappings (try_alloc_zero_map()'s anonymous ones,
	 *               HUGETLB included).  A zero value is treated as "not set" by
	 *               map_destructor_shared() which falls back to size --
	 *               that keeps legacy callsites that pre-date this field
	 *               working unchanged, but is a fragile fallback: any new
	 *               code path that registers a tracked region must set
	 *               tracked_size explicitly.
	 */
	unsigned long size;
	unsigned long tracked_size;
	/*
	 * The huge page size the kernel rounded the mapping's length up to
	 * (ksys_mmap_pgoff()), 0 for an ordinary mapping.  The VMA runs on
	 * past size and tracked_size to the next huge page boundary, mremap
	 * rounds its lengths up to it too, and a munmap that would split the
	 * VMA off such a boundary is refused (hugetlb_vm_op_split()), so
	 * every unmap of the entry, the destructors' included, reaches as far
	 * as map_vma_len() says, while untrack_shared_region() keeps the pair
	 * that was tracked.  Learnt when the entry is made, as fd can be
	 * closed or reused by the time of an unmap.
	 */
	unsigned long huge_size;
	/*
	 * A file-backed mapping's byte offset into its file and the inode it
	 * maps, recorded at creation (mmap_fd(), post_mmap()): the VMA starts
	 * offset bytes in, so a walk is cut to what the file holds past that,
	 * and an fd whose fstat names another inode was closed and reused
	 * (map_walk_size()).  0 for an anonymous mapping.
	 */
	unsigned long offset;
	dev_t dev;
	ino_t ino;
	int prot;
	int flags;
	int fd;
	unsigned char type;
	/*
	 * VMA ownership.  true when this struct map created the VMA
	 * (setup_initial_mappings, mmap_fd, post_mmap runtime creations);
	 * false when the VMA pointer was
	 * COPIED from another struct map (init_child_mappings ANON clone,
	 * clone_global_mmap_pool for ANON refills and FILE/TESTFILE seed).
	 * Only the true owner is allowed to munmap + untrack_shared_region
	 * at destroy time -- a clone destroying the borrowed VMA unmaps the
	 * address the global source still holds a live pointer to, and a
	 * later refill clones that stale pointer straight back into the
	 * pool (ASAN heap-buffer-overflow when a downstream walker touches
	 * the freed VA).
	 *
	 * NOT derivable from map->type: cloned MMAPED_FILE entries and
	 * runtime-created MMAPED_FILE entries share the same type tag and
	 * only this field distinguishes them.  Explicit assignment at every
	 * producer site is required -- the zero default is "borrowed" so an
	 * unset field errs safe (leak a VA rather than double-unmap).
	 */
	bool owns_vma;
	/*
	 * Set once pkey_mprotect() gives any of the mapping's pages a key
	 * other than 0 (post_mprotect()).  A key's access rights live in each
	 * thread's PKRU, not in the prot bits, and a plain mprotect() leaves
	 * every page's key alone, so prot stays 0 while this is set: only a
	 * pkey_mprotect() handing the whole mapping key 0 clears it.
	 */
	bool keyed;
	/*
	 * Set once a syscall took part or all of the VMA this entry
	 * describes.  The kernel can put anything in that range afterwards,
	 * a glibc chunk or another pool mapping, so nothing picks the entry
	 * again, a refill does not clone a global one back into a local
	 * pool, and map_destructor() unmaps nothing for it.
	 */
	bool holed;
};

#define NR_MAPPING_SIZES 9
extern unsigned long mapping_sizes[NR_MAPPING_SIZES];

struct object;
void map_destructor(struct object *obj);
void map_destructor_shared(struct object *obj);
void retire_holed_map(struct map *map, enum objecttype type,
		      unsigned long addr, unsigned long len, bool kept);
void map_dump(struct object *obj, enum obj_scope scope);

void setup_initial_mappings(void);

struct map * get_map(void) __must_check;
struct map * get_map_with_prot(int required_prot) __must_check;

/* An entry of the OBJ_MMAP_* pools, with the type and scope of its pool. */
struct map_handle {
	struct map *map;
	enum objecttype type;
	enum obj_scope scope;
};

bool get_map_handle(struct map_handle *h) __must_check;

/*
 * Map an OBJ_MMAP_* pool type to its bit position in
 * childdata.mmap_pool_nonempty_mask, or -1 for any other type.
 * Inlined so the 0<->1 nonempty-transition maintenance in add_object_publish /
 * __destroy_object stays free of an out-of-line call on the hot
 * publish/destroy paths.
 */
static inline int mmap_pool_bit_for_type(enum objecttype type)
{
	switch (type) {
	case OBJ_MMAP_ANON:	return 0;
	case OBJ_MMAP_FILE:	return 1;
	case OBJ_MMAP_TESTFILE:	return 2;
	default:		return -1;
	}
}

/*
 * Process-local ownership validator for runtime mmap() results.
 * Walks the current child's OBJ_LOCAL OBJ_MMAP_* pool and returns true
 * iff [addr, addr+len) is fully contained in at least one runtime
 * mapping the child created itself (CHILD_ANON / MMAPED_FILE entries
 * seeded by post_mmap()).  Used by get_writable_address() as a
 * second-chance acceptance test when range_in_tracked_shared() rejects:
 * runtime mmap results are not registered in shared_regions[] (which
 * exists for self-protection of trinity bookkeeping), so the global
 * tracker cannot validate them.
 *
 * INITIAL_ANON OBJ_LOCAL entries alias the global initial-mapping ptrs
 * and are already covered by range_in_tracked_shared(); this helper
 * intentionally skips them so the two acceptance paths stay disjoint.
 */
bool addr_in_local_runtime_map(unsigned long addr, unsigned long len) __must_check;

/*
 * Populate rec->a1 / rec->a2 from a randomly-picked OBJ_MMAP_* entry
 * and return the underlying map.  When out_type is non-NULL, the
 * helper additionally walks the three OBJ_LOCAL OBJ_MMAP_* pools to
 * identify which pool the returned obj belongs to and stores the
 * matching objecttype there.  Callers that need to destroy the obj
 * via destroy_object() must pass the resolved type so the destroy
 * lookup hits the right head; callers that only sample (mincore,
 * madvise, mlock, mprotect, ...) pass NULL.
 *
 * If no pool match is found (looks-like-real map pointer but obj not
 * currently registered in any local mmap pool -- e.g. a wholesale
 * stomp into rec->a1 that survived looks_like_corrupted_ptr) the
 * stored type defaults to OBJ_NONE and the caller is expected to
 * treat that as a destroy-not-safe signal.
 */
struct map * common_set_mmap_ptr_len(enum objecttype *out_type);

/* The pages [start, end) a call acts on. */
struct page_span {
	unsigned long start;
	unsigned long end;
};

/*
 * Fill @pages with the pages a call's (addr, len) slots have the kernel
 * act on, or return false if it acts on none.  @compat reads each slot's
 * low 32 bits.  @round_down reads the range as remap_file_pages() does,
 * rounding the start and the length down, where munmap, mprotect, madvise
 * and the like refuse an unaligned start.  Pure; see mm/maps-arg.c.
 */
bool map_range_pages(unsigned long addr, unsigned long len, bool compat,
		     bool round_down, struct page_span *pages);

/*
 * The huge page size a MAP_HUGETLB, SHM_HUGETLB or MFD_HUGETLB call gets from
 * @flags, 0 when there is none to read.  See mm/maps-arg.c.
 */
unsigned long hugetlb_flag_size(unsigned long flags);

/*
 * Whether @pages lie inside a mapping made @size bytes long at @base, a
 * pool mapping or any other: [base, base + PAGE_ALIGN(size)).
 */
bool page_span_inside(const struct page_span *pages, unsigned long base,
		      unsigned long size);

/*
 * The huge page size the kernel rounds the length of an mmap() of @flags
 * over @fd up to, 0 for an ordinary mapping.  See mm/maps-arg.c.
 */
unsigned long mmap_huge_size(unsigned long flags, int fd);

/*
 * How long the VMA of a mapping made @len bytes long is, @huge its huge
 * page size or 0; ULONG_MAX when that wraps.  See mm/maps-arg.c.
 */
unsigned long map_vma_len(unsigned long len, unsigned long huge);

/*
 * A range a sanitiser built inside one pool mapping, as the call's private
 * post_state snapshot keeps it: the mapping it picked, and the (addr, len)
 * slots as the kernel reads them.
 */
struct map_range {
	struct map *map;
	unsigned long addr;
	unsigned long len;
};

/*
 * Hold the final (addr, len) slots of such a call to @range's mapping,
 * NULL for a call with no snapshot, and on a pass refresh @range to them.
 * False refuses the call.  O(1), no pool walk; see mm/maps-arg.c.
 */
struct syscallrecord;
bool map_range_vet(const struct syscallrecord *rec, struct map_range *range);

void dirty_mapping(struct map *map);
unsigned long map_walk_size(const struct map *map);
void dirty_random_mapping(void);

struct faultfn {
	void (*func)(struct map *map);
};

void random_map_readfn(struct map *map);
void random_map_writefn(struct map *map);

unsigned long get_rand_mmap_flags(void);

void mmap_fd(int fd, const char *name, size_t len, int prot, enum objecttype type);

bool proc_maps_check(unsigned long addr, unsigned long len,
		     int expected_prot, bool expect_present);

/*
 * Soft-invalidate every OBJ_LOCAL OBJ_MMAP_* entry whose mapped extent
 * overlaps [addr, addr+len).  Mirrors the conservative map->prot=0
 * invalidate post_munmap's sub-range branch and post_mprotect already
 * apply: get_map_with_prot() then skips the entry so the next consumer
 * cannot be handed a tracked map pointer whose pages have been zeroed
 * or hole-punched by an unrelated syscall.  Returns the number of entries
 * the invalidate covered.  The VMA itself is left in place -- the
 * caller's syscall (madvise / fallocate / ftruncate) did not unmap it,
 * only modified its content, so we have no licence to munmap behind
 * the caller's back.
 */
unsigned int invalidate_obj_mmap_in_range(unsigned long addr,
					  unsigned long len);

/*
 * Same soft invalidate but matched by backing fd rather than virtual
 * address.  Walks the OBJ_LOCAL OBJ_MMAP_FILE and OBJ_MMAP_TESTFILE
 * pools and clears map->prot on every entry whose map->fd == fd; the
 * ANON pool is skipped (its map->fd is -1).  Used by post handlers
 * for syscalls that mutate file content at an offset (fallocate
 * hole-punch / range-zero, ftruncate shrink), invalidating each entry
 * whole rather than matching the file range the syscall touched
 * against the one the entry maps.  Returns the number of entries the
 * invalidate covered.
 */
unsigned int invalidate_obj_mmap_by_fd(int fd);
