#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/mman.h>
#include <asm/mman.h>
#include <sys/stat.h>
#include <sys/types.h>

#include "arch.h"
#include "child.h"
#include "deferred-free.h"
#include "maps.h"
#include "maps-internal.h"
#include "rnd.h"
#include "utils.h"

#include "kernel/mman.h"

/*
 * Destructor for OBJ_LOCAL mmap entries (init_child_mappings copies and
 * the children's own runtime mmaps).
 */
void map_destructor(struct object *obj)
{
	struct map *map;
	size_t extent;
	unsigned long vma_len;

	map = &obj->map;
	/*
	 * clone_global_mmap_pool() propagates tracked_size onto OBJ_LOCAL
	 * FILE/TESTFILE entries cloned from a clamped mmap_fd() source, so
	 * the local-pool destructor sees the same map->size < VMA extent
	 * asymmetry as map_destructor_shared().  Release both the
	 * shared_regions[] slot and the VMA against the pre-clamp extent
	 * so the two halves stay in lock step; legacy callers that never
	 * clamped leave tracked_size == 0 and fall back to map->size.
	 */
	extent = map->tracked_size ? map->tracked_size : map->size;
	/*
	 * The VMA runs on to where map_vma_len() says: a hugetlb mapping's
	 * past extent to a boundary of its huge page size, and a munmap that
	 * ends short of one is refused (hugetlb_vm_op_split()).  So that is
	 * what goes, while untrack_shared_region() takes the pair that was
	 * tracked, and the GB(4) cap below holds the VMA's length, which a
	 * scribbled huge_size could stretch too.
	 */
	vma_len = map_vma_len(extent, map->huge_size);
	/*
	 * Ownership gate: only the struct map that CREATED the VMA is
	 * entitled to release it.  init_child_mappings() and
	 * clone_global_mmap_pool() build OBJ_LOCAL entries by copying
	 * m->ptr from OBJ_GLOBAL sources -- those cloned entries share
	 * the VMA with the still-live global owner and with any sibling
	 * child that also cloned from it, so untrack+munmap here would
	 * (a) release a shared_regions[] slot the global source still
	 * uses, and (b) leave the global's m->ptr pointing at freed VA.
	 * The next clone_global_mmap_pool() refill would then re-copy
	 * the stale pointer straight into the pool -- ASAN heap-buffer-
	 * overflow on the first downstream walker (read_mapping_reverse
	 * / dirty_mapping) that dereferences it.
	 *
	 * Runtime OBJ_LOCAL entries (post_mmap CHILD_ANON/MMAPED_FILE) set
	 * owns_vma=true at creation and fall through to the
	 * untrack+munmap below; borrowed clones
	 * (owns_vma=false, the zero default) skip it and leak the VA
	 * for the rest of the child's run -- the global source will
	 * unmap it via map_destructor_shared() at process teardown.
	 * A missed untrack for a borrowed slot is silent: the shared_
	 * regions[] slot stays live under the global owner's registration.
	 *
	 * Range-validate map->ptr and cap extent before untrack+munmap.
	 * The obj-pool armor at get_map_handle (maps-pick.c) only
	 * validates the obj pointer; an in-place scribble of the map body
	 * via a fuzzed value-result syscall whose user buffer aliases a
	 * real, pool-resident obj can leave .ptr / .tracked_size wild while
	 * the obj-pointer gate still vouches for the slot.  munmap() on a
	 * wild (ptr, len) pair can collateral-unmap trinity's own
	 * bookkeeping (the armored deferred-free ring, shm regions);
	 * untrack_shared_region() with the same pair would also corrupt
	 * shared_regions[] bookkeeping by chance-matching an unrelated
	 * slot.  Mirror the existing get_map_handle guards: user VA band
	 * [0x10000, user_va_ceiling) (maps-pick.c obj_ptr_in_user_va_band)
	 * and the GB(4) cap on size (maps-pick.c).  Skip the whole
	 * untrack+munmap pair on miss
	 * -- leaking the VA for the rest of the run is strictly safer
	 * than a wild unmap.  A holed entry is skipped for the same reason:
	 * its extent may hold anything by now.
	 */
	if (map->owns_vma && !map->holed &&
	    map->ptr != NULL &&
	    (uintptr_t)map->ptr >= 0x10000UL &&
	    (uintptr_t)map->ptr < user_va_ceiling &&
	    extent != 0 && vma_len <= GB(4UL)) {
		untrack_shared_region((unsigned long)map->ptr, extent);
		munmap(map->ptr, vma_len);
	}
	map->name = NULL;
}

/*
 * A syscall just took the pages [addr, addr + len) spans (map_range_pages())
 * from the VMA @map describes, part of it or all.  The kernel can put
 * anything in that range from now on, so the entry is retired (see struct
 * map's holed) rather than left for a pick to build a range in.  An entry
 * that owns its VMA unmaps the rest of it now, while nothing else can have
 * been placed in the range, under the band and cap map_destructor() checks;
 * the destructor unmaps nothing for a holed entry.  A hugetlb VMA runs on to
 * the huge page boundary past the entry's length, and an mremap of one takes
 * its old range on to such a boundary (align_hugetlb()), so both ends are
 * rounded up by the entry's huge page size: a munmap that would split a
 * hugetlb VMA anywhere else is refused.  A borrowed clone leaves
 * its global source's VMA alone, as map_destructor() does, but marks the
 * source so a refill does not clone it back.  The entry leaves its pool when
 * @type names the one it is in, and otherwise stays, holed.  A caller that
 * cannot say how far the call reached passes a len of 0, and nothing is
 * unmapped.  A call that took nothing out of the VMA, a DONTUNMAP move or a
 * duplicate of a shared mapping, passes @kept, and @addr and @len go
 * unread: all of the VMA is still mapped, so an entry that owns it unmaps
 * all of it.
 */
void retire_holed_map(struct map *map, enum objecttype type,
		      unsigned long addr, unsigned long len, bool kept)
{
	static const enum objecttype pools[] = {
		OBJ_MMAP_ANON, OBJ_MMAP_FILE, OBJ_MMAP_TESTFILE,
	};
	unsigned long base = (unsigned long) map->ptr;
	unsigned long extent = map->tracked_size > map->size ?
			       map->tracked_size : map->size;
	unsigned long vma_len = map_vma_len(extent, map->huge_size);
	struct page_span hole;
	unsigned int i;
	/* The registry entry is holed only where the extent may hold
	 * anything by the time a grandchild containment walks it: a
	 * call that took pages (or, a shmat the snapshot cannot
	 * measure, may have), or an owner's successful unmap of a
	 * kept VMA, whose VA the kernel may then recycle.  A kept
	 * VMA still mapped -- a borrowed clone's global source after
	 * a DONTUNMAP move or a zero-length duplicate, an owner's
	 * past the band or the cap, a refused munmap -- is intact,
	 * and marking it would leave a live MAP_SHARED writable in
	 * every grandchild for nothing. */
	bool registry_holed = !kept;

	map->holed = true;
	map->prot = 0;

	if (map->owns_vma &&
	    base >= 0x10000UL && base < user_va_ceiling &&
	    extent != 0 && vma_len <= GB(4UL)) {
		unsigned long end = base + vma_len;

		if (kept) {
			registry_holed = munmap(map->ptr, end - base) == 0;
		} else if (map_range_pages(addr, len, false, false, &hole) &&
			   page_span_inside(&hole, base, extent)) {
			hole.end = base + map_vma_len(hole.end - base,
						      map->huge_size);
			if (hole.start > base)
				munmap(map->ptr, hole.start - base);
			if (hole.end < end)
				munmap((void *) hole.end, end - hole.end);
		}
	}
	if (registry_holed)
		mark_shared_region_holed(base,
					 map->tracked_size ? map->tracked_size
							   : map->size);

	if (!map->owns_vma) {
		for (i = 0; i < ARRAY_SIZE(pools); i++) {
			struct objhead *head = get_objhead(OBJ_GLOBAL, pools[i]);
			struct object *obj;
			unsigned int idx;

			if (head == NULL || head->array == NULL)
				continue;
			for_each_obj(head, obj, idx) {
				/* Same scribble defence as the sibling pool
				 * walks: a stray write can leave a slot naming
				 * no object of the pool's type. */
				if (!objpool_check(obj, pools[i])) {
					struct childdata *cc = this_child();

					log_self_corrupt_culprit(
						"mm:retire-holed:objpool",
						(unsigned long)obj,
						cc != NULL ? &cc->syscall : NULL);
					continue;
				}
				if (obj->map.ptr == map->ptr)
					obj->map.holed = true;
			}
		}
	}

	for (i = 0; i < ARRAY_SIZE(pools); i++) {
		if (type == pools[i]) {
			destroy_object(container_of(map, struct object, map),
				       OBJ_LOCAL, type);
			break;
		}
	}
}

/*
 * Destructor for OBJ_GLOBAL mmap entries created via mmap_fd() and
 * setup_initial_mappings().  The obj struct itself is freed by
 * release_obj() (which zeroes the chunk and routes it through
 * deferred-free); we only need to release the name string and
 * unmap the actual mapping here.
 */
void map_destructor_shared(struct object *obj)
{
	struct map *map;
	size_t extent;
	unsigned long vma_len;

	map = &obj->map;
	/*
	 * Both untrack_shared_region() and munmap() need the full VMA extent,
	 * not the consumer-walkable extent in map->size.
	 *
	 * untrack_shared_region() matches the (addr, len) pair recorded at
	 * track_shared_region() time exactly; a shorter len would leave the
	 * shared_regions[] slot in place and the bitmap bits past `len' would
	 * outlive the munmap below, blocking any subsequent VA recycle into
	 * legitimate fuzzed mm-syscalls.  munmap() with a shorter len under-
	 * unmaps the VMA: the past-clamp tail pages stay mapped until process
	 * exit, leaking address space and keeping the file's page-cache pin
	 * alive for entries the destructor is supposed to be releasing.
	 *
	 * mmap_fd() may clamp map->size down to the fstat-backed extent after
	 * the kernel mapped a wider VMA; the pre-clamp length lives in
	 * map->tracked_size for exactly these two calls.  Legacy callsites
	 * that pre-date the field leave tracked_size == 0; fall back to
	 * map->size for those (they set size to the real VMA extent because
	 * they never clamped).  munmap() goes on to the boundary a hugetlb
	 * VMA runs on to, as in map_destructor().
	 */
	extent = map->tracked_size ? map->tracked_size : map->size;
	vma_len = map_vma_len(extent, map->huge_size);
	/*
	 * Same destructor-munmap gate as map_destructor() above: range-
	 * validate map->ptr and cap the VMA's length before untrack+munmap
	 * so an in-place .ptr / .tracked_size / .huge_size scribble cannot
	 * drive a wild unmap of trinity's own bookkeeping.  See
	 * map_destructor() for the full rationale.
	 */
	if (map->ptr != NULL &&
	    (uintptr_t)map->ptr >= 0x10000UL &&
	    (uintptr_t)map->ptr < user_va_ceiling &&
	    extent != 0 && vma_len <= GB(4UL)) {
		untrack_shared_region((unsigned long)map->ptr, extent);
		munmap(map->ptr, vma_len);
	}
	/*
	 * Gate the name free on shared-heap residency.  Only this variant
	 * frees a name (the local destructor borrows its names); they live
	 * in the shared str heap (alloc_shared_pool, registered via
	 * shared_regions[]), so range_in_tracked_shared() is the matching
	 * residency check.  free_shared_str() proves the slot live from
	 * state recorded at alloc time and leaks a pointer it cannot
	 * prove, so a scribbled name cannot steer the free and no length
	 * is derived from the fuzz-reachable payload.
	 */
	if (map->name != NULL &&
	    range_in_tracked_shared((unsigned long)map->name, 1))
		free_shared_str(map->name);
	map->name = NULL;
}

void map_dump(struct object *obj, enum obj_scope scope)
{
	struct map *m;
	char buf[32];

	m = &obj->map;

	sizeunit(m->size, buf, sizeof(buf));
	output(2, " start: %p size:%s  flags:%s%s  name: %s scope:%d\n",
		m->ptr, buf,
		(m->flags & MAP_SHARED) ? "shared" : "private",
		(m->flags & MAP_HUGETLB) ? ",hugetlb" : "",
		m->name, scope);
}

/*
 * Seed an OBJ_LOCAL OBJ_MMAP_* pool from the matching OBJ_GLOBAL
 * snapshot.  Used for the FILE / TESTFILE pools at fork; ANON has
 * its own open-coded loop because it hardcodes INITIAL_ANON on the
 * cloned entry (every ANON source is INITIAL_ANON anyway, but the
 * explicit assignment documents the post-fork lifecycle expected
 * by mprotect/mremap/munmap).  This helper instead propagates the
 * source map type so MMAPED_FILE entries stay tagged as such.
 */
void clone_global_mmap_pool(enum objecttype type)
{
	struct objhead *globalhead, *localhead;
	struct object *globalobj, *localobj;
	unsigned int idx, lidx;

	globalhead = get_objhead(OBJ_GLOBAL, type);
	if (globalhead == NULL || globalhead->array == NULL)
		return;

	/*
	 * localhead may be NULL on the very first call before
	 * init_child_mappings() ran; treat that as "nothing to dedup
	 * against" and append every entry.
	 */
	localhead = get_objhead(OBJ_LOCAL, type);

	for_each_obj(globalhead, globalobj, idx) {
		struct map *m = &globalobj->map;
		struct object *newobj;
		bool dup = false;

		if (m->name == NULL) {
			outputerr("clone_global_mmap_pool: skipping global map with NULL name (type %u)\n",
				  type);
			continue;
		}

		/* This child took part of the VMA; see struct map's holed. */
		if (m->holed)
			continue;

		/*
		 * Dedup by ptr against the local head.  Global ANON ptrs
		 * are stable (set once at setup_initial_mappings, never
		 * replaced) and child-added post_mmap entries return
		 * unique mmap'd ptrs that cannot collide with a global
		 * slot, so a ptr match means we have already cloned this
		 * global entry on a prior refill.  Without this guard
		 * each refill appends N copies of every global entry,
		 * bloating per-child memory and skewing future uniform
		 * draws.
		 *
		 * A hit keeps the local obj rather than allocating a fresh
		 * one, so its alloc_track slot only ages.  Refresh it: a
		 * libc-fallback obj has to stay tracked until release_obj()
		 * hands it to deferred_free_enqueue(), whose ownership gate
		 * leaks an untracked pointer.  An arena obj is never tracked
		 * or freed, and is skipped by the extent release_obj()
		 * decides by.
		 */
		if (localhead != NULL && localhead->array != NULL) {
			for_each_obj(localhead, localobj, lidx) {
				if (localobj->map.ptr == m->ptr) {
					dup = true;
					if (!objpool_local_arena_owns(localobj,
							sizeof(*localobj)))
						alloc_track_refresh(localobj);
					break;
				}
			}
		}
		if (dup)
			continue;

		newobj = alloc_object();
		newobj->map.ptr = m->ptr;
		newobj->map.name = m->name;
		newobj->map.size = m->size;
		newobj->map.tracked_size = m->tracked_size;
		newobj->map.huge_size = m->huge_size;
		newobj->map.prot = m->prot;
		newobj->map.flags = m->flags;
		newobj->map.fd = m->fd;
		newobj->map.type = m->type;
		/*
		 * Borrowed VMA -- ptr is a copy of the OBJ_GLOBAL owner's
		 * pointer.  Only the global source is entitled to munmap +
		 * untrack_shared_region at destroy time.  See struct map's
		 * owns_vma comment.
		 */
		newobj->map.owns_vma = false;
		add_object(newobj, OBJ_LOCAL, type);
	}
}

/*
 * Cap each child's LOCAL mmap pools so the otherwise-dormant prune path
 * (prune_objects -> __prune_objects -> map_destructor -> munmap) runs.
 * With max_entries left at 0 the pool never prunes: every successful
 * fuzzed mmap()/memfd map adds an OBJ_LOCAL entry that is not reclaimed
 * until the child exits, so a long-lived child (canary / D-state-wedged)
 * pins gigabytes of resident shmem and OOMs a small box.  64 keeps
 * plenty of pool diversity for mm coverage.  GLOBAL pools are
 * separately hard-capped at OBJ_GLOBAL_MAX; this is the missing LOCAL cap.
 */
#define MMAP_LOCAL_MAX_ENTRIES 64U

/*
 * Set up a childs local mapping list.
 * A child inherits the initial mappings, and will add to them
 * when it successfully completes mmap() calls.
 */
void init_child_mappings(void)
{
	struct objhead *head, *globalhead;
	struct object *globalobj;
	unsigned int idx;

	/*
	 * init_object_lists(OBJ_LOCAL, child) copies head->destroy from
	 * the matching OBJ_GLOBAL head into every OBJ_LOCAL head.  The
	 * OBJ_GLOBAL OBJ_MMAP_* heads are wired to map_destructor_shared
	 * (setup_initial_mappings for ANON, mmap_fd for FILE/TESTFILE),
	 * which calls free_shared_str() -- the shared-heap allocator --
	 * on map->name.  But OBJ_LOCAL entries only borrow theirs (the
	 * global-pool clone in this routine points at the global entry's
	 * string, post_mmap at a static one), so the inherited destructor
	 * would free a string the global entry still owns and hand its
	 * slot back to the shared heap.
	 *
	 * Override the inherited destructor on ALL three local mmap
	 * pools to map_destructor, which frees no name.  The ANON path was
	 * the only one already covered; FILE and TESTFILE were latent
	 * until the post_munmap pool-type fix landed and started
	 * routing those entries to destroy_object() with their real
	 * head.  Both must land together: fixing one without the other
	 * turns a latent bug into a live crash class.
	 */
	head = get_objhead(OBJ_LOCAL, OBJ_MMAP_ANON);
	if (head == NULL)
		return;
	head->destroy = &map_destructor;
	head->dump = &map_dump;

	head = get_objhead(OBJ_LOCAL, OBJ_MMAP_FILE);
	if (head != NULL) {
		head->destroy = &map_destructor;
		head->dump = &map_dump;
	}

	head = get_objhead(OBJ_LOCAL, OBJ_MMAP_TESTFILE);
	if (head != NULL) {
		head->destroy = &map_destructor;
		head->dump = &map_dump;
	}

	globalhead = get_objhead(OBJ_GLOBAL, OBJ_MMAP_ANON);
	if (globalhead != NULL && globalhead->array != NULL) {
		/* Copy the initial mapping list to the child.
		 * Note we're only copying pointers here, the actual mmaps
		 * will be faulted into the child when they get accessed.
		 *
		 * Skip entries whose name pointer is bogus.  See child #9 spawn
		 * crash where m->name had been overwritten with 0x610000.  The
		 * iteration bound is provided by for_each_obj (array_capacity);
		 * no additional cap is needed.
		 */
		for_each_obj(globalhead, globalobj, idx) {
			struct map *m = &globalobj->map;
			struct object *newobj;

			if (m->name == NULL) {
				outputerr("init_child_mappings: skipping global map with NULL name\n");
				continue;
			}

			newobj = alloc_object();
			newobj->map.ptr = m->ptr;
			newobj->map.name = m->name;
			newobj->map.size = m->size;
			newobj->map.tracked_size = m->tracked_size;
			newobj->map.huge_size = m->huge_size;
			newobj->map.prot = m->prot;
			newobj->map.flags = m->flags;
			newobj->map.fd = m->fd;
			/* We leave type as 'INITIAL' until we change the mapping
			 * by mprotect/mremap/munmap etc..
			 */
			newobj->map.type = INITIAL_ANON;
			/*
			 * Borrowed VMA -- see clone_global_mmap_pool() above
			 * and struct map's owns_vma comment.  The global
			 * setup_initial_mappings() ANON entry we cloned from
			 * is the sole owner; pruning this clone must not munmap
			 * the still-live VMA the global source (and any sibling
			 * child that also cloned from it) points at.
			 */
			newobj->map.owns_vma = false;
			add_object(newobj, OBJ_LOCAL, OBJ_MMAP_ANON);
		}

		/*
		 * Seed the OBJ_LOCAL FILE and TESTFILE pools from their
		 * OBJ_GLOBAL snapshots too.  get_map_handle() picks the sub-pool
		 * uniformly from {ANON, FILE, TESTFILE}; without these clones
		 * two thirds of OBJ_LOCAL draws return NULL until lazy mmap
		 * shapes happen to add entries, which only the 1/8 file-fd path
		 * does for FILE and nothing does for TESTFILE.  Propagate the
		 * source m->type (MMAPED_FILE for both pools today) rather than
		 * forcing INITIAL_ANON so consumers can tell file mappings apart.
		 */
		clone_global_mmap_pool(OBJ_MMAP_FILE);
		clone_global_mmap_pool(OBJ_MMAP_TESTFILE);
	}

	/*
	 * Install the LOCAL prune cap AFTER seeding.  Setting max_entries
	 * before the clones would let add_object()'s per-insert
	 * prune_objects() hook fire once num_entries crossed the cap: the
	 * OBJ_GLOBAL OBJ_MMAP_ANON seed alone is 11 prot/flags variants x
	 * 9 mapping_sizes[] entries = 99 objects (plus optional hugetlb)
	 * versus a 64-entry cap, so the ONE_IN(10) prune gate would fire
	 * several times during init and evict a fraction of the initial
	 * diversity we just copied in.  Deferring the cap install lets the
	 * full seed land untouched; the cap still bounds fuzz-created
	 * post_mmap() growth thereafter, which is what it was added for.
	 */
	head = get_objhead(OBJ_LOCAL, OBJ_MMAP_ANON);
	if (head != NULL)
		head->max_entries = MMAP_LOCAL_MAX_ENTRIES;
	head = get_objhead(OBJ_LOCAL, OBJ_MMAP_FILE);
	if (head != NULL)
		head->max_entries = MMAP_LOCAL_MAX_ENTRIES;
	head = get_objhead(OBJ_LOCAL, OBJ_MMAP_TESTFILE);
	if (head != NULL)
		head->max_entries = MMAP_LOCAL_MAX_ENTRIES;
}

/*
 * Set up an OBJ_GLOBAL mmap object for an fd we already opened.
 */
void mmap_fd(int fd, const char *name, size_t len, int prot, enum objecttype type)
{
	struct objhead *head;
	struct object *obj;
	off_t offset;
	int retries = 0;

	/*
	 * Create an MMAP of the same fd.  Every caller is a provider's
	 * .init, run in the parent before fork, so the obj struct
	 * alloc_object() takes from the parent's heap reaches each child
	 * at the same address through the fork.  The name goes on the
	 * shared heap because map_destructor_shared() releases an
	 * OBJ_GLOBAL entry's name with free_shared_str().
	 */
	obj = alloc_object();
	if (obj == NULL)
		return;
	obj->map.name = alloc_shared_strdup(name);
	if (obj->map.name == NULL) {
		deferred_free_enqueue(obj);
		return;
	}
	obj->map.size = len;

retry_mmap:
	if (len == 0) {
		offset = 0;
		obj->map.size = page_size;
	} else
		offset = (obj->map.size > 0 ? rnd_modulo_u64(obj->map.size) : 0) & PAGE_MASK;

	obj->map.prot = prot;
	obj->map.fd = fd;
	obj->map.type = MMAPED_FILE;
	obj->map.owns_vma = true;
	/*
	 * Capture the flags word into a local before mmap() so the actual
	 * flags used for this mapping are stored on the obj.  Calling
	 * get_rand_mmap_flags() inline as the mmap() arg threw the bits
	 * away, leaving obj->map.flags at zero for every entry seeded
	 * through this path -- map_dump() and any flag-aware consumer
	 * then saw shared / hugetlb mappings as plain private ones.
	 * Mirrors the alloc_zero_map() pattern in mm/maps-initial.c.
	 * The draw can carry MAP_ANONYMOUS, or the MAP_DROPPABLE type,
	 * which forces it, and either maps no file at all: the entry would
	 * record an anonymous mapping as the fd's. */
	{
		int mmap_flags = (int) get_rand_mmap_flags() & ~MAP_ANONYMOUS;

		if ((mmap_flags & MAP_TYPE) == MAP_DROPPABLE)
			mmap_flags = (mmap_flags & ~MAP_TYPE) | MAP_PRIVATE;
		obj->map.flags = mmap_flags;
		obj->map.huge_size = mmap_huge_size(mmap_flags, fd);
		obj->map.ptr = mmap(NULL, obj->map.size, prot, mmap_flags,
				    fd, offset);
	}
	if (obj->map.ptr == MAP_FAILED) {
		int err = errno;

		/*
		 * No flags draw maps a file with no ->mmap, as most of
		 * procfs, sysfs and /dev are (ENODEV), nor one opened
		 * write-only, as every mapping needs the file readable
		 * (EACCES).  Any other refusal may be the draw's.
		 */
		retries++;
		if (retries == 100 || err == ENODEV ||
		    (err == EACCES &&
		     (fcntl(fd, F_GETFL) & O_ACCMODE) == O_WRONLY)) {
			free_shared_str(obj->map.name);
			obj->map.name = NULL;
			deferred_free_enqueue(obj);
			obj = NULL;
			return;
		} else
			goto retry_mmap;
	}

	/*
	 * obj->map.size currently records the length passed to mmap():
	 * for len > 0 the caller-supplied length, for len == 0 a forced
	 * page_size used only to give the obj a non-NULL ptr for type
	 * tracking.  Neither value is bounded against the chosen fd's
	 * actual backing extent.
	 *
	 * For len > 0 the offset above is a random page-aligned multiple
	 * in [0, len); the kernel happily creates a VMA covering pages
	 * past EOF when offset + len > st_size, but accessing those pages
	 * SIGBUSes with BUS_ADRERR.  For len == 0 we have no walkable
	 * extent at all -- the one-page mmap exists only as a handle.
	 *
	 * dirty_random_mapping (and other consumers that walk obj->map.size
	 * bytes from obj->map.ptr) burn the child on the first unbacked
	 * page, so clamp the recorded size to the in-bounds extent.  fstat
	 * failure or an empty regular file leaves no walkable pages -- gate
	 * downstream walkers off with size 0.  mmap_fd is reached only from
	 * regular-file paths, so st_size == 0 means a genuinely empty file
	 * (the special-fd carve-out used by post_mmap does not apply here).
	 */
	if (len == 0) {
		obj->map.size = 0;
	} else {
		struct stat st;

		if (fstat(fd, &st) != 0 || st.st_size == 0) {
			obj->map.size = 0;
		} else {
			off_t backed = (off_t) st.st_size - (off_t) offset;

			obj->map.offset = (unsigned long) offset;
			obj->map.dev = st.st_dev;
			obj->map.ino = st.st_ino;
			if (backed <= 0)
				obj->map.size = 0;
			else if ((unsigned long) backed < obj->map.size)
				obj->map.size = (unsigned long) backed & PAGE_MASK;
		}
	}

	/*
	 * A zero-clamped entry has no walkable extent and would only be
	 * rejected by every get_map_handle() consumer.  Drop it at the
	 * seed site instead of polluting the pool, and its VMA with it, as
	 * far as a hugetlb one runs on (map_vma_len()).
	 */
	if (obj->map.size == 0) {
		munmap(obj->map.ptr, map_vma_len(len > 0 ? len : page_size,
						 obj->map.huge_size));
		free_shared_str(obj->map.name);
		obj->map.name = NULL;
		deferred_free_enqueue(obj);
		return;
	}

	/*
	 * Record the actual VMA extent the kernel mapped (len), not the
	 * fstat-clamped consumer-walkable extent in obj->map.size.  The clamp
	 * above shrinks map->size to the in-bounds backed region so dirty
	 * walkers stay inside real backing, but the kernel's VMA still covers
	 * the full `len' the mmap() call requested.  Defensive bookkeeping
	 * needs to know about the VMA extent: fuzzed kernel writes that land
	 * anywhere inside the VMA (past the backed tail included, where they
	 * SIGBUS rather than corrupt) must be recognised by
	 * range_overlaps_shared(), and the matching untrack at destroy time
	 * must release the same extent or the bitmap bits the tail claimed
	 * survive past munmap.  Length parity between this track call and the
	 * untrack in map_destructor_shared is enforced by both reading from
	 * obj->map.tracked_size.
	 */
	obj->map.tracked_size = len;
	track_shared_region_vma((unsigned long)obj->map.ptr, len,
				map_vma_len(len, obj->map.huge_size));

	head = get_objhead(OBJ_GLOBAL, type);
	if (head != NULL) {
		head->dump = &map_dump;
		head->destroy = &map_destructor_shared;
	}

	add_object(obj, OBJ_GLOBAL, type);
	return;
}
