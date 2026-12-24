#include <stdbool.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/vfs.h>
#include <linux/magic.h>

#include "arch.h"
#include "child.h"
#include "maps.h"
#include "rnd.h"
#include "shm.h"
#include "utils.h"

/* used in several sanitise_* functions. */
struct map * common_set_mmap_ptr_len(enum objecttype *out_type)
{
	struct syscallrecord *rec;
	struct map *map;
	struct childdata *child = this_child();

	if (out_type != NULL)
		*out_type = OBJ_NONE;

	rec = &child->syscall;
	map = (struct map *) rec->a1;
	if (map == NULL) {
		rec->a1 = 0;
		rec->a2 = 0;
		return NULL;
	}

	/*
	 * ARG_MMAP plumbed a struct map * into rec->a1 at args-generation
	 * time, but a sibling kernel-write to childdata.syscall.a1 can
	 * replace it with a fuzzed value before we get here.  Validate the
	 * shape before the map->ptr / map->size derefs below; an unmapped
	 * or non-canonical pointer would SEGV the consumer (mincore,
	 * mremap, madvise, mlock, munlock, mbind, getrandom, ...).  Mirror
	 * the failure mode of the NULL path so existing callers' NULL
	 * short-circuits handle it cleanly.
	 */
	if (looks_like_corrupted_ptr(rec, map)) {
		outputerr("common_set_mmap_ptr_len: rejected suspicious map=%p (pid-scribbled?)\n",
			  map);
		rec->a1 = 0;
		rec->a2 = 0;
		return NULL;
	}

	rec->a1 = (unsigned long) map->ptr;
	if (map->size == 0) {
		rec->a2 = 0;
	} else {
		rec->a2 = rnd_modulo_u64(map->size);
		rec->a2 &= PAGE_MASK;
	}

	/*
	 * Resolve which OBJ_LOCAL OBJ_MMAP_* pool this obj actually lives
	 * in.  destroy_object() in post_munmap's WHOLE branch needs the
	 * matching head to satisfy its head->array[idx] == obj invariant
	 * -- a hard-coded OBJ_MMAP_ANON destroys nothing when the entry
	 * came from FILE/TESTFILE, leaving an obj that points at unmapped
	 * memory in the pool for the next consumer to walk into.
	 *
	 * obj->obj_type is stamped by add_object() and would be a faster
	 * read, but a wild rec->a1 that passes looks_like_corrupted_ptr
	 * could still point at the embedded map field of a non-mmap obj
	 * whose stamped tag would then mislead us.  Walking the three
	 * mmap pools and matching the obj pointer is the ground-truth
	 * check: a no-match leaves *out_type at OBJ_NONE so the caller
	 * declines to destroy.
	 */
	if (out_type != NULL) {
		struct object *want = container_of(map, struct object, map);
		static const enum objecttype map_pool_types[3] = {
			OBJ_MMAP_ANON, OBJ_MMAP_FILE, OBJ_MMAP_TESTFILE,
		};
		unsigned int i;
		/* Cumulative objects visited across the
		 * three-pool walk this call.  Bumped per-iteration
		 * inside for_each_obj, accumulated locally so the
		 * shared counter pays exactly one RELAXED add per
		 * call instead of one per object visited. */
		unsigned long scanned = 0;

		for (i = 0; i < 3; i++) {
			struct objhead *head;
			struct object *obj;
			unsigned int idx;

			head = get_objhead(OBJ_LOCAL, map_pool_types[i]);
			if (head == NULL || head->array == NULL)
				continue;

			for_each_obj(head, obj, idx) {
				scanned++;
				if (obj == want) {
					*out_type = map_pool_types[i];
					goto type_resolved;
				}
			}
		}
type_resolved:
		/* Bump even on a miss: the walk still cost the
		 * objects it visited, and the miss-rate (1 - hits /
		 * calls) is itself a signal that the slot was
		 * scribbled / pre-clamped / from a non-MMAP pool. */
		__atomic_add_fetch(&shm->stats.maps.type_resolution_calls,
				   1, __ATOMIC_RELAXED);
		__atomic_add_fetch(&shm->stats.maps.type_resolution_scan_length_sum,
				   scanned, __ATOMIC_RELAXED);
		if (*out_type != OBJ_NONE)
			__atomic_add_fetch(&shm->stats.maps.type_resolution_hits,
					   1, __ATOMIC_RELAXED);
	}

	return map;
}

/*
 * The pages a call's (addr, len) slots have the kernel act on.  munmap,
 * mprotect, madvise and the like refuse an unaligned start and a range
 * whose page-rounded end wraps, do nothing with a length of 0, and act on
 * [addr, addr + PAGE_ALIGN(len)) otherwise (do_vmi_munmap(),
 * do_mprotect_pkey(), check_input_range() and madvise_do_behavior()).
 * remap_file_pages() rounds the start and the length down to whole pages
 * instead, refuses a range that is then empty or whose end wraps, and acts
 * on [addr & PAGE_MASK, that + (len & PAGE_MASK)).  A compat call hands the
 * kernel the low 32 bits of each slot.
 */
bool map_range_pages(unsigned long addr, unsigned long len, bool compat,
		     bool round_down, struct page_span *pages)
{
	if (compat) {
		addr = (unsigned int) addr;
		len = (unsigned int) len;
	}

	if (round_down) {
		addr &= PAGE_MASK;
		len &= PAGE_MASK;
	} else {
		if ((addr & ~PAGE_MASK) || len > ULONG_MAX - (page_size - 1))
			return false;
		len = (len + page_size - 1) & PAGE_MASK;
	}

	pages->start = addr;
	pages->end = addr + len;
	return pages->end > addr;
}

/*
 * The huge page size a MAP_HUGETLB, SHM_HUGETLB or MFD_HUGETLB call gets
 * from @flags, which encode it the same way (HUGETLB_FLAG_ENCODE): the
 * size the encoded log names, or the kernel's default when it names none,
 * which /proc/meminfo reports as Hugepagesize and is read once.  0 when
 * there is no default to read.
 */
unsigned long hugetlb_flag_size(unsigned long flags)
{
	static unsigned long default_size;
	static bool default_read;
	unsigned int log = (flags >> MAP_HUGE_SHIFT) & MAP_HUGE_MASK;
	unsigned long kib;
	char line[128];
	FILE *f;

	if (log != 0)
		return 1UL << log;

	if (!default_read) {
		default_read = true;
		f = fopen("/proc/meminfo", "r");
		if (f != NULL) {
			while (fgets(line, sizeof(line), f) != NULL) {
				if (sscanf(line, "Hugepagesize: %lu kB", &kib) == 1) {
					if (kib <= ULONG_MAX / 1024)
						default_size = kib * 1024;
					break;
				}
			}
			fclose(f);
		}
	}
	return default_size;
}

/*
 * The huge page size the kernel rounds the length of an mmap() of @flags
 * over @fd up to (ksys_mmap_pgoff()): a hugetlbfs file's, whose f_bsize
 * fstatfs() reports, whatever the flags encode, or for an anonymous
 * MAP_HUGETLB the size its flags encode.  0 for any other mapping.
 */
unsigned long mmap_huge_size(unsigned long flags, int fd)
{
	unsigned long huge = 0;
	struct statfs sfs;

	if (!(flags & MAP_ANONYMOUS)) {
		if (fstatfs(fd, &sfs) == 0 && sfs.f_type == HUGETLBFS_MAGIC)
			huge = sfs.f_bsize;
	} else if (flags & MAP_HUGETLB) {
		huge = hugetlb_flag_size(flags);
	}
	return huge;
}

/*
 * How long the VMA of a mapping made @len bytes long is: the length rounded
 * up to the mapping's huge page size @huge (ksys_mmap_pgoff(), and mremap's
 * lengths alike in align_hugetlb()), or to a page for an ordinary mapping,
 * whose @huge is 0.  A @huge that is no power of two above a page, which no
 * hstate has, counts as 0: rounding short only leaves a munmap refused, but
 * rounding long takes whatever lies past the VMA.  ULONG_MAX when the
 * rounding wraps.
 */
unsigned long map_vma_len(unsigned long len, unsigned long huge)
{
	unsigned long granule = page_size;

	if (huge > page_size && (huge & (huge - 1)) == 0)
		granule = huge;
	if (len > ULONG_MAX - (granule - 1))
		return ULONG_MAX;
	return (len + granule - 1) & ~(granule - 1);
}

/*
 * A mapping made @size bytes long at @base has a VMA that runs on to the
 * next page boundary, so that is where its pages end.
 */
bool page_span_inside(const struct page_span *pages, unsigned long base,
		      unsigned long size)
{
	if (size > ULONG_MAX - (page_size - 1))
		return false;
	return pages->start >= base && pages->end >= pages->start &&
	       pages->end - base <= ((size + page_size - 1) & PAGE_MASK);
}

/*
 * A sanitiser that builds its range inside one pool mapping keeps it off
 * trinity's regions, but chain substitution can rewrite a numeric slot,
 * and a RedQueen pin any slot, after it has run, and the kernel acts on
 * the VMAs as far as the final range reaches, munmap's across holes
 * (do_vmi_munmap()).  A longer range reaches the next pool mapping, which
 * stays in the pool with pages its entry no longer describes, or
 * trinity's own regions.
 *
 * So the pages the final slots have the kernel act on have to lie inside
 * the mapping the sanitiser picked, as far as the kernel mapped it:
 * tracked_size is the length the VMA was made with, and size its walkable
 * part, which a file clamp lowers below it.  The larger of the two is
 * taken so that an entry whose tracked_size was never set falls back to
 * size, as map_destructor() does, and a hugetlb entry's VMA runs on from
 * there to a huge page boundary (map_vma_len()).
 *
 * The mapping comes from the call's own snapshot; with none, only a range
 * the kernel acts on nothing of passes.  A pass moves the snapshot's addr
 * and len to the slots as the kernel reads them, since the post handler
 * reads nothing else.  Each slot is read once, so a sibling's write to the
 * record cannot leave the snapshot holding a range other than the one
 * judged.
 */
bool map_range_vet(const struct syscallrecord *rec, struct map_range *range)
{
	unsigned long addr = rec->a1, len = rec->a2;
	struct page_span pages;
	const struct map *map;

	if (rec->do32bit) {
		addr = (unsigned int) addr;
		len = (unsigned int) len;
	}

	if (map_range_pages(addr, len, false, false, &pages)) {
		if (range == NULL)
			return false;
		map = range->map;
		if (is_corrupt_ptr_shape(map) ||
		    !page_span_inside(&pages, (unsigned long) map->ptr,
				      map_vma_len(map->tracked_size > map->size ?
						  map->tracked_size : map->size,
						  map->huge_size)))
			return false;
	}

	if (range != NULL) {
		range->addr = addr;
		range->len = len;
	}
	return true;
}
