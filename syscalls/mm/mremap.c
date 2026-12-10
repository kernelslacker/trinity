/*
 * asmlinkage unsigned long sys_mremap(unsigned long addr,
 *   unsigned long old_len, unsigned long new_len,
 *   unsigned long flags, unsigned long new_addr)
 *
 * The old range stays inside the pool mapping the sanitiser picked, and a
 * fixed move goes where it vetted, final slots included (vet_final_mremap()).
 * A call that worked retires the mapping's entry, as a munmap does, and an
 * entry that owns its VMA has what the call returned unmapped.
 */

#include <sys/mman.h>
#include "arch.h"
#include "maps.h"
#include "random.h"
#include "rnd.h"
#include "sanitise.h"
#include "shm.h"
#include "trinity.h"
#include "utils.h"

#include "kernel/mman.h"
static const unsigned long alignments[] = {
	MB(1), MB(2), MB(4), MB(4),
	MB(10), MB(100),
	GB(1), GB(2), GB(4),
};

/*
 * Flag-combo coverage for rec->a4.  ARG_LIST's bitmask draw across
 * { MAYMOVE, FIXED, DONTUNMAP } leaves the in-place-resize combo (0)
 * unreachable and routinely produces invalid combos (FIXED without
 * MAYMOVE, DONTUNMAP without MAYMOVE) that bounce off -EINVAL.
 * Override with a bias-weighted pick: ~70% valid combos so the
 * success paths get exercised, ~20% keep the ARG_LIST draw for
 * long-tail invalids, ~10% explicit invalids so the validation
 * path stays warm.
 */
static const unsigned long mremap_valid_combos[] = {
	0,
	MREMAP_MAYMOVE,
	MREMAP_MAYMOVE | MREMAP_FIXED,
	MREMAP_MAYMOVE | MREMAP_DONTUNMAP,
	MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP,
};

static const unsigned long mremap_invalid_combos[] = {
	MREMAP_FIXED,
	MREMAP_DONTUNMAP,
	MREMAP_FIXED | MREMAP_DONTUNMAP,
};

/*
 * Snapshot of the mremap call the sanitiser built: the old range in the
 * mapping it picked, which the post handler retires, and the new length,
 * flags and target, which vet_final_mremap() holds a fixed move to.
 * Captured at sanitise time, its range moved to the final slots at
 * dispatch, and consumed by the post handler.  Lives in rec->post_state,
 * a slot the syscall ABI does not expose, so a sibling syscall scribbling
 * rec->aN between the syscall returning and the post handler running
 * cannot retarget the retirement at another range or at an unrelated heap
 * allocation that the existing corruption guard cannot tell apart from a
 * real-but-wrong map pointer.
 */
#define MREMAP_POST_STATE_MAGIC	0x4D52454D5F4D4147UL	/* "MREM_MAG" */
struct mremap_post_state {
	unsigned long magic;
	struct map_range range;
	/* The sanitiser's, which vet_final_mremap() holds a fixed move to,
	 * then the final slot as the kernel reads it: the length of the
	 * mapping a call that worked returned, but for the huge page
	 * rounding below. */
	unsigned long new_len;
	unsigned long flags;
	unsigned long new_addr;
	/* The OBJ_MMAP_* pool the mapping's entry is in, as munmap's
	 * snapshot has it (struct munmap_post_state). */
	unsigned long type;
	/* The mapping's huge page size (struct map's huge_size), which the
	 * kernel rounds new_len up to for the mapping it returns. */
	unsigned long huge_size;
	/* Whether the call leaves the old range mapped, which only the
	 * final slots say: a DONTUNMAP move, or an old_len of 0, which
	 * duplicates a shared mapping.  Set by vet_final_mremap(). */
	bool kept;
};

/*
 * The kernel acts on the old range first: a shrink unmaps its tail across
 * holes (shrink_vma()), a move takes every VMA in it (remap_move()).  So
 * it has to stay inside the mapping the sanitiser picked (see
 * map_range_vet()), which also keeps it off trinity's regions and the libc
 * heap: the sanitiser empties a range on them, and nothing rewrites a1
 * after it, as ARG_MMAP takes no substitute and the entry is never
 * re-executed.
 *
 * MREMAP_FIXED unmaps whatever lies at the target before it moves anything
 * there (mremap_to()), so a final call carrying it has to be the one the
 * sanitiser vetted, flags, new_len and new_addr alike; MREMAP_DONTUNMAP
 * alone only hints at the target (vrm_set_new_addr()).  A FIXED or MAYMOVE
 * bit the sanitiser did not draw is refused too, and a record with no
 * snapshot of ours drew none.  Refused rather than repaired, each slot
 * read once, as the kernel reads it: the low 32 bits for a compat call.
 * Shape, then ownership, then magic, as post_state_claim_owned() orders
 * them.  A pass records whether the call leaves the old range mapped, for
 * the post handler to unmap what an entry that owns its VMA keeps, and the
 * new length, which sets how long the mapping the call returns is.
 */
static int vet_final_mremap(struct syscallrecord *rec,
			    const struct syscallentry *entry __unused__)
{
	struct mremap_post_state *snap =
		(struct mremap_post_state *) rec->post_state;
	unsigned long mask = rec->do32bit ? UINT_MAX : ULONG_MAX;
	unsigned long new_len = rec->a3 & mask, flags = rec->a4 & mask;
	unsigned long drawn = 0;
	struct map_range *range = NULL;
	struct page_span span;

	if (!is_corrupt_ptr_shape(snap) && post_state_is_owned(snap) &&
	    snap->magic == MREMAP_POST_STATE_MAGIC) {
		range = &snap->range;
		drawn = snap->flags & mask;
	}

	/* A FIXED bit past the first test was drawn, so snap is ours. */
	if ((flags & ~drawn & (MREMAP_FIXED | MREMAP_MAYMOVE)) ||
	    ((flags & MREMAP_FIXED) &&
	     (flags != drawn || new_len != (snap->new_len & mask) ||
	      ((rec->a5 ^ snap->new_addr) & mask))) ||
	    !map_range_vet(rec, range)) {
		outputerr("arg-coupling: mremap rejected: the old range leaves the mapping sanitise picked, or the move is not one it vetted\n");
		return -1;
	}
	if (range != NULL) {
		snap->kept = (flags & MREMAP_DONTUNMAP) ||
			     !map_range_pages(range->addr, range->len, false,
					      false, &span);
		snap->new_len = new_len;
	}
	return 0;
}

static void sanitise_mremap(struct syscallrecord *rec)
{
	struct mremap_post_state *snap;
	enum objecttype map_type = OBJ_NONE;
	struct map *map;
	unsigned long newaddr = 0;

	/*
	 * Clear post_state up front so an early return below leaves the
	 * post handler with a NULL snapshot to bail on rather than a stale
	 * pointer carried over from an earlier syscall on this record.
	 */
	rec->post_state = 0;

	map = common_set_mmap_ptr_len(&map_type);
	if (map == NULL) {
		/* No mapping available; stash NULL for post_mremap to skip.
		 * With no snapshot, vet_final_mremap() refuses a move, so
		 * the move bits ARG_LIST drew go too: a refusal is left to
		 * mean a rewrite happened. */
		rec->a4 &= ~(unsigned long) (MREMAP_FIXED | MREMAP_MAYMOVE);
		rec->a6 = 0;
		return;
	}

	/* A compat call's old range has to fit the 32 bits the kernel reads
	 * of each slot, or it is emptied as one over trinity's regions is. */
	if (RANGE_OVERLAPS_SHARED_AUDITED("mremap-old", rec->a1, rec->a2) ||
	    range_overlaps_libc_heap(rec->a1, rec->a2) ||
	    (rec->do32bit && (rec->a1 > UINT_MAX || rec->a2 > UINT_MAX))) {
		rec->a1 = 0;
		rec->a2 = 0;
	}

	rec->a3 = map->size;

	/* Sometimes request a different size */
	switch (rnd_modulo_u32(4)) {
	case 0: break;	/* same size */
	case 1: rec->a3 /= 2; break;	/* shrink */
	case 2: rec->a3 *= 2; break;	/* grow */
	case 3: rec->a3 = page_size * (1 + rnd_modulo_u32(16)); break;	/* random pages */
	}

	/*
	 * Page-align new_len.  An odd-page map->size makes the shrink case
	 * land on 1.5 * page_size and mremap returns -EINVAL before any
	 * interesting split/merge logic runs.  Round up so we still ask for
	 * at least the selected size.
	 */
	rec->a3 = (rec->a3 + page_size - 1) & PAGE_MASK;

	{
		unsigned int r = rnd_modulo_u32(10);

		if (r < 7)
			rec->a4 = RAND_ARRAY(mremap_valid_combos);
		else if (r < 9)
			;	/* keep ARG_LIST-picked value for long tail */
		else
			rec->a4 = RAND_ARRAY(mremap_invalid_combos);
	}

	if (rec->a4 & MREMAP_FIXED) {
		unsigned long align = RAND_ARRAY(alignments);
		/* Half the width of the call's word, less one: a native
		 * target spreads to 512 GiB, a compat one stays under what
		 * its 32-bit slot carries, past which the call loses
		 * MREMAP_FIXED. */
		unsigned int shift =
			((rec->do32bit ? sizeof(int) : sizeof(long)) * 4) - 1;
		unsigned long huge, unmapped;

		newaddr = RAND_BYTE();
		newaddr <<= shift;
		newaddr |= align;
		newaddr &= ~(align - 1);

		/*
		 * A hugetlb source has the kernel round new_len up to its
		 * huge page size before the target is unmapped, and refuse
		 * a target that size does not divide (align_hugetlb()).
		 * For a source that is one mapping, the largest power of
		 * two dividing newaddr bounds that size, so the target is
		 * checked as far as new_len rounded up to it.  A move-only
		 * call whose old range runs from an ordinary VMA into a
		 * hugetlb one escapes the bound: each VMA moves to its own
		 * offset from newaddr (remap_move()), which the huge page
		 * size has to divide rather than newaddr.  But the old range
		 * is built inside one pool entry, so that takes an entry
		 * that no longer describes its mapping.
		 */
		huge = newaddr & -newaddr;
		unmapped = rec->a3 > ULONG_MAX - (huge - 1) ? ULONG_MAX :
			   (rec->a3 + huge - 1) & ~(huge - 1);

		/* MREMAP_FIXED unmaps any prior mapping at [newaddr,
		 * newaddr + unmapped) before placing the relocated
		 * mapping there.  Reject if that range overlaps a
		 * trinity-owned shared region — otherwise we silently
		 * unmap our own bookkeeping — or trinity's own image,
		 * whose text a non-PIE build loads at these low
		 * addresses.  A compat call's kernel would truncate a
		 * target its slots cannot carry to one nobody checked. */
		if (RANGE_OVERLAPS_SHARED_AUDITED("mremap-new", newaddr, unmapped) ||
		    range_overlaps_libc_heap(newaddr, unmapped) ||
		    range_overlaps_image(newaddr, unmapped) ||
		    (rec->do32bit && (newaddr > UINT_MAX || rec->a3 > UINT_MAX))) {
			rec->a4 &= ~MREMAP_FIXED;
			newaddr = 0;
		}
	}

	rec->a5 = newaddr;

	/* Stash map pointer in unused arg slot for post callback. */
	rec->a6 = (unsigned long) map;

	/*
	 * Diagnostic: pin slips where range_overlaps_libc_heap() passed
	 * either the old addr or the MREMAP_FIXED new addr but a fresh
	 * sbrk(0) right here proves the addr lies inside the live brk
	 * arena.  Pure observability.
	 */
	log_mm_syscall_post_gate_heap_slip("mremap-old", rec->a1, rec->a2,
					   rec->a4);
	if (rec->a4 & MREMAP_FIXED)
		log_mm_syscall_post_gate_heap_slip("mremap-new", newaddr,
						   rec->a3, rec->a4);

	/*
	 * Snapshot the inputs the post handler reads.  Without this the
	 * post handler reads rec->a1, rec->a2 and rec->a6 at post-time,
	 * when a sibling syscall may have scribbled the slots.  rec->a6 is
	 * already corruption-guarded against pid scribbles, but
	 * looks_like_corrupted_ptr() cannot tell a real-but-wrong heap
	 * address from a real map pointer, so a foreign-heap stomp slips
	 * the guard and the retirement lands in someone else's
	 * allocation.  The new length, the flags and the target are kept
	 * as vetted for vet_final_mremap(), and the mapping's huge page size
	 * for the unmap of what the call returns.  post_state is private to
	 * the post handler and that hook.
	 * post_state_install pairs the rec->post_state assign with the
	 * ownership-table register so the observable window between the
	 * two is closed; post_mremap() will then gate the snap through
	 * post_state_claim_owned() and prove ownership before
	 * dereferencing any field.
	 */
	snap = zmalloc_tracked(sizeof(*snap));
	snap->magic      = MREMAP_POST_STATE_MAGIC;
	snap->range.map  = map;
	snap->range.addr = rec->a1;
	snap->range.len  = rec->a2;
	snap->new_len    = rec->a3;
	snap->flags      = rec->a4;
	snap->new_addr   = rec->a5;
	snap->type       = (unsigned long) map_type;
	snap->huge_size  = map->huge_size;
	post_state_install(rec, snap);
}

/*
 * Unmap what a call that worked returned: a mapping the call made or the
 * old range left where it was, new_len bytes at the address, which for a
 * hugetlb mapping, of huge page size @huge, the kernel rounded up to that
 * (align_hugetlb()) and which then starts on a huge page boundary.  The
 * address is read from the record, which a stray write can reach, so a
 * range that does not start on such a boundary or wraps, or that lies on a
 * tracked region, the heap or trinity's image, is not one the call made and
 * stays.  So does a hugetlb one past 4 GiB, as retire_holed_map() leaves a
 * VMA that long, the length a stray write to a huge page size could ask for.
 */
static void unmap_returned(unsigned long addr, unsigned long new_len,
			   unsigned long huge)
{
	struct page_span pages;
	unsigned long len = map_vma_len(new_len, huge);

	if ((huge != 0 && len > GB(4UL)) || map_vma_len(addr, huge) != addr ||
	    !map_range_pages(addr, len, false, false, &pages))
		return;
	len = pages.end - pages.start;
	if (RANGE_OVERLAPS_SHARED_AUDITED("mremap-ret", pages.start, len) ||
	    range_overlaps_libc_heap(pages.start, len) ||
	    range_overlaps_image(pages.start, len))
		return;
	munmap((void *) pages.start, len);
}

/*
 * A remap that worked took the old range out of the VMA the entry
 * describes, moved or resized, all of it or a prefix, and the entry's
 * single (ptr, size) cannot say what is left, so the entry is retired as
 * a munmap's is (see retire_holed_map()): one that owns its VMA unmaps the
 * rest of it at once, and a borrowed clone marks its global source, so a
 * refill does not clone that back with its prefix gone.  A call that left
 * the old range mapped, DONTUNMAP or an old_len of 0, has the owner unmap
 * all of it.  The mapping the kernel returned stays out of the pools, and
 * the owner unmaps that too: retire_holed_map() counts the old range as
 * what the call took, so a shrink's head, a resize that changed nothing, a
 * grow's old range and extension, and the piece a move made, would stay
 * mapped to no entry for the rest of the child's life.
 */
static void post_mremap(struct syscallrecord *rec)
{
	struct mremap_post_state *snap;
	struct map *map;
	void *ptr = (void *) rec->retval;
	bool owned;

	/*
	 * Canonical SNAPSHOT_OWNED bracket: shape -> ownership -> magic,
	 * in that order.  The helper has already cleared rec->post_state,
	 * emitted any outputerr() diagnostic, and bumped the corruption
	 * counter on failure -- callers just early-return on NULL.
	 */
	snap = post_state_claim_owned(rec, MREMAP_POST_STATE_MAGIC, __func__);
	if (snap == NULL)
		return;

	map = snap->range.map;

	if (ptr == MAP_FAILED || map == NULL)
		goto out_free;

	/*
	 * Defense in depth: even with the post_state snapshot, a wholesale
	 * stomp could rewrite the snapshot's inner map field.  Reject a
	 * pid-scribbled map before deref.
	 */
	if (looks_like_corrupted_ptr(rec, map)) {
		outputerr("post_mremap: rejected suspicious map=%p (post_state-scribbled?)\n",
			  (void *) map);
		goto out_free;
	}

	/* Read first: the retirement can free the entry. */
	owned = map->owns_vma;
	retire_holed_map(map, (enum objecttype) snap->type,
			 snap->range.addr, snap->range.len, snap->kept);
	if (owned)
		unmap_returned((unsigned long) ptr, snap->new_len,
			       snap->huge_size);

	/*
	 * Oracle: a successful mremap return must be page-aligned.
	 * mremap may return the same address it received (no MREMAP_FIXED,
	 * no resize-to-move) or a freshly placed address; either way the
	 * kernel ABI requires a PAGE_SIZE-aligned base.
	 */
	if ((unsigned long) ptr & (page_size - 1)) {
		output(0, "mremap oracle: returned addr %p is not page-aligned (page_size=%u)\n",
		       ptr, page_size);
		__atomic_add_fetch(&shm->stats.oracle.mmap_oracle_anomalies, 1,
				   __ATOMIC_RELAXED);
	}

out_free:
	post_state_release(rec, snap);
}

static unsigned long mremap_flags[] = {
	MREMAP_MAYMOVE, MREMAP_FIXED, MREMAP_DONTUNMAP,
};

struct syscallentry syscall_mremap = {
	.name = "mremap",
	.num_args = 5,
	.sanitise = sanitise_mremap,
	.vet_final = vet_final_mremap,
	.argtype = { [0] = ARG_MMAP, [1] = ARG_LEN, [2] = ARG_LEN, [3] = ARG_LIST },
	.argname = { [0] = "addr", [1] = "old_len", [2] = "new_len", [3] = "flags", [4] = "new_addr" },
	.arg_params[3].list = ARGLIST(mremap_flags),
	.group = GROUP_VM,
	.post = post_mremap,
	.rettype = RET_ADDRESS,
	.flags = AVOID_REEXEC | REEXEC_SANITISE_OK,
};
