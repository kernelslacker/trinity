/*
 * SYSCALL_DEFINE6(mmap, unsigned long, addr, unsigned long, len,
	unsigned long, prot, unsigned long, flags,
	unsigned long, fd, unsigned long, offset)
 *
 * sys_mmap2 (unsigned long addr, unsigned long len, int prot, int flags, int fd, long pgoff)
 *
 * A MAP_FIXED that replaces is the one the sanitiser vetted, final slots
 * included (vet_final_mmap()), and most are aimed into a mapping the child
 * made, whose entry the post handler retires.
 */
#include <stdint.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <string.h>
#include "maps.h"
#include "sanitise.h"
#include "shm.h"
#include "arch.h"
#include "utils.h"
#include "hugepages.h"
#include "objects.h"
#include "random.h"
#include "tables.h"
#include "testfile.h"
#include "trinity.h"

#include "kernel/falloc.h"
#include "kernel/mman.h"
#ifndef MAP_SHARED_VALIDATE
#define MAP_SHARED_VALIDATE 0x03
#endif

#ifndef MAP_SYNC
#define MAP_SYNC 0x080000
#endif

#ifndef MAP_ABOVE4G
#define MAP_ABOVE4G 0x80
#endif

static void do_anon(struct syscallrecord *rec)
{
	/* no fd if anonymous mapping. */
	rec->a5 = -1;
	rec->a6 = 0;
}

/*
 * Type field lives in the low 4 bits (MAP_TYPE == 0x0f) of the mmap
 * flags word: exactly one of MAP_SHARED (0x01), MAP_PRIVATE (0x02),
 * MAP_SHARED_VALIDATE (0x03), or MAP_DROPPABLE (0x08).  Picking the
 * type is mutually exclusive — never OR these together.  The kernel's
 * switch (flags & MAP_TYPE) hits the default -EINVAL arm for any other
 * value in that field.
 */
unsigned long mmap_excl_flags[] = {
	MAP_SHARED, MAP_PRIVATE, MAP_SHARED_VALIDATE, MAP_DROPPABLE,
};

unsigned long get_rand_mmap_flags(void)
{
	unsigned long type, flags;

	const unsigned long mmap_flags[] = {
		MAP_FIXED, MAP_ANONYMOUS, MAP_GROWSDOWN, MAP_DENYWRITE,
		MAP_EXECUTABLE, MAP_LOCKED, MAP_NORESERVE, MAP_POPULATE,
		MAP_NONBLOCK, MAP_STACK, MAP_HUGETLB, MAP_UNINITIALIZED,
		MAP_FIXED_NOREPLACE,
#ifdef __x86_64__
		MAP_32BIT,
		MAP_ABOVE4G,
#endif
	};

	type = RAND_ARRAY(mmap_excl_flags);
	flags = type;
	if (RAND_BOOL())
		flags |= set_rand_bitmask(ARRAY_SIZE(mmap_flags), mmap_flags);

	/*
	 * MAP_SYNC is only accepted when the type bit is MAP_SHARED_VALIDATE.
	 * MAP_SHARED|MAP_SYNC returns -EOPNOTSUPP and MAP_PRIVATE|MAP_SYNC
	 * returns -EINVAL, so don't waste calls generating those paths from
	 * the modifier array — gate MAP_SYNC on the picked type.
	 */
	if (type == MAP_SHARED_VALIDATE && RAND_BOOL())
		flags |= MAP_SYNC;

	/*
	 * MAP_DROPPABLE has no file-backed arm — the kernel takes the
	 * MAP_DROPPABLE case in switch (flags & MAP_TYPE) and requires
	 * MAP_ANONYMOUS, and it EINVALs when paired with MAP_LOCKED or
	 * MAP_HUGETLB.  Force the required bit and drop the two rejected
	 * modifiers so every draw exercises the VM_DROPPABLE path instead
	 * of dead-ending in -EINVAL.
	 */
	if (type == MAP_DROPPABLE) {
		flags |= MAP_ANONYMOUS;
		flags &= ~(unsigned long)(MAP_LOCKED | MAP_HUGETLB);
	}

	/*
	 * If MAP_HUGETLB ended up set, sometimes also encode a specific
	 * huge-page size into bits 26..31 via MAP_HUGE_SHIFT.  Without
	 * this the kernel always uses its default size, so MAP_HUGE_2MB,
	 * MAP_HUGE_1GB, etc. never get exercised through the fuzzer.
	 */
	if ((flags & MAP_HUGETLB) && RAND_BOOL())
		flags |= pick_random_huge_size_encoding();

	return flags;
}

/*
 * A page range of a mapping the child made, which a MAP_FIXED call is aimed
 * at (aim_fixed_mmap()): the mapping's entry, NULL for a call aimed at
 * none, the OBJ_MMAP_* pool the entry is in, where the range starts, and
 * how long it is, the call's length rounded up to the huge page size of
 * what it maps.
 */
struct mmap_target {
	struct map *map;
	enum objecttype type;
	unsigned long start;
	unsigned long extent;
};

/*
 * The call the sanitiser vetted, for vet_final_mmap(): the slots that place
 * and size what a MAP_FIXED replaces, and for a call that takes its
 * arguments from a struct, every slot.  Kept for a call that replaces, or
 * that takes a struct, since no other call is held, with the range it was
 * aimed at, whose entry the post handler retires.  Lives in
 * rec->post_state, a slot the syscall ABI does not expose, so a rewrite of
 * rec->aN can move neither what the call is held to nor what is retired.
 * The post handler releases it, and .cleanup when no post handler runs.
 */
#define MMAP_POST_STATE_MAGIC	0x4D4D41505F564554UL	/* "MMAP_VET" */
struct mmap_post_state {
	unsigned long magic;
	unsigned long addr;
	unsigned long len;
	unsigned long prot;
	unsigned long flags;
	unsigned long fd;
	unsigned long off;
	struct mmap_target target;
};

/*
 * old_mmap()'s argument block: six 32-bit words, for i386 and for an
 * x86-64 compat call alike (struct mmap_arg_struct32).
 */
struct old_mmap_args {
	uint32_t addr, len, prot, flags, fd, offset;
};

/*
 * i386's mmap, and so an x86-64 compat call through the i386 table, is
 * old_mmap(): the kernel copies all six arguments from a struct at a1
 * (sys_old_mmap(), compat_sys_ia32_mmap()), which the sanitiser builds.
 */
static bool mmap_takes_arg_struct(const struct syscallrecord *rec,
				  const struct syscallentry *entry)
{
#if defined(__x86_64__)
	return rec->do32bit && !entry->is_mmap2;
#elif defined(__i386__)
	(void) rec;
	return !entry->is_mmap2;
#else
	(void) rec;
	(void) entry;
	return false;
#endif
}

/*
 * MAP_FIXED unmaps whatever lies in the range before it maps there
 * (mmap_region()), and the sanitiser vets that range, but a rewrite after
 * it can move or grow it: chain substitution puts a return value in the
 * address (ARG_UNDEFINED) or the length, a RedQueen pin a constant in any
 * slot.  So a final call whose flags replace, MAP_FIXED without
 * MAP_FIXED_NOREPLACE (do_mmap()), has to be the one the sanitiser vetted
 * in every slot that places or sizes the range: address, length, flags,
 * and a file mapping's fd, as a huge page flag or a hugetlbfs file rounds
 * the length up (ksys_mmap_pgoff()).  A MAP_FIXED it did not draw, or with
 * no snapshot of ours, is refused too.  A call that takes its arguments
 * from a struct at a1 is held to the struct the sanitiser built, any other
 * pointer handing the kernel six arguments nobody vetted, which may well
 * carry MAP_FIXED, and every other slot to what the struct holds, since
 * the post handler records the mapping from the slots.  Refused rather
 * than repaired, each slot read as the kernel reads it, the low 32 bits
 * for a compat call.  Shape, then ownership, then magic, as
 * post_state_claim_owned() orders them.
 */
static int vet_final_mmap(struct syscallrecord *rec,
			  const struct syscallentry *entry)
{
	struct mmap_post_state *snap =
		(struct mmap_post_state *) rec->post_state;
	unsigned long mask = rec->do32bit ? UINT_MAX : ULONG_MAX;
	unsigned long flags = rec->a4 & mask;
	bool arg_struct = mmap_takes_arg_struct(rec, entry);

	if (!arg_struct &&
	    (!(flags & MAP_FIXED) || (flags & MAP_FIXED_NOREPLACE)))
		return 0;

	if (!is_corrupt_ptr_shape(snap) && post_state_is_owned(snap) &&
	    snap->magic == MMAP_POST_STATE_MAGIC &&
	    !((rec->a1 ^ snap->addr) & mask) &&
	    !((rec->a2 ^ snap->len) & mask) &&
	    flags == (snap->flags & mask) &&
	    (((flags & MAP_ANONYMOUS) && !arg_struct) ||
	     !((rec->a5 ^ snap->fd) & mask)) &&
	    (!arg_struct ||
	     (!((rec->a3 ^ snap->prot) & mask) &&
	      !((rec->a6 ^ snap->off) & mask))))
		return 0;

	outputerr("arg-coupling: %s rejected: MAP_FIXED replaces a range sanitise did not vet, or the slots are not the struct it built\n",
		  entry->name);
	return -1;
}

/*
 * A MAP_FIXED or MAP_FIXED_NOREPLACE call at the address 0 the sanitiser
 * starts from meets only cap_mmap_addr()'s -EPERM, as a child holds no
 * CAP_SYS_RAWIO.  So most are aimed at a page range of a mapping the child
 * made itself, an entry post_mmap() made, which owns its VMA and lies on no
 * tracked region: MAP_FIXED replaces that range, and MAP_FIXED_NOREPLACE
 * meets the -EEXIST of an occupied one.  As that is all a NOREPLACE call
 * meets there, half of those go to the boundary just past the mapping's
 * end instead, often free, where the call maps; an occupied range there
 * gets -EEXIST too, and no mapping of the child's is cut, so the call has
 * no target.  The range starts on a boundary of
 * the huge page size the kernel rounds the length up to, as a MAP_FIXED
 * hugetlb mapping must (hugetlb_get_unmapped_area()), and the length is
 * cut so that the rounded range ends inside the mapping: whatever lies
 * past it is no mapping of the child's to replace.  A hugetlb mapping is
 * passed over, as a range off its huge page boundaries cannot split it,
 * and for a compat call one that reaches past 4 GiB.  Every other entry of
 * the anon and file pools is as likely a pick as any.
 */
static void aim_fixed_mmap(struct syscallrecord *rec, struct mmap_target *target)
{
	static const enum objecttype pools[] = { OBJ_MMAP_ANON, OBJ_MMAP_FILE };
	unsigned long huge = mmap_huge_size(rec->a4, (int) rec->a5);
	/* The granule the kernel rounds the length up to. */
	unsigned long align = map_vma_len(page_size, huge);
	unsigned long base, end, first, start, room;
	struct object *pick = NULL;
	enum objecttype pick_type = OBJ_NONE;
	unsigned int i, seen = 0;

	for (i = 0; i < ARRAY_SIZE(pools); i++) {
		struct objhead *head = get_objhead(OBJ_LOCAL, pools[i]);
		struct object *obj;
		unsigned int idx;

		if (head == NULL || head->array == NULL)
			continue;
		for_each_obj(head, obj, idx) {
			const struct map *m;
			unsigned long extent;

			/* Same scribble defence as the sibling pool walks. */
			if (!objpool_check(obj, pools[i]))
				continue;
			m = &obj->map;
			base = (unsigned long) m->ptr;
			extent = m->tracked_size ? m->tracked_size : m->size;
			if (!m->owns_vma || m->holed || m->huge_size != 0 ||
			    base < 0x10000UL || base >= user_va_ceiling ||
			    extent == 0 || extent > GB(4UL) ||
			    (rec->do32bit && base + extent > (1UL << 32)))
				continue;
			if (rnd_modulo_u32(++seen) == 0) {
				pick = obj;
				pick_type = pools[i];
			}
		}
	}
	if (pick == NULL)
		return;

	base = (unsigned long) pick->map.ptr;
	end = base + map_vma_len(pick->map.tracked_size ? pick->map.tracked_size
							: pick->map.size, 0);
	if ((rec->a4 & MAP_FIXED_NOREPLACE) && RAND_BOOL()) {
		unsigned long past = (end + align - 1) & ~(align - 1);
		unsigned long extent = map_vma_len(rec->a2, huge);

		if (past < user_va_ceiling && extent <= user_va_ceiling - past &&
		    (!rec->do32bit || past + extent <= (1UL << 32))) {
			rec->a1 = past;
			return;
		}
	}
	first = (base + align - 1) & ~(align - 1);
	if (first >= end || end - first < align)
		return;
	start = first + rnd_modulo_u64((end - first) / align) * align;
	room = (end - start) & ~(align - 1);
	if (rec->a2 > room)
		rec->a2 = room;
	rec->a1 = start;

	target->map = &pick->map;
	target->type = pick_type;
	target->start = start;
	target->extent = map_vma_len(rec->a2, huge);
}

static void sanitise_mmap(struct syscallrecord *rec)
{
	struct mmap_post_state *snap;
	struct mmap_target target = { .map = NULL };

	/* Don't actually set a hint right now. */
	rec->a1 = 0;

	rec->a2 = RAND_ARRAY(mapping_sizes);

	/* this over-rides the ARG_OP in the syscall struct */
	rec->a4 = get_rand_mmap_flags();

	if (rec->a4 & MAP_ANONYMOUS) {
		do_anon(rec);
	} else {
		rec->a5 = get_random_fd();
		if (rec->a5 == (unsigned long) -1)
			rec->a5 = 0;
		/*
		 * Defer the pgoff rescale until after the shape-overrides
		 * below have settled.  Rescaling here AND in the file-
		 * backed-shared override fired a second divide/mask on
		 * the same value, biasing mmap2 file-backed offsets toward
		 * zero and never exercising the kernel's full-range pgoff
		 * math (sign-extend on 32-bit, pgoff << PAGE_SHIFT overflow,
		 * large-file boundary).
		 */
	}

	/*
	 * The producer pool above is dominated by anonymous
	 * MAP_PRIVATE PROT_READ|PROT_WRITE mappings: get_rand_mmap_flags()
	 * only ORs in modifier bits half the time, and MAP_HUGETLB is one
	 * bit of fourteen in the modifier array.  The vma->vm_flags
	 * variations read by mlock / mlock2 / mprotect / mremap (VM_HUGETLB,
	 * vma->vm_file != NULL, the !readable VM_LOCKED branches in
	 * apply_vma_lock_flags()) therefore almost never land in the pool.
	 * Bias three shapes in at low rates so consumers actually see them.
	 *
	 * Hugetlb and file-backed shared are picked exclusively because
	 * their flag words contradict each other; the PROT_NONE override
	 * below is independent and stacks with either shape.  When the
	 * hugepage pool is empty the mmap returns -ENOMEM; that is the
	 * accepted producer-side cost — the kernel still walks the
	 * MAP_HUGETLB validation paths regardless of the eventual return.
	 */
	if (ONE_IN(8)) {
		rec->a4 = MAP_PRIVATE | MAP_ANONYMOUS | MAP_HUGETLB;
		if (RAND_BOOL())
			rec->a4 |= pick_random_huge_size_encoding();
		rec->a5 = (unsigned long) -1;
		rec->a6 = 0;
	} else if (ONE_IN(8)) {
		int fd = get_rand_testfile_fd();

		if (fd < 0)
			fd = get_random_fd();
		if (fd >= 0) {
			rec->a4 = MAP_SHARED;
			rec->a5 = (unsigned long) fd;
		}
	}

	/*
	 * MAP_POPULATE / MAP_LOCKED eager-fault the whole VMA inside the
	 * mmap() call.  On a large MAP_ANONYMOUS|MAP_SHARED mapping that is
	 * an instant multi-MB of resident tmpfs-backed shmem, and nothing
	 * prunes these VMAs during the child's life, so a run accumulates
	 * hundreds of MB of shmem per child and can OOM a small box.
	 * Keep the eager-fault coverage on small mappings; drop it above
	 * 2 MB so the large size tiers stay lazy -- their pages become
	 * resident only via the size-capped dirty walk, not all at once.
	 */
	if (rec->a2 > 2UL * 1024 * 1024)
		rec->a4 &= ~(unsigned long)(MAP_POPULATE | MAP_LOCKED);

	/*
	 * rec->a3 is filled from mmap_prots[] via ARG_OP and never lands at
	 * zero, so the !readable VM_LOCKED branches in apply_vma_lock_flags()
	 * (and the analogous reads in apply_mlockall_flags, mprotect_pkey,
	 * mremap_to) are otherwise unreachable.  Force PROT_NONE
	 * occasionally so the pool carries those vma->vm_flags states.
	 */
	if (ONE_IN(8))
		rec->a3 = 0;

	/*
	 * Single pgoff rescale, gated off the final flag word rather
	 * than on a per-branch obligation that future shape-overrides
	 * could forget.  The initial fd-set branch above and the file-
	 * backed-shared override previously each rescaled independently,
	 * doubling the divide/mask when both fired and biasing mmap2
	 * file-backed coverage toward offset 0.  Centralising here makes
	 * the rescale a property of "this call ended up non-anonymous"
	 * regardless of how rec->a4 was arrived at.
	 */
	if (!(rec->a4 & MAP_ANONYMOUS)) {
		if (current_entry_is_mmap2())
			rec->a6 /= page_size;
		else
			rec->a6 &= PAGE_MASK;
	}

	/* Once the flags and fd are final, as they set the huge page size. */
	if ((rec->a4 & (MAP_FIXED | MAP_FIXED_NOREPLACE)) && !ONE_IN(8))
		aim_fixed_mmap(rec, &target);

	/*
	 * MAP_FIXED unmaps any existing VMA covering [addr, addr + len)
	 * before placing the new mapping there.  If that range overlaps
	 * a trinity-owned shared region — kcov trace_buf, the global
	 * stats blob, child-data, ... — the original VMA is silently
	 * replaced by a (possibly shorter) anon/file mapping.  Reads of
	 * shared bookkeeping past the new mapping's end then SIGBUS.
	 * Trinity's own image goes the same way: a non-PIE build loads its
	 * text low enough for a long range from 0 to reach, and only
	 * mmap_min_addr, which CAP_SYS_RAWIO lifts, stands in between.
	 * Drop MAP_FIXED and clear the hint so the kernel picks a free
	 * slot instead.  The range is judged as far as a huge page size
	 * rounds the length up.  MAP_FIXED_NOREPLACE returns -EEXIST on
	 * overlap rather than punching, so leave it alone.
	 */
	if (rec->a4 & MAP_FIXED) {
		unsigned long extent = map_vma_len(rec->a2,
				mmap_huge_size(rec->a4, (int) rec->a5));

		if (RANGE_OVERLAPS_SHARED_AUDITED("mmap", rec->a1, extent) ||
		    range_overlaps_libc_heap(rec->a1, extent) ||
		    range_overlaps_image(rec->a1, extent)) {
			rec->a4 &= ~MAP_FIXED;
			rec->a1 = 0;
		}
	}

	/*
	 * Diagnostic: pin slips where range_overlaps_libc_heap() passed
	 * the MAP_FIXED addr but a fresh sbrk(0) right here proves it
	 * lies inside the live brk arena.  Pure observability.
	 */
	if (rec->a4 & MAP_FIXED)
		log_mm_syscall_post_gate_heap_slip("mmap", rec->a1, rec->a2,
						   rec->a3);

	/*
	 * Build old_mmap()'s struct from the slots as vetted, where a1 can
	 * carry it (get_writable_struct() draws a compat call's buffers from
	 * the low pool), and leave the slots holding what it holds, cut to
	 * its 32-bit words, for the post handler to record.
	 */
	if (mmap_takes_arg_struct(rec, rec->entry)) {
		struct old_mmap_args *args = get_writable_struct(sizeof(*args));

		if (args != NULL) {
			args->addr   = (uint32_t) rec->a1;
			args->len    = (uint32_t) rec->a2;
			args->prot   = (uint32_t) rec->a3;
			args->flags  = (uint32_t) rec->a4;
			args->fd     = (uint32_t) rec->a5;
			args->offset = (uint32_t) rec->a6;
			rec->a1 = (unsigned long) args;
			rec->a2 = args->len;
			rec->a3 = args->prot;
			rec->a4 = args->flags;
			rec->a5 = args->fd;
			rec->a6 = args->offset;
		}
	}

	if (((rec->a4 & MAP_FIXED) && !(rec->a4 & MAP_FIXED_NOREPLACE)) ||
	    mmap_takes_arg_struct(rec, rec->entry)) {
		snap = zmalloc_tracked(sizeof(*snap));
		snap->magic = MMAP_POST_STATE_MAGIC;
		snap->addr  = rec->a1;
		snap->len   = rec->a2;
		snap->prot  = rec->a3;
		snap->flags = rec->a4;
		snap->fd    = rec->a5;
		snap->off   = rec->a6;
		snap->target = target;
		post_state_install(rec, snap);
	}
}

/* The snapshot, when no post handler ran to release it. */
static void cleanup_mmap(struct syscallrecord *rec)
{
	struct mmap_post_state *snap;

	snap = post_state_claim_owned(rec, MMAP_POST_STATE_MAGIC, __func__);
	post_state_release(rec, snap);
}

/*
 * Oracle: a successful mmap return must be page-aligned.  A
 * misaligned address indicates the kernel handed back a value
 * that cannot be a real VMA base — feeding it into the object
 * pool would cache a bogus map->ptr that later munmap /
 * mprotect / pool consumers walk into.
 */
static bool post_mmap_oracle_aligned(char *p)
{
	if ((unsigned long) p & (page_size - 1)) {
		output(0, "mmap oracle: returned addr %p is not page-aligned (page_size=%u)\n",
		       p, page_size);
		__atomic_add_fetch(&shm->stats.oracle.mmap_oracle_anomalies, 1,
				   __ATOMIC_RELAXED);
		return false;
	}
	return true;
}

/*
 * sanitise_mmap picks rec->a2 from a fixed mapping_sizes[]
 * table without bounding it against the chosen fd's actual
 * file size.  The kernel happily creates a VMA covering pages
 * past EOF, but accessing them SIGBUSes with BUS_ADRERR --
 * dirty_mapping (and later get_map() consumers reading from
 * the OBJ_LOCAL pool entry) walk the recorded size and burn
 * the child before it can contribute to coverage.  Clamp
 * map->size to the in-bounds extent so subsequent walks stay
 * inside real backing.  st_size == 0 on a non-regular file
 * covers /dev/zero, /dev/mem, hugetlb fds, memfd_secret,
 * kcov and any other special fd whose mappable extent is
 * not reflected in stat -- leave the requested size alone
 * for those (they don't SIGBUS the way a short file mmap
 * does).  st_size == 0 on a regular file (a fresh testfile
 * or empty memfd) has no backing at all, so zero map->size
 * to keep the dirty walker off it.  If fstat itself
 * fails (fd was closed or replaced between the syscall and
 * the post handler) the extent is unknown, so zero the size
 * to gate dirty_mapping off rather than walking past EOF.
 */
static void post_mmap_clamp_filebacked(struct object *new, struct syscallrecord *rec)
{
	struct stat st;

	if (rec->a5 != (unsigned long) -1) {
		if (fstat((int) rec->a5, &st) == 0) {
			new->map.dev = st.st_dev;
			new->map.ino = st.st_ino;
			if (st.st_size > 0) {
				off_t off_bytes = 0;
				bool pgoff_overflows = false;

				/*
				 * sanitise_mmap stores mmap2's pgoff in
				 * page-size units, but the clamp below
				 * works in bytes.  Scale before subtracting
				 * from st_size, otherwise backed is off by
				 * a page_size factor for any mmap2 with
				 * non-zero pgoff.
				 *
				 * rec->a6 is fuzz-controlled and the
				 * multiply can overflow signed off_t.
				 * Reject scales that exceed OFF_T_MAX /
				 * page_size and treat them the same as the
				 * fstat-fails / !S_ISREG && size == 0 arms
				 * below -- zero map.size and bump the
				 * existing clamp stat.
				 */
				if (current_entry_is_mmap2()) {
					unsigned long long off_max =
						(1ULL << (sizeof(off_t) * 8 - 1)) - 1;
					unsigned long max_pgoff =
						(unsigned long) off_max / page_size;

					if (rec->a6 > max_pgoff)
						pgoff_overflows = true;
					else
						off_bytes = (off_t) rec->a6 * (off_t) page_size;
				} else {
					off_bytes = (off_t) rec->a6;
				}

				if (pgoff_overflows) {
					new->map.size = 0;
					__atomic_add_fetch(&shm->stats.diag.mmap_size_clamped,
							   1, __ATOMIC_RELAXED);
				} else {
					off_t backed = (off_t) st.st_size - off_bytes;

					new->map.offset = (unsigned long) off_bytes;
					if (backed <= 0)
						new->map.size = 0;
					else if ((unsigned long) backed < new->map.size)
						new->map.size = (unsigned long) backed & PAGE_MASK;

					if (new->map.size != rec->a2)
						__atomic_add_fetch(&shm->stats.diag.mmap_size_clamped,
								   1, __ATOMIC_RELAXED);
				}
			} else if (S_ISREG(st.st_mode)) {
				new->map.size = 0;
				__atomic_add_fetch(&shm->stats.diag.mmap_size_clamped,
						   1, __ATOMIC_RELAXED);
			}
		} else {
			new->map.size = 0;
			__atomic_add_fetch(&shm->stats.diag.mmap_size_clamped,
					   1, __ATOMIC_RELAXED);
		}
	}
}

/*
 * Sometimes dirty the mapping.
 *
 * Window A: between the post-mmap fstat clamp above (which pinned
 * new->map.size to st_size at allocation time) and this dirty walk,
 * any sibling holding the same fd can ftruncate() it shorter,
 * fallocate(FALLOC_FL_PUNCH_HOLE) it, or fallocate(FALLOC_FL_
 * COLLAPSE_RANGE) it.  Walking the now-stale stored size SIGBUSes
 * BUS_ADRERR on the first page past the new EOF, killing the child
 * before it contributes to coverage (post_mmap → memcpy SIGBUS).
 *
 * Re-snapshot into a stack-local with the extent map_walk_size()
 * allows right before the dirty walk, mirroring dirty_random_mapping
 * (mm/maps-dirty.c).  The obj's stored map is left at its
 * post-allocation extent — other consumers (the OBJ_LOCAL pool walker,
 * get_map() readers from later syscalls in this child) reuse that value
 * and may race with us, but mutating it would leak this narrowed view
 * to anyone holding the same handle.  No extent drops the walk;
 * falling back to the stale stored size is exactly what this clamp
 * exists to avoid.
 */
static void post_mmap_dirty(struct object *new)
{
	if (new->map.size > 0 && RAND_BOOL()) {
		struct map local = new->map;

		local.size = map_walk_size(&local);
		if (local.size > 0)
			dirty_mapping(&local);
	}
}

/*
 * Oracle: 1-in-100 chance — verify the new mapping is visible in
 * /proc/self/maps with the expected prot bits.  A missing or
 * mismatched entry means the kernel's VMA tree is inconsistent
 * with what it handed back as a successful mmap return address.
 */
static void post_mmap_oracle_proc_maps(char *p, struct syscallrecord *rec)
{
	if (ONE_IN(100)) {
		if (!proc_maps_check((unsigned long) p, rec->a2, rec->a3, true)) {
			output(0, "mmap oracle: mapping at %p size %lu prot 0x%lx "
			       "not visible in /proc/self/maps with expected prot\n",
			       p, rec->a2, rec->a3);
			__atomic_add_fetch(&shm->stats.oracle.mmap_oracle_anomalies, 1,
					   __ATOMIC_RELAXED);
		}
	}
}

/*
 * A call aimed into a mapping the child made (aim_fixed_mmap()) that
 * returns the range's address holds the range: it took it out of the VMA
 * the mapping's entry describes, and the entry cannot say what is left,
 * so it is retired as a munmap's is (see retire_holed_map()); the mapping
 * the call made gets an entry of its own.  A call that failed took the
 * range too if the kernel had cleared it by then, which leaves a gap there
 * (vms_abort_munmap_vmas()), so it is retired the same way, but one that
 * failed before it touched the range, or that dispatch refused, leaves the
 * entry describing all of its VMA, as the range's first page, still
 * mapped, shows.
 */
static void post_mmap_retire_target(struct syscallrecord *rec,
				    const struct mmap_target *target)
{
	unsigned char vec;

	if (looks_like_corrupted_ptr(rec, target->map)) {
		outputerr("post_mmap: rejected suspicious map=%p (post_state-scribbled?)\n",
			  (void *) target->map);
		return;
	}
	if (rec->retval != target->start &&
	    mincore((void *) target->start, page_size, &vec) == 0)
		return;
	retire_holed_map(target->map, target->type, target->start,
			 target->extent, false);
}

/* Every runtime mapping's pool entry borrows this name (see struct map). */
static char misc_name[] = "misc";

static void post_mmap(struct syscallrecord *rec)
{
	struct mmap_post_state *snap;
	char *p;
	struct object *new;
	bool is_anon;

	/* Before the new mapping's entry joins a pool, whose prune could
	 * free the target's. */
	snap = post_state_claim_owned(rec, MMAP_POST_STATE_MAGIC, __func__);
	if (snap != NULL && snap->target.map != NULL)
		post_mmap_retire_target(rec, &snap->target);
	post_state_release(rec, snap);

	p = (void *) rec->retval;
	if (p == MAP_FAILED)
		return;

	if (!post_mmap_oracle_aligned(p))
		return;

	is_anon = !!(rec->a4 & MAP_ANONYMOUS);

	new = alloc_object();
	new->map.name = misc_name;
	new->map.size = rec->a2;
	/*
	 * map.size is the consumer-walkable extent and gets clamped below
	 * to the file-backed in-bounds region for file-backed mmaps so
	 * dirty walkers stay inside real backing.  map.tracked_size has to
	 * carry the kernel-actual VMA extent (== the length we passed to
	 * mmap()) so map_destructor's tracked_size ?: size fallback and the
	 * sanitise_munmap WHOLE branch unmap the entire VMA, not the
	 * narrowed consumer extent.  Stash it BEFORE any clamp -- the
	 * branch below mutates map.size in place and there is no other
	 * place that holds the pre-clamp length once we are past it.  For
	 * anonymous mappings no clamp fires and size stays equal to
	 * tracked_size; setting it unconditionally documents intent and
	 * keeps the fallback path off the hot teardown lane.  Mirrors
	 * mmap_fd() in mm/maps-lifecycle.c which captures the same field
	 * (obj->map.tracked_size = len) before its own fstat clamp.
	 */
	new->map.tracked_size = rec->a2;
	new->map.huge_size = mmap_huge_size(rec->a4, (int) rec->a5);
	new->map.prot = rec->a3;
	/*
	 * Preserve the actual flags word passed to mmap() so map_dump()
	 * and any future flag-aware consumer see the real type bit
	 * (MAP_SHARED / MAP_PRIVATE / MAP_SHARED_VALIDATE) and modifier
	 * bits (MAP_HUGETLB, MAP_SYNC, MAP_STACK, ...).  Without this,
	 * runtime mmap pool entries always reported a zero flags field
	 * and shared/hugetlb mappings looked indistinguishable from
	 * plain private ones in diagnostics.  Mirrors the alloc_zero_map()
	 * pattern in mm/maps-initial.c. */
	new->map.flags = rec->a4;
	new->map.ptr = p;
	/*
	 * Runtime mmap() we ourselves just issued -- we own the VMA and
	 * map_destructor() is entitled to munmap + untrack_shared_region
	 * against it.  Distinguishes this MMAPED_FILE entry from the
	 * clone_global_mmap_pool() MMAPED_FILE entries which borrow their
	 * ptr from an OBJ_GLOBAL mmap_fd() source; those set owns_vma
	 * false so the local destructor leaves the shared VMA alone.
	 */
	new->map.owns_vma = true;

	if (is_anon) {
		new->map.fd = -1;
		new->map.type = CHILD_ANON;
		add_object(new, OBJ_LOCAL, OBJ_MMAP_ANON);
	} else {
		new->map.fd = rec->a5;
		new->map.type = MMAPED_FILE;

		post_mmap_clamp_filebacked(new, rec);

		add_object(new, OBJ_LOCAL, OBJ_MMAP_FILE);
	}

	/*
	 * Oracle before the dirty walk: the walk mprotects what it touches
	 * to PROT_READ|PROT_WRITE, so a W, W|X or R|W|X mapping it covered
	 * would fail the oracle's exact prot match with a false anomaly.
	 */
	post_mmap_oracle_proc_maps(p, rec);

	post_mmap_dirty(new);
}

static char * decode_mmap(struct syscallrecord *rec, unsigned int argnum)
{
	char *buf;

	if (argnum == 3) {
		int flags = rec->a3;
		char *p;
		char *end;

		p = buf = zmalloc(80);
		end = buf + 80;
		p += snprintf(buf, end - p, "[");

		if (flags == 0) {
			snprintf(p, end - p, "PROT_NONE]");
			return buf;
		}
		if (flags & PROT_READ)
			p += snprintf(p, end - p, "PROT_READ|");
		if (flags & PROT_WRITE)
			p += snprintf(p, end - p, "PROT_WRITE|");
		if (flags & PROT_EXEC)
			p += snprintf(p, end - p, "PROT_EXEC|");
		if (flags & PROT_SEM)
			p += snprintf(p, end - p, "PROT_SEM ");
		p--;
		snprintf(p, end - p, "]");

		return buf;
	}
	return NULL;
}

static unsigned long mmap_prots[] = {
	PROT_READ, PROT_WRITE, PROT_EXEC, PROT_SEM,
#ifdef __aarch64__
	PROT_MTE, PROT_BTI,
#endif
};

struct syscallentry syscall_mmap = {
	.name = "mmap",
	.num_args = 6,

	.sanitise = sanitise_mmap,
	.vet_final = vet_final_mmap,
	.post = post_mmap,
	.cleanup = cleanup_mmap,
	.decode = decode_mmap,

	.argtype = { [1] = ARG_LEN, [2] = ARG_LIST, [3] = ARG_OP, [4] = ARG_FD, [5] = ARG_LEN },
	.argname = { [0] = "addr", [1] = "len", [2] = "prot", [3] = "flags", [4] = "fd", [5] = "off" },
	.arg_params[2].list = ARGLIST(mmap_prots),
	.arg_params[3].list = ARGLIST(mmap_excl_flags),

	.group = GROUP_VM,
	.flags = NEED_ALARM | REEXEC_SANITISE_OK,
	.rettype = RET_ADDRESS,
};

struct syscallentry syscall_mmap2 = {
	.name = "mmap2",
	.num_args = 6,

	.sanitise = sanitise_mmap,
	.vet_final = vet_final_mmap,
	.post = post_mmap,
	.cleanup = cleanup_mmap,
	.decode = decode_mmap,

	.argtype = { [1] = ARG_LEN, [2] = ARG_LIST, [3] = ARG_OP, [4] = ARG_FD, [5] = ARG_LEN },
	.argname = { [0] = "addr", [1] = "len", [2] = "prot", [3] = "flags", [4] = "fd", [5] = "pgoff" },
	.arg_params[2].list = ARGLIST(mmap_prots),
	.arg_params[3].list = ARGLIST(mmap_excl_flags),

	.group = GROUP_VM,
	.flags = NEED_ALARM | REEXEC_SANITISE_OK,
	.rettype = RET_ADDRESS,
};
