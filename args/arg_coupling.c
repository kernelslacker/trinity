/*
 * Cross-arg validator and repair pass (contract: include/arg_coupling.h).
 * Runs on the final slot values, after .sanitise, chain substitution and any
 * RedQueen pin, so it judges what the kernel will read: the entry's own
 * .vet_final rule, then buf_count_slot byte counts, (address, length)
 * coherence and iovec extents.
 */
#include <sys/uio.h>

#include "arg_coupling.h"
#include "child.h"		/* this_child */
#include "random.h"		/* ONE_IN */
#include "sanitise.h"		/* get_argval */
#include "signals.h"		/* asb_copy_active, asb_copy_recover */
#include "stats_ring.h"		/* STATS_FIELD_*, stats_ring_enqueue */
#include "syscall.h"
#include "trinity.h"
#include "utils-mem.h"		/* range_in_tracked_shared, range_readable_user,
				 * range_overlaps_shared, range_overlaps_libc_heap,
				 * shared_region_size_for */

/*
 * Reciprocal of the per-detection probability that an over-extent shape
 * is LEFT uncorrected.  A pure clamp policy would turn every guaranteed
 * copy-fault into a kernel-walked call, which is the shift this validator
 * exists to make -- but it would also erase the kernel's copy_from_user
 * / import_iovec rejection paths as a coverage target.  1-in-4 leaves
 * roughly 25% of over-extent shapes DOA so those import guards still
 * see traffic; tune from the arg_constraint_kept_incoherent /
 * arg_constraint_repaired ratio in the periodic dump.
 */
#define ARG_COUPLING_REPAIR_SKIP_ONE_IN 4

void arg_coupling_bump(enum stats_field field)
{
	struct childdata *child = this_child();

	if (child != NULL && child->stats_ring != NULL)
		stats_ring_enqueue(child->stats_ring, field, 0, 1);
}

static void write_arg_slot(struct syscallrecord *rec, unsigned int slot,
			   unsigned long val)
{
	switch (slot) {
	case 1: rec->a1 = val; break;
	case 2: rec->a2 = val; break;
	case 3: rec->a3 = val; break;
	case 4: rec->a4 = val; break;
	case 5: rec->a5 = val; break;
	case 6: rec->a6 = val; break;
	}
}

/*
 * Apply the DOA / over-extent rules to the (address, length) pair the
 * entry declares (coupled_len).  Returns -1 for the DOA shape (NULL base
 * with a positive length) so the caller can synthesise the shared
 * early-EINVAL reject; returns 0 for the over-extent shape, a length of
 * more units than fit between the base and the end of its tracked
 * region, after either cutting the length to the units that fit or
 * skipping the cut (each bumps its own disposition counter).  A base
 * that is not inside any tracked shared region (shared_region_size_for
 * returns 0) is left alone, the size-agnostic case.
 */
static int reconcile_addr_len(struct syscallrecord *rec,
			      const struct syscallentry *entry)
{
	unsigned int len_slot = entry->coupled_len.len_slot;
	unsigned long addr = get_argval(rec, entry->coupled_len.addr_slot);
	unsigned long len = get_argval(rec, len_slot);
	unsigned long elem = entry->coupled_len.elem_size;
	unsigned long fits;

	if (addr == 0) {
		if (len == 0)
			return 0;
		return -1;
	}

	if (rec->do32bit && entry->coupled_len.compat_elem_size != 0)
		elem = entry->coupled_len.compat_elem_size;
	fits = shared_region_size_for(addr) / elem;
	if (fits == 0 || len <= fits)
		return 0;

	if (ONE_IN(ARG_COUPLING_REPAIR_SKIP_ONE_IN)) {
		arg_coupling_bump(STATS_FIELD_ARG_CONSTRAINT_KEPT_INCOHERENT);
		return 0;
	}
	write_arg_slot(rec, len_slot, fits);
	arg_coupling_bump(STATS_FIELD_ARG_CONSTRAINT_REPAIRED);
	return 0;
}

/*
 * Refuse to touch the iovec array unless it lies wholly within a
 * region trinity itself owns and knows is writable.  Between
 * srec_publish_end() and __do_syscall() a sibling can stomp rec->aN,
 * so the (iov, count) pair fetched from the record may redirect the
 * walk to unmapped, stale, read-only, or foreign memory.  Without a
 * gate, the iov_len writeback below would turn a validator meant to
 * REDUCE kernel EFAULTs into a trinity-side SIGSEGV source.
 *
 * range_readable_user() proves the count-entry span is mapped;
 * range_in_tracked_shared() then proves it belongs to one of the
 * mappings alloc_shared() created R/W for this run, so the writeback
 * cannot land on a foreign or read-only page.  Either failure => skip
 * silently, same disposition as the outer iov==NULL / count-out-of-
 * range early-continues (no bump).
 *
 * The walk itself is wrapped in the asb_copy_active / asb_copy_recover
 * sigsetjmp slot (see health/signals-fault-handler.c and
 * post_snapshot_or_skip in utils/post_snapshot.c) so a TOCTOU fault --
 * a sibling mprotect / munmap in the window between the two proofs and
 * the loads/stores below -- unwinds to a skipped repair rather than a
 * child SIGSEGV.  @j is volatile to silence -Wclobbered across the
 * sigsetjmp edge.
 */
static void repair_iovec_extents_user(void *iov, unsigned long count,
				      bool do32bit)
{
	volatile unsigned long j;
	size_t bytes = count * (do32bit ? sizeof(struct compat_iovec)
					: sizeof(struct iovec));

	if (!range_readable_user(iov, bytes))
		return;
	if (!range_in_tracked_shared((unsigned long) iov, bytes))
		return;

	if (sigsetjmp(asb_copy_recover, 1) != 0) {
		asb_copy_active = 0;
		return;
	}
	asb_copy_active = 1;

	for (j = 0; j < count; j++) {
		unsigned long base = iovec_entry_base(iov, j, do32bit);
		unsigned long ilen = iovec_entry_len(iov, j, do32bit);
		unsigned long extent;

		if (base == 0 || ilen == 0)
			continue;
		extent = shared_region_size_for(base);
		if (extent == 0 || ilen <= extent)
			continue;
		if (ONE_IN(ARG_COUPLING_REPAIR_SKIP_ONE_IN)) {
			arg_coupling_bump(STATS_FIELD_ARG_CONSTRAINT_KEPT_INCOHERENT);
			continue;
		}
		iovec_set_entry_len(iov, j, extent, do32bit);
		arg_coupling_bump(STATS_FIELD_ARG_CONSTRAINT_REPAIRED);
	}

	asb_copy_active = 0;
}

/*
 * Clamp each iovec entry's iov_len down to the writable extent of its
 * iov_base whenever it overshoots.  Same probabilistic partial-repair
 * gate as the addr/len rule so a fraction of over-extent entries
 * survive as import_iovec EFAULT coverage.
 *
 * Entries with iov_base == NULL, iov_len == 0, or an iov_base outside
 * every tracked shared region (SHAPE_INVALID and its 0xdeadbeef
 * sentinel among them) are left alone: the untracked case would need
 * a different oracle to distinguish "unmapped by design" from "clamp
 * target", and a NULL base with a zero length is a legal segment the
 * kernel accepts.  Bumps per-entry so the fanout across a wide iovec
 * is observable rather than collapsed into a per-syscall tick.
 */
static void repair_iovec_extents(struct syscallrecord *rec,
				 const struct syscallentry *entry)
{
	unsigned int nargs = entry->num_args;
	unsigned int i;

	if (nargs > 6)
		nargs = 6;

	for (i = 0; i < nargs; i++) {
		enum argtype t = entry->argtype[i];
		void *iov;
		unsigned long count;

		if (t != ARG_IOVEC && t != ARG_IOVEC_IN)
			continue;
		if (i + 1 >= nargs || entry->argtype[i + 1] != ARG_IOVECLEN)
			continue;

		iov = (void *) get_argval(rec, i + 1);
		if (iov == NULL)
			continue;
		count = get_argval(rec, i + 2);
		if (count == 0 || count > UIO_MAXIOV)
			continue;

		repair_iovec_extents_user(iov, count, rec->do32bit);
	}
}

/*
 * A call that fills the buffer in the slot before its byte count with up
 * to that many bytes (entry->buf_count_slot) writes as far as its source
 * lets it: read() from /dev/zero, an xattr value or list up to
 * XATTR_SIZE_MAX.  The sanitiser sizes the count to the buffer and moves
 * the buffer off trinity's regions, and a rewrite of the count afterwards,
 * a substituted return value or a pinned kernel constant, runs the write
 * on past the buffer's end.
 * Trinity's buffers come from the writable pool, which is itself a
 * tracked region and abuts others, so what a long enough write reaches
 * next is the state every child shares.
 *
 * Act only when the bytes past the end of the region the buffer starts in
 * overlap a tracked region or the libc heap: a count that runs into
 * unmapped memory stops at the gap with EFAULT, which is a shape the
 * kernel's own copy checks should keep seeing.  A buffer in a tracked
 * region gets the count cut to the bytes left in it; one in no tracked
 * region has no extent to cut to, and gets a count of 0.
 */
static void hold_count_inside_buffer(struct syscallrecord *rec,
				     const struct syscallentry *entry)
{
	unsigned int slot = entry->buf_count_slot;
	unsigned long buf, count, extent;

	if (slot < 2 || slot > entry->num_args || slot > 6)
		return;

	buf = get_argval(rec, slot - 1);
	count = get_argval(rec, slot);
	if (buf == 0 || count == 0)
		return;

	extent = shared_region_size_for(buf);
	if (count <= extent)
		return;
	if (!range_overlaps_shared(buf + extent, count - extent) &&
	    !range_overlaps_libc_heap(buf + extent, count - extent))
		return;

	write_arg_slot(rec, slot, extent);
	arg_coupling_bump(STATS_FIELD_ARG_CONSTRAINT_REPAIRED);
}

int validate_arg_coupling(struct syscallrecord *rec,
			  const struct syscallentry *entry)
{
	if (rec == NULL || entry == NULL || entry->name == NULL)
		return 0;

	/*
	 * The entry's own rule for its final slots (see .vet_final) runs
	 * ahead of every rule below, which then judge what it repaired.
	 */
	if (entry->vet_final != NULL && entry->vet_final(rec, entry) != 0)
		return -1;

	/*
	 * A count the sanitiser sized to its buffer may not run the write
	 * past it into trinity's own state.  See hold_count_inside_buffer().
	 */
	if (entry->buf_count_slot != 0)
		hold_count_inside_buffer(rec, entry);

	/*
	 * A buffer and the length of it the entry declares in another slot
	 * (coupled_len): generation draws the two apart, so DOA shapes take
	 * the return -1 path and over-extent ones are probabilistically cut
	 * in place, so the syscall walks real kernel code rather than
	 * copy-faulting at import.
	 */
	if (entry->coupled_len.addr_slot != 0 &&
	    reconcile_addr_len(rec, entry) < 0) {
		outputerr("arg-coupling: %s rejected: a%u=NULL but a%u=%lu\n",
			  entry->name, entry->coupled_len.addr_slot,
			  entry->coupled_len.len_slot,
			  get_argval(rec, entry->coupled_len.len_slot));
		return -1;
	}

	/*
	 * Iovec entries whose iov_len overshoots the base allocation
	 * extent get the same probabilistic clamp treatment, per entry,
	 * independent of any outer addr/len pair the syscall carries.
	 */
	repair_iovec_extents(rec, entry);

	return 0;
}
