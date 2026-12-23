#pragma once

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Generic single-producer single-consumer ring primitive.
 *
 * Several rings in this tree (fd-event, stats-ring) had grown copies
 * of the same shape: per-child producer,
 * parent drain, fixed-size payload slots, lock-free head/tail/overflow
 * accounting with acquire/release ordering, drop-on-full overflow policy.
 * Each reimplemented the head/tail dance and bounds masking from scratch
 * around a payload-specific apply path.  This primitive carries that
 * dance once.
 *
 * Contract
 * --------
 *   - Exactly one producer writes head (and overflow); exactly one
 *     consumer writes tail.  Both ends operate without locking.
 *   - The consumer publishes tail with release ordering; the producer
 *     pairs an acquire load to observe drained slots before reusing them.
 *     The producer publishes head with release ordering; the consumer
 *     pairs an acquire load to observe a fully-written slot before
 *     reading it.  Overflow is RELAXED -- it is a stat counter, not
 *     part of the data-visibility handshake.
 *   - Slot count must be a power of two.  Caller owns the payload
 *     storage; the primitive only manages the head/tail/overflow header.
 *   - Overflow policy: on a full enqueue the payload is dropped and the
 *     overflow counter is bumped (RELAXED).  The consumer harvests the
 *     accumulated count atomically on drain and surfaces it as it sees
 *     fit (per-ring or per-aggregate counter).
 *   - Payload validation is the caller's responsibility -- the apply
 *     callback receives raw payload bytes and must bounds-check any
 *     value it uses as an enum tag or array index.  A scribbled slot
 *     can carry any byte pattern; the fd-event drain validation model
 *     (validate-before-act) is the right reference.
 *
 * Embedding
 * ---------
 *   Embed struct spsc_ring as the first member of the typed ring and
 *   place the slot array after it:
 *
 *       struct my_ring {
 *           struct spsc_ring base;
 *           struct my_slot   slots[MY_RING_SIZE];
 *       };
 *
 *   The header keeps the producer fields (head, overflow) and the
 *   consumer field (tail) on separate cache lines.
 */

struct spsc_ring {
	/* Producer writes head + overflow. */
	uint32_t head;
	uint64_t overflow;

	/* Padding to put producer and consumer fields on separate cache lines. */
	char __pad[48];

	/* Consumer writes tail. */
	uint32_t tail;
};

typedef void (*spsc_apply_fn)(const void *slot, void *ctx);

void spsc_ring_init(struct spsc_ring *r);

/*
 * Enqueue from producer context.  Copies slot_size bytes from payload
 * into slots[head] and publishes the slot with a release-store of head.
 * Returns false on full ring; overflow bumped.  nslots must be a
 * non-zero power of two; any other count fails the same way, with the
 * ring untouched and overflow unbumped.
 */
bool spsc_ring_try_enqueue(struct spsc_ring *r,
			   void *slots, uint32_t nslots, size_t slot_size,
			   const void *payload);

/*
 * Drain all pending slots from consumer context.  For each slot:
 *   apply(slot_ptr, ctx)
 *
 * is called with a pointer into the producer's storage.  The apply
 * callback is responsible for validating the slot before using any
 * enum tag or array index it carries.
 *
 * The accumulated overflow counter is exchanged to zero atomically
 * and returned via *overflow_out (NULL is permitted -- the count is
 * still reset).  Returns the number of slots processed.  nslots must be
 * a non-zero power of two; any other count drains nothing and reports
 * zero overflow.
 */
uint32_t spsc_ring_drain(struct spsc_ring *r,
			 const void *slots, uint32_t nslots, size_t slot_size,
			 spsc_apply_fn apply, void *ctx,
			 uint64_t *overflow_out);

/*
 * Rolling-history enqueue from producer context.  Copies slot_size bytes
 * from payload into slots[head & (nslots-1)] and publishes with a
 * release-store of head+1.  No fullness check, no tail consultation,
 * overflow counter untouched -- old slots are silently overwritten when
 * head wraps the ring.
 *
 * head is left UNMASKED (monotonic counter), so a post-mortem reader can
 * acquire-load head and walk back min(head, nslots) slots to recover the
 * most recent history.  Use when the "consumer" is a snapshot reader
 * rather than a draining consumer; tail stays at zero for the lifetime
 * of the ring.  nslots must be a non-zero power of two; any other count
 * is a no-op.
 */
void spsc_ring_overwrite_enqueue(struct spsc_ring *r,
				 void *slots, uint32_t nslots, size_t slot_size,
				 const void *payload);

/*
 * A parent that drains a ring through its own copy of the ring's address
 * (a canary), never through the pointer a child keeps in its writable
 * childdata, checks the two against each other on every drain.  Nothing
 * puts the child's pointer right again until the slot is respawned or the
 * epoch resets, so a scribble stays visible to every drain after it.
 * @latched is the parent-private flag of one slot: this returns true on
 * the drain that first finds @live differing from @expected, for the
 * caller to report and count the overwrite once, false while the mismatch
 * persists, and clears the flag once the pointer is right again, so the
 * next scribble reports.
 */
bool spsc_ring_ptr_overwritten(bool *latched, const void *live,
			       const void *expected);
