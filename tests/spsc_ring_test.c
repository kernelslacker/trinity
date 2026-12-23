/*
 * Self-check for the spsc-ring primitive's slot-count validation: a zero
 * or non-power-of-two nslots fails gracefully (false/0/no-op) with the
 * ring and slots untouched, in every build flavor, instead of masking
 * with garbage and writing out of bounds.  A valid ring round-trips, and
 * the NULL-argument early-outs it shares the checks with still hold.  A ring
 * pointer a child overwrote is reported by the drain that first sees it and
 * not by those after, until the pointer was right in between.
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "debug.h"		/* BUG */
#include "spsc-ring.h"

#define SLOTS		8
#define SLOT_SIZE	16
#define POISON		0xa5

static unsigned char slots[SLOTS][SLOT_SIZE];
static unsigned char payload[SLOT_SIZE];

/* What a drain handed back: how many slots, and each one's first byte. */
struct drain_log {
	unsigned int n;
	unsigned char first[SLOTS];
};

static void apply_record(const void *slot, void *ctx)
{
	struct drain_log *drained = ctx;

	if (drained->n < SLOTS)
		drained->first[drained->n] = *(const unsigned char *) slot;
	drained->n++;
}

static void check_untouched(const struct spsc_ring *r, uint32_t nslots,
			    const char *what)
{
	unsigned char expect[SLOT_SIZE];
	unsigned int i;

	memset(expect, POISON, sizeof(expect));
	if (r->head != 0 || r->tail != 0 || r->overflow != 0) {
		fprintf(stderr, "%s: nslots=%u moved head/tail/overflow\n",
			what, nslots);
		BUG("spsc ring: a rejected call moved the ring");
	}
	for (i = 0; i < SLOTS; i++) {
		if (memcmp(slots[i], expect, SLOT_SIZE) != 0) {
			fprintf(stderr, "%s: nslots=%u wrote slot %u\n",
				what, nslots, i);
			BUG("spsc ring: a rejected call wrote a slot");
		}
	}
}

/* A zero or non-power-of-two count fails gracefully on all three calls,
 * with the ring and slots untouched. */
static void bad_nslots_rejected(void)
{
	static const uint32_t bad[] = { 0, 3, 5, 6, 12, UINT32_MAX };
	unsigned int i;

	for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		struct spsc_ring r;
		struct drain_log drained = { 0 };
		uint64_t overflow_out = 0;

		spsc_ring_init(&r);
		memset(slots, POISON, sizeof(slots));
		memset(payload, 0, sizeof(payload));

		if (spsc_ring_try_enqueue(&r, slots, bad[i], SLOT_SIZE,
					  payload))
			BUG("spsc ring: enqueue with a bad nslots did not fail");
		check_untouched(&r, bad[i], "enqueue");

		if (spsc_ring_drain(&r, slots, bad[i], SLOT_SIZE,
				    apply_record, &drained, &overflow_out) != 0 ||
		    drained.n != 0 || overflow_out != 0)
			BUG("spsc ring: drain with a bad nslots did not fail");
		check_untouched(&r, bad[i], "drain");

		spsc_ring_overwrite_enqueue(&r, slots, bad[i], SLOT_SIZE,
					    payload);
		check_untouched(&r, bad[i], "overwrite");
	}
}

/* NULL arguments keep their early-outs. */
static void null_args_rejected(void)
{
	struct spsc_ring r;
	unsigned int drained = 0;
	uint64_t overflow_out = 0;

	spsc_ring_init(&r);
	memset(slots, POISON, sizeof(slots));
	memset(payload, 0, sizeof(payload));

	if (spsc_ring_try_enqueue(NULL, slots, SLOTS, SLOT_SIZE, payload) ||
	    spsc_ring_try_enqueue(&r, NULL, SLOTS, SLOT_SIZE, payload))
		BUG("spsc ring: enqueue past a NULL ring or slots");
	if (spsc_ring_drain(&r, slots, SLOTS, SLOT_SIZE, NULL,
			    &drained, &overflow_out) != 0)
		BUG("spsc ring: drain past a NULL apply");
}

/* A valid ring enqueues to full, reports the overflow, and drains in
 * order; the overwrite form advances head past the wrap. */
static void valid_ring_round_trips(void)
{
	struct spsc_ring r;
	struct drain_log drained = { 0 };
	uint64_t overflow_out = 0;
	unsigned int i;

	spsc_ring_init(&r);
	memset(slots, 0, sizeof(slots));

	for (i = 0; i < SLOTS - 1; i++) {
		memset(payload, (int) i + 1, sizeof(payload));
		if (!spsc_ring_try_enqueue(&r, slots, SLOTS, SLOT_SIZE,
					   payload))
			BUG("spsc ring: enqueue failed on room");
	}
	memset(payload, 0, sizeof(payload));
	if (spsc_ring_try_enqueue(&r, slots, SLOTS, SLOT_SIZE, payload))
		BUG("spsc ring: enqueue past full did not fail");
	if (spsc_ring_drain(&r, slots, SLOTS, SLOT_SIZE, apply_record,
			    &drained, &overflow_out) != SLOTS - 1 ||
	    drained.n != SLOTS - 1 || overflow_out != 1)
		BUG("spsc ring: drain did not carry the full ring and its overflow");
	for (i = 0; i < SLOTS - 1; i++)
		if (drained.first[i] != i + 1)
			BUG("spsc ring: drain handed the slots back out of order");

	spsc_ring_init(&r);
	for (i = 0; i < SLOTS + 2; i++) {
		memset(payload, (int) i + 1, sizeof(payload));
		spsc_ring_overwrite_enqueue(&r, slots, SLOTS, SLOT_SIZE,
					    payload);
	}
	if (r.head != SLOTS + 2)
		BUG("spsc ring: overwrite did not advance head past the wrap");
	if (slots[0][0] != SLOTS + 1 || slots[1][0] != SLOTS + 2)
		BUG("spsc ring: overwrite did not wrap into the oldest slots");
}

static void ptr_overwrite_reports_once(void)
{
	static int ring, other;
	bool latched = false;

	if (spsc_ring_ptr_overwritten(&latched, &ring, &ring))
		BUG("spsc ring: a pointer equal to its canary was reported");
	if (!spsc_ring_ptr_overwritten(&latched, &other, &ring))
		BUG("spsc ring: an overwritten pointer was not reported");
	if (spsc_ring_ptr_overwritten(&latched, &other, &ring) ||
	    spsc_ring_ptr_overwritten(&latched, NULL, &ring))
		BUG("spsc ring: an overwrite was reported again while it persisted");
	if (spsc_ring_ptr_overwritten(&latched, &ring, &ring) || latched)
		BUG("spsc ring: a restored pointer was reported or kept the latch");
	if (!spsc_ring_ptr_overwritten(&latched, &other, &ring))
		BUG("spsc ring: an overwrite after a restore was not reported");
}

void spsc_ring_self_check(void);
void spsc_ring_self_check(void)
{
	bad_nslots_rejected();
	null_args_rejected();
	valid_ring_round_trips();
	ptr_overwrite_reports_once();
}
