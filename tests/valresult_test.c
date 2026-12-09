/*
 * Self-check for valresult_alloc() (args/valresult.c): each shape reports its
 * capacity in cap and in *len_io, and nothing is allocated to stand for it.
 * The callers give the kernel buffers from the call's pools and only the
 * length word, so a block of the capacity's size, megabytes for
 * VALRESULT_HUGE, would be memory nothing uses, and one that large comes from
 * mmap, outside the heap the deferred-free gates admit, so it is never freed.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "debug.h"		/* BUG */
#include "deferred-free.h"	/* deferred_free_flush */
#include "utils-macros.h"	/* ARRAY_SIZE */
#include "valresult.h"

extern bool fake_zmalloc_tracks;	/* fake_stubs.c */
extern size_t fake_zmalloc_tracked_max;	/* fake_stubs.c */

#define NATURAL		128

/* The capacity each shape reports, as a range: HUGE only has to be far
 * past the natural one. */
static const struct {
	enum valresult_shape shape;
	size_t lo, hi;
} shapes[] = {
	{ VALRESULT_EXACT, NATURAL, NATURAL },
	{ VALRESULT_UNDER, NATURAL / 2, NATURAL / 2 },
	{ VALRESULT_EXACT_PLUS_ONE, NATURAL + 1, NATURAL + 1 },
	{ VALRESULT_HUGE, 1UL << 20, SIZE_MAX },
	{ VALRESULT_ZERO, 0, 0 },
};

void valresult_self_check(void);
void valresult_self_check(void)
{
	size_t i;

	fake_zmalloc_tracks = true;
	for (i = 0; i < ARRAY_SIZE(shapes); i++) {
		struct valresult_buf vrb;

		fake_zmalloc_tracked_max = 0;
		vrb = valresult_alloc(NATURAL, shapes[i].shape);
		if (vrb.cap < shapes[i].lo || vrb.cap > shapes[i].hi ||
		    *vrb.len_io != vrb.cap)
			BUG("valresult: a shape reports the wrong capacity");
		if (fake_zmalloc_tracked_max > sizeof(*vrb.len_io))
			BUG("valresult: a buffer was allocated for the capacity");
		valresult_free(&vrb);
	}
	deferred_free_flush();
	fake_zmalloc_tracks = false;
}
