/*
 * Self-check for the 64-bit values of rand/interesting-numbers.c, on a host
 * whose unsigned long is 64 bits wide: the boundary table holds the values
 * that need the width, the sizeof overflow bases reach past 32 bits, and
 * get_interesting_value() draws values above UINT32_MAX and in the upper
 * half of the address space.
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#include "debug.h"		/* BUG */
#include "sanitise.h"		/* get_boundary_value */
#include "utils-macros.h"	/* ARRAY_SIZE */

#if __SIZEOF_LONG__ == 8

#define ROUNDS	20000

/* The table's entries that do not fit 32 bits, or sign-extend past them. */
static const unsigned long wide_boundaries[] = {
	0x100000000UL,
	0x7ffffffffffffffeUL,
	0x7fffffffffffffffUL,
	0x8000000000000000UL,
	0x8000000000000001UL,
	0xfffffffffffffffeUL,
	(unsigned long) -32769,
	(unsigned long) -129,
	0xffffffffffffffffUL,
};

static void boundary_table_holds_the_wide_values(void)
{
	bool seen[ARRAY_SIZE(wide_boundaries)] = { false };
	unsigned int i, k;

	for (i = 0; i < ROUNDS; i++) {
		unsigned long v = get_boundary_value();

		for (k = 0; k < ARRAY_SIZE(wide_boundaries); k++) {
			if (v == wide_boundaries[k])
				seen[k] = true;
		}
	}
	for (k = 0; k < ARRAY_SIZE(wide_boundaries); k++) {
		if (seen[k])
			continue;
		fprintf(stderr, "%#lx was never drawn\n", wide_boundaries[k]);
		BUG("interesting numbers: get_boundary_value() lacks a 64-bit value");
	}
}

static void overflow_bases_reach_past_32_bits(void)
{
	unsigned int i;

	for (i = 0; i < ROUNDS; i++) {
		if (get_sizeof_boundary_value() > UINT32_MAX)
			return;
	}
	BUG("interesting numbers: get_sizeof_boundary_value() never passed UINT32_MAX");
}

static void interesting_values_reach_the_upper_half(void)
{
	bool wide = false, upper = false;
	unsigned int i;

	for (i = 0; i < ROUNDS; i++) {
		unsigned long v = get_interesting_value();

		if (v > UINT32_MAX)
			wide = true;
		if (v >= 1UL << 63)
			upper = true;
	}
	if (!wide)
		BUG("interesting numbers: get_interesting_value() never passed UINT32_MAX");
	if (!upper)
		BUG("interesting numbers: get_interesting_value() never reached the upper half");
}

#endif	/* __SIZEOF_LONG__ */

void interesting_numbers_self_check(void);
void interesting_numbers_self_check(void)
{
#if __SIZEOF_LONG__ == 8
	boundary_table_holds_the_wide_values();
	overflow_bases_reach_past_32_bits();
	interesting_values_reach_the_upper_half();
#endif
}
