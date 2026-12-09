/*
 * Self-check for mutate_value() (rand/mutate.c): its mutations work on the
 * whole word.  Snapping a value to a page boundary keeps an address's bits
 * above 32 instead of cutting it to its low half, and the single-bit flip
 * reaches them.
 */

#include <stdint.h>
#include <stdio.h>

#include "arch.h"		/* page_size */
#include "debug.h"		/* BUG */
#include "sanitise.h"		/* mutate_value */

#define ROUNDS	4000

/* A user-space address, with bits set above bit 32 and inside the page. */
#define ADDR		0x7f12345678abUL

/*
 * One draw in thirty-six aligns the value down to its page, and no other
 * mutation turns this address into its own page.
 */
static void alignment_keeps_the_high_bits(void)
{
	const unsigned long page = ADDR & ~((unsigned long) page_size - 1);
	unsigned int i;

	for (i = 0; i < ROUNDS; i++) {
		if (mutate_value(ADDR) == page)
			return;
	}
	BUG("mutate: no draw aligned an address down to its page");
}

/*
 * One draw in nine flips a single bit of the word.  Of what mutate_value()
 * can do to zero, the flip is the only mutation that leaves one bit set
 * above bit 31.
 */
static void bit_flip_reaches_the_high_half(void)
{
	unsigned int i;

	for (i = 0; i < ROUNDS; i++) {
		unsigned long v = mutate_value(0);

		if (v > UINT32_MAX && (v & (v - 1)) == 0)
			return;
	}
	BUG("mutate: no draw flipped a bit above bit 31");
}

void mutate_self_check(void);
void mutate_self_check(void)
{
	alignment_keeps_the_high_bits();
	bit_flip_reaches_the_high_half();
}
