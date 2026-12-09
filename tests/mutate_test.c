/*
 * Self-check for mutate_value() (rand/mutate.c): the mutations that snap a
 * value to a page boundary work on the whole word, so an address keeps the
 * bits above 32 instead of being cut to its low half.
 */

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

void mutate_self_check(void);
void mutate_self_check(void)
{
	alignment_keeps_the_high_bits();
}
