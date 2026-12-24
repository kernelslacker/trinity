/*
 * Self-check for what generate_sockaddr() (net/sockaddr.c) makes for a family
 * it has no generator for, or one a stray write left off the table.  Its
 * length goes to move_addr_to_kernel() in net/socket.c, which answers -EINVAL
 * to anything past sizeof(struct sockaddr_storage) before it copies a byte,
 * so a length drawn from a page reaches a family's own address checks in
 * about three draws in a hundred.
 */

#include <stdint.h>
#include <stdlib.h>
#include <sys/socket.h>

#include "debug.h"		/* BUG */
#include "net.h"		/* generate_sockaddr */
#include "rnd.h"		/* rnd_state */

#define ROUNDS		8000

/* A family past the table, so no generator answers for it. */
#define NO_GENERATOR	0x7ff0

void __real_generate_sockaddr(struct sockaddr **addr, socklen_t *addrlen,
			      int pf);

void sockaddr_self_check(void);
void sockaddr_self_check(void)
{
	unsigned int i, made = 0, inside = 0, past = 0;
	unsigned int at_min = 0, at_max = 0, just_past = 0;
	uint64_t rng = rnd_state;

	for (i = 0; i < ROUNDS; i++) {
		struct sockaddr *addr = NULL;
		socklen_t len = 0;

		__real_generate_sockaddr(&addr, &len, NO_GENERATOR);
		/* Half the calls name no family at all, and are no draw. */
		if (addr->sa_family == NO_GENERATOR) {
			made++;
			if (len <= sizeof(struct sockaddr_storage))
				inside++;
			else
				past++;
			if (len == sizeof(sa_family_t))
				at_min++;
			if (len == sizeof(struct sockaddr_storage))
				at_max++;
			if (len == sizeof(struct sockaddr_storage) + 1)
				just_past++;
		}
		free(addr);
	}
	if (made < ROUNDS * 40 / 100 || made > ROUNDS * 60 / 100)
		BUG("sockaddr: the calls that make an address are not half");

	/* Fifteen in sixteen stay inside the struct the kernel copies. */
	if (inside < made * 90 / 100 || inside > made * 97 / 100)
		BUG("sockaddr: the fallback lengths are not mostly inside sockaddr_storage");
	if (past == 0)
		BUG("sockaddr: the fallback never draws a length the kernel refuses");

	/*
	 * Both ends of what the kernel takes are drawn, and the one past
	 * them is only ever a page-sized draw's, a 4095th of one in sixteen.
	 */
	if (at_min == 0 || at_max == 0)
		BUG("sockaddr: the fallback never reaches an end of the range the kernel takes");
	if (just_past > made / 400)
		BUG("sockaddr: the fallback overshoots sockaddr_storage by a byte");

	rnd_state = rng;
}
