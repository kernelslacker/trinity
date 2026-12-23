/*
 * Self-check for the startup probe of the socket families
 * (fds/sockets-probe.c): it latches a family off only when the kernel has
 * none, and the kernel says so with EAFNOSUPPORT for a stream and a
 * datagram socket alike.  EPROTONOSUPPORT says only that the family refused
 * protocol 0: can_create() has no protocol 0 (CAN_RAW is 1), and a build
 * with CONFIG_AF_RXRPC_IPV6 refuses every protocol but PF_INET and
 * PF_INET6.  The kernel's answers are a model behind the socket() seam.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "debug.h"		/* BUG */
#include "fds/fds-internal.h"	/* probe_unsupported_pf_families */
#include "params.h"		/* no_domains */
#include "shm.h"

#include "kernel/socket.h"

extern int (*fake_any_socket)(int domain, int type, int protocol);	/* fake_net.c */

/* The families the model knows; any other is absent, as a kernel built
 * without it answers. */
static int kernel(int domain, int type, int protocol)
{
	(void)protocol;
	switch (domain) {
	case PF_INET:
		return open("/dev/null", O_RDONLY);
	case PF_CAN:
	case PF_RXRPC:
		errno = EPROTONOSUPPORT;
		return -1;
	case PF_NFC:
		/* One type refused for its protocol, the other for the
		 * family. */
		errno = type == SOCK_STREAM ? EPROTONOSUPPORT : EAFNOSUPPORT;
		return -1;
	case PF_PACKET:
	case PF_KEY:
		errno = EPERM;
		return -1;
	default:
		errno = EAFNOSUPPORT;
		return -1;
	}
}

static void expect(const char *what, bool got, bool want)
{
	if (got == want)
		return;
	fprintf(stderr, "sockets probe: %s: latched %d, want %d\n", what, got, want);
	BUG("sockets probe: a family was latched off, or left on, wrongly");
}

void sockets_probe_self_check(void);
void sockets_probe_self_check(void)
{
	bool saved[TRINITY_PF_MAX];
	unsigned long skipped = shm->stats.no_domains.runtime_skipped;
	unsigned long latched = 0;
	unsigned int pf;

	memcpy(saved, no_domains, sizeof(saved));
	memset(no_domains, 0, sizeof(no_domains));

	fake_any_socket = kernel;
	probe_unsupported_pf_families();
	fake_any_socket = NULL;

	expect("a family that opens", no_domains[PF_INET], false);
	expect("a family with no protocol 0, CAN", no_domains[PF_CAN], false);
	expect("a family that wants a protocol, RxRPC", no_domains[PF_RXRPC], false);
	expect("a family that refuses on one type only", no_domains[PF_NFC], false);
	expect("a family only a privilege opens, AF_PACKET", no_domains[PF_PACKET], false);
	expect("a family only a privilege opens, PF_KEY", no_domains[PF_KEY], false);
	expect("a family the kernel lacks, X.25", no_domains[PF_X25], true);
	expect("a family the kernel lacks, AX.25", no_domains[PF_AX25], true);

	for (pf = 0; pf < TRINITY_PF_MAX; pf++)
		if (no_domains[pf])
			latched++;
	if (shm->stats.no_domains.runtime_skipped - skipped != latched)
		BUG("sockets probe: the families latched were not all counted");

	memcpy(no_domains, saved, sizeof(saved));
}
