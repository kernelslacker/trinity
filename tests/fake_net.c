/*
 * Socket domain tables for the socket() sanitiser that
 * sanitiser_owned_mask_test.c runs: every family enabled, none with a
 * protocol table, so a draw falls back to a random type.  Nothing
 * disables a family, so the search for the next enabled one aborts.
 * Also the socket() seam every netlink socket of the test binary goes
 * through, and an AF_VSOCK one for the test that hooks it.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>

#include "domains.h"
#include "net.h"
#include "params.h"

const struct protoptr net_protocols[TRINITY_PF_MAX];

/*
 * What a netlink socket() returns.  A test that opens one sets this for
 * its call and clears it after; unset, AF_NETLINK fails, so nothing here
 * can reach a real netlink socket.  The one test that hands it the real
 * call, userns_lane_test.c, does so only in helpers that have unshared a
 * netns of their own.  Every other domain goes to the real call.
 */
int (*fake_netlink_socket)(int type, int protocol);

/*
 * What an AF_VSOCK socket() returns while a test has set this; unset, the
 * call goes to the kernel, which no test relies on.
 */
int (*fake_vsock_socket)(int type, int protocol);

/*
 * What a socket() of any domain returns while a test has set this, a model
 * of the kernel's families, which sockets_probe_test.c hands the startup
 * probe; unset, the call goes on to the seams below.
 */
int (*fake_any_socket)(int domain, int type, int protocol);

/*
 * The errnos the next recv() calls fail with, in order, before recv() goes
 * to the real call again: genl_ops_test.c makes the genl resolver's recv()
 * time out or be interrupted with it.
 */
int fake_recv_errnos[4];
unsigned int fake_recv_errnos_n;

ssize_t __real_recv(int fd, void *buf, size_t len, int flags);
ssize_t __wrap_recv(int fd, void *buf, size_t len, int flags);
ssize_t __wrap_recv(int fd, void *buf, size_t len, int flags)
{
	static unsigned int next;

	if (next < fake_recv_errnos_n) {
		errno = fake_recv_errnos[next++];
		return -1;
	}
	next = 0;
	fake_recv_errnos_n = 0;
	return __real_recv(fd, buf, len, flags);
}

/* net/domains.c is not linked: the probe's log line names no family. */
const char *get_domain_name(unsigned int domain)
{
	(void)domain;
	return NULL;
}

int __real_socket(int domain, int type, int protocol);
int __wrap_socket(int domain, int type, int protocol);
int __wrap_socket(int domain, int type, int protocol)
{
	if (fake_any_socket != NULL)
		return fake_any_socket(domain, type, protocol);
	if (domain == AF_VSOCK && fake_vsock_socket != NULL)
		return fake_vsock_socket(type, protocol);
	if (domain != AF_NETLINK)
		return __real_socket(domain, type, protocol);
	if (fake_netlink_socket == NULL) {
		errno = EPROTONOSUPPORT;
		return -1;
	}
	return fake_netlink_socket(type, protocol);
}

unsigned int find_next_enabled_domain(unsigned int from)
{
	(void)from;
	fprintf(stderr, "fake find_next_enabled_domain called unexpectedly\n");
	abort();
}
