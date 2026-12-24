/*
 * Self-check for the AF_NETLINK option builder: netlink_setsockopt()
 * (net/netlink/af_netlink.c) refuses a membership of group 0, or of one
 * past the protocol's groups, which __netlink_kernel_create() makes 32 at
 * the least, and turns a flag on for any value but 0, so most memberships
 * drawn name a group from 1 to 32, and flags are drawn both ways.  Its
 * switch, and netlink_getsockopt()'s for NETLINK_LIST_MEMBERSHIPS, have no
 * case for the ring options the removed mmapped netlink took, which
 * answer -ENOPROTOOPT, so every option drawn is one of those it has.
 */

#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <linux/netlink.h>

#include "debug.h"		/* BUG */
#include "net.h"		/* proto_netlink, struct sockopt */
#include "utils-macros.h"	/* ARRAY_SIZE */

#include "kernel/netlink.h"	/* NETLINK_LIST_MEMBERSHIPS, NETLINK_GET_STRICT_CHK */

#define NETLINK_ROUNDS		4000
#define NETLINK_OPTVAL_LEN	4096

void netlink_sockopt_self_check(void);
void netlink_sockopt_self_check(void)
{
	struct socket_triplet route = {
		.family = PF_NETLINK, .type = SOCK_RAW,
		.protocol = NETLINK_ROUTE,
	};
	static unsigned char optval[NETLINK_OPTVAL_LEN];
	static const unsigned int handled[] = {
		NETLINK_ADD_MEMBERSHIP, NETLINK_DROP_MEMBERSHIP,
		NETLINK_PKTINFO, NETLINK_BROADCAST_ERROR, NETLINK_NO_ENOBUFS,
		NETLINK_LISTEN_ALL_NSID, NETLINK_LIST_MEMBERSHIPS,
		NETLINK_CAP_ACK, NETLINK_EXT_ACK, NETLINK_GET_STRICT_CHK,
	};
	unsigned int seen[ARRAY_SIZE(handled)] = { 0 };
	unsigned int i, j, groups = 0, joinable = 0, flags = 0, on = 0;

	for (i = 0; i < NETLINK_ROUNDS; i++) {
		struct sockopt so = { .optval = (unsigned long) optval };
		unsigned int val;

		memset(optval, 0, sizeof(optval));
		proto_netlink.setsockopt(&so, &route);
		memcpy(&val, optval, sizeof(val));

		for (j = 0; j < ARRAY_SIZE(handled); j++) {
			if (so.optname == handled[j]) {
				seen[j]++;
				break;
			}
		}
		if (j == ARRAY_SIZE(handled)) {
			fprintf(stderr, "netlink: option %lu\n", so.optname);
			BUG("netlink: an option the kernel has no case for is drawn");
		}

		switch (so.optname) {
		case NETLINK_ADD_MEMBERSHIP:
		case NETLINK_DROP_MEMBERSHIP:
			groups++;
			if (val >= 1 && val <= 32)
				joinable++;
			break;
		case NETLINK_PKTINFO:
		case NETLINK_BROADCAST_ERROR:
		case NETLINK_NO_ENOBUFS:
		case NETLINK_LISTEN_ALL_NSID:
		case NETLINK_CAP_ACK:
		case NETLINK_EXT_ACK:
		case NETLINK_GET_STRICT_CHK:
			flags++;
			if (val != 0)
				on++;
			break;
		}
	}

	for (j = 0; j < ARRAY_SIZE(handled); j++) {
		if (seen[j] == 0) {
			fprintf(stderr, "netlink: option %u\n", handled[j]);
			BUG("netlink: an option the kernel takes is never drawn");
		}
	}
	if (groups == 0 || joinable < groups * 3 / 4)
		BUG("netlink: a membership of a group the socket can join is rare");
	if (flags == 0 || on == 0 || on == flags)
		BUG("netlink: a flag is never turned on, or never off");
}
