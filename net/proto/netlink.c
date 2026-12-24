#include <sys/socket.h> /* old netlink.h is broken */
#include <sys/un.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include "net.h"
#include "random.h"
#include "rnd.h"

#include "kernel/netlink.h"
#include "net/netlink/rtnl-ack-oracle.h"
static void netlink_gen_sockaddr(__unused__ struct socket_triplet *triplet, struct sockaddr **addr, socklen_t *addrlen)
{
	struct sockaddr_nl *nl;
	const unsigned long nl_groups[] = {
		RTNLGRP_NONE, RTNLGRP_LINK, RTNLGRP_NOTIFY, RTNLGRP_NEIGH,
		RTNLGRP_TC, RTNLGRP_IPV4_IFADDR, RTNLGRP_IPV4_MROUTE, RTNLGRP_IPV4_ROUTE,
		RTNLGRP_IPV4_RULE, RTNLGRP_IPV6_IFADDR, RTNLGRP_IPV6_MROUTE, RTNLGRP_IPV6_ROUTE,
		RTNLGRP_IPV6_IFINFO, RTNLGRP_NOP2,
		RTNLGRP_NOP4, RTNLGRP_IPV6_PREFIX, RTNLGRP_IPV6_RULE,
		RTNLGRP_ND_USEROPT, RTNLGRP_PHONET_IFADDR, RTNLGRP_PHONET_ROUTE, RTNLGRP_DCB,
		RTNLGRP_IPV4_NETCONF, RTNLGRP_IPV6_NETCONF, RTNLGRP_MDB, RTNLGRP_MPLS_ROUTE,
		RTNLGRP_NSID, RTNLGRP_MPLS_NETCONF,
	};

	nl = zmalloc_tracked(sizeof(struct sockaddr_nl));

	nl->nl_family = PF_NETLINK;
	nl->nl_pid = 0; // destination is always kernel
	{
		unsigned long id = RAND_ARRAY(nl_groups);
		nl->nl_groups = id ? (1u << ((id - 1) % 32)) : 0;
	}
	*addr = (struct sockaddr *) nl;
	*addrlen = sizeof(struct sockaddr_nl);
}

/* NETLINK_LIST_MEMBERSHIPS is getsockopt-only, but sanitise_getsockopt() takes
 * its level and name from this builder, so it stays; NETLINK_GET_STRICT_CHK is
 * a set option despite its name. */
static const unsigned int netlink_opts[] = {
	NETLINK_ADD_MEMBERSHIP, NETLINK_DROP_MEMBERSHIP, NETLINK_PKTINFO, NETLINK_BROADCAST_ERROR,
	NETLINK_NO_ENOBUFS, NETLINK_LISTEN_ALL_NSID,
	NETLINK_LIST_MEMBERSHIPS, NETLINK_CAP_ACK, NETLINK_EXT_ACK, NETLINK_GET_STRICT_CHK,
};

#define SOL_NETLINK 270

static void netlink_setsockopt(struct sockopt *so, __unused__ struct socket_triplet *triplet)
{
	unsigned int *optval32 = (unsigned int *) so->optval;

	so->level = SOL_NETLINK;
	so->optname = RAND_ARRAY(netlink_opts);

	so->optlen = sizeof(unsigned int);
	switch (so->optname) {
	case NETLINK_ADD_MEMBERSHIP:
	case NETLINK_DROP_MEMBERSHIP:
		/* netlink_setsockopt() refuses group 0 and any past the
		 * protocol's, which __netlink_kernel_create() makes 32 at
		 * the least. */
		*optval32 = ONE_IN(8) ? rnd_u32() : 1 + rnd_modulo_u32(32);
		break;
	default:
		/* A flag, on for any value but 0. */
		*optval32 = RAND_BOOL();
		break;
	}
}

static struct socket_triplet netlink_triplets[] = {
	{ .family = PF_NETLINK, .protocol = NETLINK_ROUTE, .type = SOCK_DGRAM },
	{ .family = PF_NETLINK, .protocol = NETLINK_USERSOCK, .type = SOCK_DGRAM },
	{ .family = PF_NETLINK, .protocol = NETLINK_SOCK_DIAG, .type = SOCK_DGRAM },
	{ .family = PF_NETLINK, .protocol = NETLINK_NFLOG, .type = SOCK_DGRAM },
	{ .family = PF_NETLINK, .protocol = NETLINK_XFRM, .type = SOCK_DGRAM },
	{ .family = PF_NETLINK, .protocol = NETLINK_SELINUX, .type = SOCK_DGRAM },
	{ .family = PF_NETLINK, .protocol = NETLINK_ISCSI, .type = SOCK_DGRAM },
	{ .family = PF_NETLINK, .protocol = NETLINK_AUDIT, .type = SOCK_DGRAM },
	{ .family = PF_NETLINK, .protocol = NETLINK_FIB_LOOKUP, .type = SOCK_DGRAM },
	{ .family = PF_NETLINK, .protocol = NETLINK_CONNECTOR, .type = SOCK_DGRAM },
	{ .family = PF_NETLINK, .protocol = NETLINK_NETFILTER, .type = SOCK_DGRAM },
	{ .family = PF_NETLINK, .protocol = NETLINK_DNRTMSG, .type = SOCK_DGRAM },
	{ .family = PF_NETLINK, .protocol = NETLINK_KOBJECT_UEVENT, .type = SOCK_DGRAM },
	{ .family = PF_NETLINK, .protocol = NETLINK_GENERIC, .type = SOCK_DGRAM },
	{ .family = PF_NETLINK, .protocol = NETLINK_SCSITRANSPORT, .type = SOCK_DGRAM },
	{ .family = PF_NETLINK, .protocol = NETLINK_ECRYPTFS, .type = SOCK_DGRAM },
	{ .family = PF_NETLINK, .protocol = NETLINK_RDMA, .type = SOCK_DGRAM },
	{ .family = PF_NETLINK, .protocol = NETLINK_CRYPTO, .type = SOCK_DGRAM },
	{ .family = PF_NETLINK, .protocol = NETLINK_SMC, .type = SOCK_DGRAM },

	{ .family = PF_NETLINK, .protocol = NETLINK_ROUTE, .type = SOCK_RAW },
	{ .family = PF_NETLINK, .protocol = NETLINK_USERSOCK, .type = SOCK_RAW },
	{ .family = PF_NETLINK, .protocol = NETLINK_SOCK_DIAG, .type = SOCK_RAW },
	{ .family = PF_NETLINK, .protocol = NETLINK_NFLOG, .type = SOCK_RAW },
	{ .family = PF_NETLINK, .protocol = NETLINK_XFRM, .type = SOCK_RAW },
	{ .family = PF_NETLINK, .protocol = NETLINK_SELINUX, .type = SOCK_RAW },
	{ .family = PF_NETLINK, .protocol = NETLINK_ISCSI, .type = SOCK_RAW },
	{ .family = PF_NETLINK, .protocol = NETLINK_AUDIT, .type = SOCK_RAW },
	{ .family = PF_NETLINK, .protocol = NETLINK_FIB_LOOKUP, .type = SOCK_RAW },
	{ .family = PF_NETLINK, .protocol = NETLINK_CONNECTOR, .type = SOCK_RAW },
	{ .family = PF_NETLINK, .protocol = NETLINK_NETFILTER, .type = SOCK_RAW },
	{ .family = PF_NETLINK, .protocol = NETLINK_DNRTMSG, .type = SOCK_RAW },
	{ .family = PF_NETLINK, .protocol = NETLINK_KOBJECT_UEVENT, .type = SOCK_RAW },
	{ .family = PF_NETLINK, .protocol = NETLINK_GENERIC, .type = SOCK_RAW },
	{ .family = PF_NETLINK, .protocol = NETLINK_SCSITRANSPORT, .type = SOCK_RAW },
	{ .family = PF_NETLINK, .protocol = NETLINK_ECRYPTFS, .type = SOCK_RAW },
	{ .family = PF_NETLINK, .protocol = NETLINK_RDMA, .type = SOCK_RAW },
	{ .family = PF_NETLINK, .protocol = NETLINK_CRYPTO, .type = SOCK_RAW },
	{ .family = PF_NETLINK, .protocol = NETLINK_SMC, .type = SOCK_RAW },

/*
  Hm, TBD

	if (st->protocol == NETLINK_SOCK_DIAG)
		st->type = rnd_modulo_u32(136);
*/
};

/* defined in net/netlink/msg.c */
void netlink_gen_msg(struct socket_triplet *triplet, void **buf, size_t *len);

/*
 * netlink_post_send - proto->post_send hook for AF_NETLINK.
 *
 * Called by post_sendmsg() after the real sendmsg() syscall completes
 * when the gen_msg path was taken.  Delegates to rtnl_oracle_drain()
 * which no-ops immediately unless rtnl_oracle_sample() marked this
 * message for sampling.
 */
static void netlink_post_send(int fd, long retval)
{
	rtnl_oracle_drain(fd, retval != -1L);
}

const struct netproto proto_netlink = {
	.name = "netlink",
	.setsockopt = netlink_setsockopt,
	.gen_sockaddr = netlink_gen_sockaddr,
	.gen_msg = netlink_gen_msg,
	.post_send = netlink_post_send,
	.valid_triplets = netlink_triplets,
	.nr_triplets = ARRAY_SIZE(netlink_triplets),
};
