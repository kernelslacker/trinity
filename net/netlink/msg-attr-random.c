/*
 * Random-payload attribute emission for families with no curated
 * nla_attr_spec table (chiefly NETLINK_ROUTE, plus any family that falls
 * through pick_spec_table()); iter_nlmsg_attr() in msg-core.c dispatches
 * here.
 */
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/if_link.h>
#include <linux/if_bridge.h>
#include <linux/neighbour.h>
#include <linux/net_namespace.h>
#include "msg-internal.h"
#include "random.h"
#include "rnd.h"
#include "shm.h"
#include "utils.h"

#include "kernel/if_addr.h"
#include "kernel/nexthop.h"
#include "kernel/rtnetlink.h"

/* Forward declaration — defined in net/netlink/msg-rtnl-neigh.c.
 * Other gen_rta_* sibling declarations live in msg-internal.h;
 * this one is inline here to keep the rtnl_neightbl wire-up confined
 * to the two TUs that actually need it. */
size_t gen_rta_neightbl_payload(unsigned char *p, size_t avail,
				unsigned short nla_type);

/* Same shape as gen_rta_neightbl_payload above: declaration inline
 * here to keep the rtnl_addrlabel wire-up confined to the two TUs
 * that actually need it. */
size_t gen_rta_addrlabel_payload(unsigned char *p, size_t avail,
				 unsigned short nla_type);

/* Same shape as gen_rta_neightbl_payload above: declaration inline
 * here to keep the rtnl_stats wire-up confined to the two TUs that
 * actually need it. */
size_t gen_rta_stats_payload(unsigned char *p, size_t avail,
			     unsigned short nla_type);

/* Same shape as gen_rta_neightbl_payload above: declaration inline
 * here to keep the rtnl_action wire-up confined to the two TUs that
 * actually need it. */
size_t gen_rta_action_payload(unsigned char *p, size_t avail,
			      unsigned short nla_type);

/* Same shape as gen_rta_neightbl_payload above: declaration inline
 * here to keep the rtnl_tunnel wire-up confined to the two TUs that
 * actually need it. */
size_t gen_rta_tunnel_payload(unsigned char *p, size_t avail,
			      unsigned short nla_type);

/* Same shape as gen_rta_neightbl_payload above: declaration inline
 * here to keep the rtnl_nsid wire-up confined to the two TUs that
 * actually need it. */
size_t gen_rta_nsid_payload(unsigned char *p, size_t avail,
			    unsigned short nla_type);

/* Same shape as gen_rta_neightbl_payload above: declaration inline
 * here to keep the rtnl_chain wire-up confined to the two TUs that
 * actually need it. */
size_t gen_rta_chain_payload(unsigned char *p, size_t avail,
			     unsigned short nla_type);

/* Same shape as gen_rta_neightbl_payload above: declaration inline
 * here to keep the rtnl_linkprop wire-up confined to the two TUs that
 * actually need it. */
size_t gen_rta_linkprop_payload(unsigned char *p, size_t avail,
				unsigned short nla_type);

/*
 * Generate a structured payload for a specific rtnetlink attribute.
 * Dispatches to the appropriate per-group generator based on the
 * rtnetlink message group. Returns the payload length, or 0 for
 * random fallback.
 */
static size_t gen_rta_payload(unsigned char *buf, size_t offset, size_t buflen,
			      unsigned short nla_type, unsigned char family,
			      int rtnl_group)
{
	size_t avail = buflen - offset;
	unsigned char *p = buf + offset;

	switch (rtnl_group) {
	case 0: return gen_rta_link_payload(p, avail, nla_type);
	case 1: return gen_rta_addr_payload(p, avail, nla_type, family);
	case 2: return gen_rta_route_payload(p, avail, nla_type, family);
	case 3: return gen_rta_neigh_payload(p, avail, nla_type, family);
	case 4: return gen_rta_rule_payload(p, avail, nla_type, family);
	case 5:
	case 6:
	case 7: return gen_rta_tc_payload(p, avail, nla_type);
	case 8: return gen_rta_action_payload(p, avail, nla_type);
	case 12: return gen_rta_neightbl_payload(p, avail, nla_type);
	case 14: return gen_rta_addrlabel_payload(p, avail, nla_type);
	case 15: return gen_rta_dcb_payload(p, avail, nla_type);
	case 16: return gen_rta_netconf_payload(p, avail, nla_type);
	case 17: return gen_rta_mdba_payload(p, avail, nla_type);
	case 18: return gen_rta_nsid_payload(p, avail, nla_type);
	case 19: return gen_rta_stats_payload(p, avail, nla_type);
	case 21: return gen_rta_chain_payload(p, avail, nla_type);
	case 23: return gen_rta_linkprop_payload(p, avail, nla_type);
	case 24: return gen_rta_vlandb_payload(p, avail, nla_type);
	case 22:
	case 25: return gen_rta_nexthop_payload(p, avail, nla_type, family);
	case 26: return gen_rta_tunnel_payload(p, avail, nla_type);

	/*
	 * Group 10: RTM_GETMULTICAST (RTM_NEWMULTICAST=56).  Registered
	 * with only a .dumpit handler in IPv4 (net/ipv4/devinet.c,
	 * inet_dump_ifmcaddr), IPv6 (net/ipv6/addrconf.c,
	 * inet6_dump_ifmcaddr) and PF_PACKET (net/core/dev_addr_lists.c,
	 * dev_mc_dump()).  The kernel enumerates multicast group
	 * memberships; the request is an ifaddrmsg with one attribute,
	 * IFA_TARGET_NETNSID, which dev_mc_dump() parses strictly and the
	 * IPv4 and IPv6 dumps do on a socket that asks for strict checking.
	 *
	 * Group 11: RTM_GETANYCAST (RTM_NEWANYCAST=60).  IPv6-only,
	 * registered with only .dumpit (net/ipv6/addrconf.c,
	 * inet6_dump_ifacaddr).  The same request, and the same attribute.
	 */
	case 10: /* RTM_GETMULTICAST */
	case 11: /* RTM_GETANYCAST */
		return gen_rta_addr_payload(p, avail, nla_type, family);

	default: return 0;
	}
}

/*
 * Returns non-zero iff gen_rta_payload() for (rtnl_group, nla_type)
 * emits a nested attribute chain (one or more NLA-headered children)
 * rather than a flat scalar / struct / string payload.  A strict parse
 * (NL_VALIDATE_NESTED in validate_nla(), lib/nlattr.c) rejects
 * NLA_F_NESTED on an attribute whose policy is not nested and rejects
 * its absence on one that is — so the flag has to track the actual
 * payload shape.
 *
 * Keep this in sync with the structured-payload generators above:
 *   group 0 (link):  IFLA_LINKINFO, IFLA_AF_SPEC
 *   group 2 (route): RTA_METRICS, RTA_MULTIPATH
 *   groups 5/6/7 (tc): TCA_OPTIONS, TCA_STAB, TCA_STATS2
 *   group 8 (action): TCA_ROOT_TAB -- nested per-action chain whose
 *                   inner sub-attrs carry TCA_ACT_KIND etc.
 *   group 15 (dcb): DCB_ATTR_IEEE
 *   group 17 (mdb): MDBA_ROUTER -- always a NLA_NESTED chain (the
 *                   MDBE_ATTR_* request shape and the MDBA_ROUTER_PORT
 *                   reply shape are both nested). MDBA_MDB stays flat
 *                   here: the dominant emission is a struct br_mdb_entry
 *                   leaf and the alt MDBA_MDB_ENTRY reply shape is a
 *                   minority arm not worth a misleading nested flag.
 *   group 21 (chain): TCA_OPTIONS -- per-classifier-kind template
 *                   options nest; tc_ctl_chain doesn't consult
 *                   TCA_STAB / TCA_STATS2 so they stay flat here.
 *   group 23 (linkprop): IFLA_PROP_LIST -- required NLA_NESTED in
 *                   ifla_policy carrying IFLA_ALT_IFNAME string
 *                   children that rtnl_alt_ifname add/del walks.
 *   group 24 (vlandb): BRIDGE_VLANDB_ENTRY and
 *                   BRIDGE_VLANDB_GLOBAL_OPTIONS -- both are
 *                   NLA_NESTED in br_vlan_db_policy and the generator
 *                   always emits a typed nested chain (ENTRY_INFO /
 *                   GOPTS_ID leader plus random-payload siblings).
 *   group 26 (tunnel): VXLAN_VNIFILTER_ENTRY -- the only top-level
 *                   attr declared in vni_filter_policy (NLA_NESTED);
 *                   the inner walker drives vni_filter_entry_policy
 *                   over START / END / GROUP / GROUP6.
 * The address (group 1), neigh (group 3) and rule (group 4) generators
 * only emit flat payloads today; add their nested entries here if that
 * changes.
 */
static int rta_payload_is_nested(int rtnl_group, unsigned short nla_type)
{
	switch (rtnl_group) {
	case 0:
		return nla_type == IFLA_LINKINFO || nla_type == IFLA_AF_SPEC;
	case 2:
		return nla_type == RTA_METRICS || nla_type == RTA_MULTIPATH;
	case 5:
	case 6:
	case 7:
		return nla_type == TCA_OPTIONS || nla_type == TCA_STAB ||
		       nla_type == TCA_STATS2;
	case 8:
		return nla_type == TCA_ROOT_TAB;
	case 12:
		return nla_type == NDTA_PARMS;
	case 15:
		return nla_type == DCB_ATTR_IEEE;
	case 17:
		return nla_type == MDBA_ROUTER;
	case 21:
		return nla_type == TCA_OPTIONS;
	case 23:
		return nla_type == IFLA_PROP_LIST;
	case 24:
		return nla_type == BRIDGE_VLANDB_ENTRY ||
		       nla_type == BRIDGE_VLANDB_GLOBAL_OPTIONS;
	case 26:
		return nla_type == VXLAN_VNIFILTER_ENTRY;
	default:
		return 0;
	}
}

/*
 * Append a single nlattr to buf at offset. Returns new offset.
 * nla_type_hint is a protocol-appropriate attr type; 0 means random.
 * family is the address family from the body struct (for address sizing).
 */
size_t append_nlattr(unsigned char *buf, size_t offset, size_t buflen,
		     unsigned short nla_type_hint, unsigned char family,
		     int rtnl_group)
{
	struct nlattr nla;
	size_t payload_len;
	size_t structured_len;
	size_t total;
	unsigned short nla_type;
	bool flag;

	if (offset + NLA_HDRLEN > buflen)
		return offset;

	/* Decide the attr type first */
	if (nla_type_hint && !ONE_IN(8))
		nla_type = nla_type_hint;
	else
		nla_type = rand16();

	/* Try structured payload generation for known types */
	structured_len = gen_rta_payload(buf, offset + NLA_HDRLEN, buflen,
					nla_type, family, rtnl_group);
	/* An NLA_FLAG takes no payload, and validate_nla() refuses one with
	 * any (-ERANGE), where a 0 from gen_rta_payload() means it has none
	 * to offer: the nexthop group's flags and a qdisc request's
	 * TCA_DUMP_INVISIBLE go out empty but one time in eight. */
	flag = structured_len == 0 &&
	       (((rtnl_group == 22 || rtnl_group == 25) &&
		 (nla_type == NHA_BLACKHOLE || nla_type == NHA_FDB ||
		  nla_type == NHA_GROUPS)) ||
		(rtnl_group == 5 && nla_type == TCA_DUMP_INVISIBLE)) &&
	       !ONE_IN(8);
	if (structured_len > 0 || flag) {
		payload_len = structured_len;
	} else {
		/* Fall back to random bytes */
		payload_len = rnd_modulo_u32(64);
	}

	total = NLA_ALIGN(NLA_HDRLEN + payload_len);
	if (offset + total > buflen) {
		total = buflen - offset;
		if (total < NLA_HDRLEN)
			return offset;
		payload_len = total - NLA_HDRLEN;
	}

	nla.nla_len = NLA_HDRLEN + payload_len;
	nla.nla_type = nla_type;

	/*
	 * NLA_F_NESTED goes on a payload that is a nested attribute chain
	 * but one time in eight, since a strict parse (NL_VALIDATE_NESTED)
	 * refuses an NLA_NESTED attribute without it, and never on a
	 * structured-but-flat one (RTA_DST, RTA_OIF, IFLA_MTU, …), which a
	 * strict parse refuses with it.  Random-byte payloads
	 * (structured_len == 0, bar an empty flag) keep the 1-in-4 OR:
	 * bad-attr is intentional novelty on that path.
	 */
	if (structured_len == 0 && !flag) {
		if (ONE_IN(4))
			nla.nla_type |= NLA_F_NESTED;
	} else if (rta_payload_is_nested(rtnl_group, nla_type) && !ONE_IN(8)) {
		nla.nla_type |= NLA_F_NESTED;
	}
	if (ONE_IN(8))
		nla.nla_type |= NLA_F_NET_BYTEORDER;

	memcpy(buf + offset, &nla, NLA_HDRLEN);

	/* If we didn't do structured generation, fill with random data */
	if (structured_len == 0 && payload_len > 0)
		generate_rand_bytes(buf + offset + NLA_HDRLEN, payload_len);

	return offset + total;
}

/* NDTA_* attr types for RTM_*NEIGHTBL (rtnl group 12).  File-static
 * here rather than alongside ifla_attrs/etc. in msg-tables.c
 * to keep the rtnl_neightbl wire-up confined to the two TUs that
 * actually need it; matches the shape of the other per-group lists. */
static const unsigned short ndtbl_attrs[] = {
	NDTA_NAME, NDTA_THRESH1, NDTA_THRESH2, NDTA_THRESH3,
	NDTA_CONFIG, NDTA_PARMS, NDTA_STATS, NDTA_GC_INTERVAL,
};

/* IFLA_STATS_* attr types for RTM_*STATS (rtnl group 19).  File-static
 * here for the same reason as ndtbl_attrs above. */
static const unsigned short ifla_stats_attrs[] = {
	IFLA_STATS_LINK_64, IFLA_STATS_LINK_XSTATS,
	IFLA_STATS_LINK_XSTATS_SLAVE, IFLA_STATS_LINK_OFFLOAD_XSTATS,
	IFLA_STATS_AF_SPEC,
};

/* NETNSA_* attr types for RTM_*NSID (rtnl group 18).  File-static here
 * for the same reason as ndtbl_attrs above.  NETNSA_CURRENT_NSID is
 * reply-only in the kernel policy but is emitted so the policy
 * walker's unknown-attr arm runs alongside the live slots. */
static const unsigned short netnsa_attrs[] = {
	NETNSA_NSID, NETNSA_PID, NETNSA_FD,
	NETNSA_TARGET_NSID, NETNSA_CURRENT_NSID,
};

/* TCA_ROOT_* attr types for RTM_*ACTION (rtnl group 8).  File-static
 * here for the same reason as ndtbl_attrs above.  tc_ctl_action()
 * refuses a request without TCA_ROOT_TAB (TCA_ACT_TAB) and parses with
 * no policy; FLAGS and TIME_DELTA steer the dump, and COUNT and
 * EXT_WARN_MSG, reply-only, ride along like NETNSA_CURRENT_NSID. */
static const unsigned short tca_root_attrs[] = {
	TCA_ROOT_TAB, TCA_ROOT_FLAGS, TCA_ROOT_COUNT,
	TCA_ROOT_TIME_DELTA, TCA_ROOT_EXT_WARN_MSG,
};

/* TCA_* attr types the chain handler (rtnl group 21) actually consumes.
 * tc_ctl_chain shares rtm_tca_policy with cases 5/6/7 but only reads
 * this narrow subset; the rest of tca_attrs is silently ignored, so a
 * focused hint list keeps gen_rta_chain_payload's structured arms hit
 * instead of the random fallback. */
static const unsigned short tca_chain_attrs[] = {
	TCA_KIND, TCA_OPTIONS, TCA_CHAIN, TCA_DUMP_FLAGS,
};

/* IFLA_* attr types the linkprop handler (rtnl group 23) actually
 * consumes.  rtnl_linkprop shares ifla_policy with group 0 but only
 * acts on IFLA_PROP_LIST (required) plus IFLA_IFNAME / IFLA_ALT_IFNAME
 * (used to resolve the target dev when ifm->ifi_index is 0); the rest
 * of ifla_attrs is silently parsed and dropped, so a focused hint list
 * keeps gen_rta_linkprop_payload's structured arms hit instead of the
 * random fallback. */
static const unsigned short linkprop_attrs[] = {
	IFLA_PROP_LIST, IFLA_IFNAME, IFLA_ALT_IFNAME,
};

/* The NDA_* types the GETNEIGH handlers take, each parsing strictly:
 * rtnl_fdb_get(), the bridge's doit, needs its lookup address and takes
 * three filters, and the strict neighbour and fdb dumps take two.
 * neigh_get(), every other family's doit, takes NDA_DST alone. */
static const unsigned short nda_fdb_get_attrs[] = {
	NDA_LLADDR, NDA_MASTER, NDA_VLAN, NDA_VNI,
};
static const unsigned short nda_dump_attrs[] = { NDA_IFINDEX, NDA_MASTER };

/* The TCA_* types a qdisc add reads besides its kind's options, as
 * rtm_tca_policy types them: a rate estimator, a size table and a shared
 * block for each direction.  A qdisc dump reads TCA_DUMP_INVISIBLE alone,
 * and a filter dump tcf_tfilter_dump_policy's TCA_CHAIN and TCA_DUMP_FLAGS. */
static const unsigned short tca_qdisc_new_attrs[] = {
	TCA_KIND, TCA_OPTIONS, TCA_RATE, TCA_STAB, TCA_INGRESS_BLOCK,
	TCA_EGRESS_BLOCK,
};
static const unsigned short tca_filter_dump_attrs[] = {
	TCA_CHAIN, TCA_DUMP_FLAGS,
};

/* The NHA_* types of each nexthop op's policy in net/ipv4/nexthop.c.  Every
 * op parses strictly, so an attribute outside its policy refuses the
 * request, and a delete takes NHA_ID alone. */
static const unsigned short nha_new_attrs[] = {
	NHA_ID, NHA_GROUP, NHA_GROUP_TYPE, NHA_BLACKHOLE, NHA_OIF,
	NHA_GATEWAY, NHA_ENCAP_TYPE, NHA_ENCAP, NHA_FDB, NHA_DST_PORT,
	NHA_RES_GROUP, NHA_HW_STATS_ENABLE,
};
static const unsigned short nha_get_attrs[] = { NHA_ID, NHA_OP_FLAGS };
static const unsigned short nha_dump_attrs[] = {
	NHA_OIF, NHA_GROUPS, NHA_MASTER, NHA_FDB, NHA_OP_FLAGS,
};
static const unsigned short nha_bucket_get_attrs[] = { NHA_ID, NHA_RES_BUCKET };
static const unsigned short nha_bucket_dump_attrs[] = {
	NHA_ID, NHA_OIF, NHA_MASTER, NHA_RES_BUCKET,
};

/* Pick an nlattr type appropriate for an rtnetlink message group.
 * Returns 0 for unknown groups (caller falls back to random). */
unsigned short pick_rtnl_attr_type(const struct nlmsghdr *nlh)
{
	unsigned short nlmsg_type = nlh->nlmsg_type;
	unsigned int group;

	if (nlmsg_type < RTM_BASE || nlmsg_type >= RTM_MAX)
		return 0;

	group = (nlmsg_type - RTM_BASE) / 4;
	switch (group) {
	case 0: return ifla_attrs[rnd_modulo_u32(ifla_attrs_n)];
	case 1: return ifa_attrs[rnd_modulo_u32(ifa_attrs_n)];
	case 2: {
		unsigned short type = rta_attrs[rnd_modulo_u32(rta_attrs_n)];

		/* rtm_to_fib6_config() refuses a route add or delete that
		 * carries RTA_FLOWLABEL, and IPv4 ignores it there, so all but
		 * one time in eight they draw again; a GETROUTE reads it. */
		if (type == RTA_FLOWLABEL && nlmsg_type != RTM_GETROUTE &&
		    !ONE_IN(8))
			type = rta_attrs[rnd_modulo_u32(rta_attrs_n)];
		return type;
	}
	case 3:
		/* A GETNEIGH draws what its handler takes all but one time in
		 * eight, by its dump bit and, for the doit, its family. */
		if (nlmsg_type != RTM_GETNEIGH || ONE_IN(8))
			return nda_attrs[rnd_modulo_u32(nda_attrs_n)];
		if (nlh->nlmsg_flags & NLM_F_DUMP)
			return RAND_ARRAY(nda_dump_attrs);
		if (((const struct ndmsg *) NLMSG_DATA(nlh))->ndm_family == AF_BRIDGE)
			return RAND_ARRAY(nda_fdb_get_attrs);
		return NDA_DST;
	case 4: return fra_attrs[rnd_modulo_u32(fra_attrs_n)];
	case 5:
	case 6:
	case 7:
		/* A qdisc add and the qdisc and filter dumps draw what they
		 * read all but one time in eight. */
		if (!ONE_IN(8)) {
			bool dump = nlh->nlmsg_flags & NLM_F_DUMP;

			if (nlmsg_type == RTM_NEWQDISC)
				return RAND_ARRAY(tca_qdisc_new_attrs);
			if (nlmsg_type == RTM_GETQDISC && dump)
				return TCA_DUMP_INVISIBLE;
			if (nlmsg_type == RTM_GETTFILTER && dump)
				return RAND_ARRAY(tca_filter_dump_attrs);
		}
		return tca_attrs[rnd_modulo_u32(tca_attrs_n)].type;
	case 8: return RAND_ARRAY(tca_root_attrs);
	case 10:
	case 11: return IFA_TARGET_NETNSID;
	case 12: return RAND_ARRAY(ndtbl_attrs);
	case 14: return ifal_attrs[rnd_modulo_u32(ifal_attrs_n)];
	case 15: return dcb_attrs[rnd_modulo_u32(dcb_attrs_n)];
	case 16: return netconfa_attrs[rnd_modulo_u32(netconfa_attrs_n)];
	case 17: return mdba_attrs[rnd_modulo_u32(mdba_attrs_n)];
	case 18: return RAND_ARRAY(netnsa_attrs);
	case 19: return RAND_ARRAY(ifla_stats_attrs);
	case 21: return RAND_ARRAY(tca_chain_attrs);
	case 23: return RAND_ARRAY(linkprop_attrs);
	case 24: return bridge_vlandb_attrs[rnd_modulo_u32(bridge_vlandb_attrs_n)];
	case 22:
	case 25:
		/* A nexthop op draws from its own policy all but one time in
		 * eight, a GET by its dump bit. */
		if (ONE_IN(8))
			return nha_attrs[rnd_modulo_u32(nha_attrs_n)];
		switch (nlmsg_type) {
		case RTM_NEWNEXTHOP:
			return RAND_ARRAY(nha_new_attrs);
		case RTM_DELNEXTHOP:
			return NHA_ID;
		case RTM_GETNEXTHOP:
			return nlh->nlmsg_flags & NLM_F_DUMP ?
			       RAND_ARRAY(nha_dump_attrs) : RAND_ARRAY(nha_get_attrs);
		case RTM_GETNEXTHOPBUCKET:
			return nlh->nlmsg_flags & NLM_F_DUMP ?
			       RAND_ARRAY(nha_bucket_dump_attrs) :
			       RAND_ARRAY(nha_bucket_get_attrs);
		default:
			return nha_attrs[rnd_modulo_u32(nha_attrs_n)];
		}
	case 26: return VXLAN_VNIFILTER_ENTRY;
	default: return 0;
	}
}

/*
 * Emit a NLA_F_NESTED container at buf+offset.  The outer nlattr carries
 * the NLA_F_NESTED flag and an nla_len that covers a payload of N child
 * nlattrs (1-3) padded to NLA_ALIGNTO.  Each child's type is drawn from
 * the same per-family table used for flat attributes; payloads are sized
 * via the existing structured generators where applicable, falling back
 * to short random blobs.  Children are deliberately one level deep —
 * deeper recursion is left for a follow-up.
 *
 * Returns the new offset.  If there isn't room for a header plus at
 * least one child, the original offset is returned and no bytes are
 * written.  Bumps shm->stats.netlink_nested_attrs_emitted on success so
 * we can confirm in the dump that the new path is actually firing.
 */
size_t append_nested_attr_container(unsigned char *buf, size_t offset,
				    size_t buflen,
				    unsigned short outer_type,
				    int protocol,
				    const struct nlmsghdr *nlh,
				    unsigned char body_family,
				    int rtnl_group)
{
	struct nlattr nla;
	unsigned char *inner;
	size_t inner_avail;
	size_t inner_off = 0;
	size_t total;
	int child_count;

	/* Need outer header + at least one minimum-sized child */
	if (offset + NLA_HDRLEN + NLA_HDRLEN + 4 > buflen)
		return offset;

	inner = buf + offset + NLA_HDRLEN;
	inner_avail = buflen - offset - NLA_HDRLEN;
	/* Cap so a single nested container can't dominate the message */
	if (inner_avail > 256)
		inner_avail = 256;

	child_count = RAND_RANGE(1, 3);
	while (child_count-- > 0 && inner_off + NLA_HDRLEN + 4 <= inner_avail) {
		struct nlattr child;
		unsigned short ctype;
		size_t cpayload;
		size_t structured_len;
		size_t ctotal;

		ctype = pick_attr_hint(protocol, nlh);
		if (ctype == 0)
			ctype = rand16();

		/* Try the rtnetlink structured payload generator first; it
		 * returns 0 for non-rtnl groups and for types it doesn't know,
		 * in which case we fall back to a short random blob. */
		structured_len = gen_rta_payload(inner, inner_off + NLA_HDRLEN,
						 inner_avail, ctype,
						 body_family, rtnl_group);
		if (structured_len > 0) {
			cpayload = structured_len;
		} else {
			cpayload = RAND_RANGE(4, 32);
			if (cpayload > inner_avail - inner_off - NLA_HDRLEN)
				cpayload = inner_avail - inner_off - NLA_HDRLEN;
		}

		ctotal = NLA_ALIGN(NLA_HDRLEN + cpayload);
		if (inner_off + ctotal > inner_avail)
			break;

		child.nla_len = NLA_HDRLEN + cpayload;
		child.nla_type = ctype;
		memcpy(inner + inner_off, &child, NLA_HDRLEN);
		if (structured_len == 0 && cpayload > 0)
			generate_rand_bytes(inner + inner_off + NLA_HDRLEN,
					    cpayload);
		inner_off += ctotal;
	}

	if (inner_off == 0)
		return offset;

	nla.nla_len = NLA_HDRLEN + inner_off;
	nla.nla_type = outer_type | NLA_F_NESTED;
	memcpy(buf + offset, &nla, NLA_HDRLEN);

	total = NLA_ALIGN(NLA_HDRLEN + inner_off);
	if (offset + total > buflen)
		total = buflen - offset;

	__atomic_add_fetch(&shm->stats.netlink_nested_attrs_emitted, 1,
			   __ATOMIC_RELAXED);

	return offset + total;
}
