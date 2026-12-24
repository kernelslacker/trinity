/*
 * Self-check for the rtnetlink message builders.  netlink_gen_msg() runs for
 * NETLINK_ROUTE, and the messages of each type a check names are held to a
 * model of what the kernel's handler for that type takes, written from the
 * kernel.  The RNG helpers it reaches are the fakes in genl_ops_test.c, and
 * the pick of a BPF program by type is fake_fds.c's, hooked to answer an fd
 * per type; no netlink socket is opened.
 */

#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <linux/fib_rules.h>
#include <linux/if_addrlabel.h>
#include <linux/bpf.h>
#include <linux/filter.h>
#include <linux/if_bridge.h>
#include <linux/if_ether.h>
#include <linux/lwtunnel.h>
#include <linux/neighbour.h>
#include <linux/net_namespace.h>
#include <linux/netlink.h>
#include <linux/nexthop.h>
#include <linux/pkt_cls.h>
#include <linux/pkt_sched.h>
#include <linux/rtnetlink.h>
#include <linux/tc_act/tc_gact.h>
#include <linux/tc_act/tc_ife.h>
#include <linux/tc_act/tc_pedit.h>
#include <linux/tc_act/tc_skbedit.h>
#include <linux/tc_act/tc_vlan.h>
#include <linux/tc_act/tc_csum.h>
#include <linux/tc_act/tc_tunnel_key.h>
#include <linux/tc_act/tc_nat.h>
#include <linux/tc_act/tc_connmark.h>
#include <linux/tc_act/tc_skbmod.h>
#include <linux/tc_act/tc_mpls.h>
#include <linux/tc_act/tc_ctinfo.h>
#include <linux/tc_act/tc_sample.h>
#include <linux/tc_act/tc_bpf.h>
#include <linux/tc_act/tc_ct.h>
#include <linux/tc_ematch/tc_em_cmp.h>
#include <linux/tc_ematch/tc_em_ipt.h>
#include <linux/tc_ematch/tc_em_meta.h>
#include <linux/tc_ematch/tc_em_nbyte.h>
#include <linux/tc_ematch/tc_em_text.h>
#include <linux/can.h>
#include <linux/netfilter.h>
#include <linux/netfilter/x_tables.h>
#include <linux/netfilter/xt_addrtype.h>
#include <linux/netfilter/xt_policy.h>
#include <linux/mpls.h>
#include <linux/if_packet.h>

#include "debug.h"		/* BUG */
#include "kernel/if_addr.h"	/* struct ifaddrmsg, IFA_TARGET_NETNSID */
#include "kernel/if_link.h"	/* the IFLA_* limits and IFLA_PACING_OFFLOAD */
#include "kernel/in.h"		/* IPPROTO_L2TP */
#include "kernel/neighbour.h"	/* NTF_EXT_EXT_VALIDATED */
#include "kernel/nexthop.h"	/* NHA_DST_PORT */
#include "kernel/rtnetlink.h"	/* RTA_FLOWLABEL */
#include "kernel/tc_mirred.h"	/* TCA_MIRRED_BLOCKID */
#include "netlink-msg.h"	/* netlink_gen_msg */
#include "socketinfo.h"		/* struct socket_triplet */
#include "utils-macros.h"	/* ARRAY_SIZE */

extern int (*fake_get_rand_bpf_prog_fd_of_type)(unsigned int prog_type);	/* fake_fds.c */
bool classic_insn_ok(const struct sock_filter *f, unsigned int pc,
		     unsigned int flen);	/* bpf_gen_test.c */
size_t gen_rta_tunnel_payload(unsigned char *p, size_t avail,
			      unsigned short nla_type);
size_t gen_rta_nsid_payload(unsigned char *p, size_t avail,
			    unsigned short nla_type);
size_t gen_rta_route_payload(unsigned char *p, size_t avail,
			     unsigned short nla_type, unsigned char family);
void mask_route_dst(struct nlmsghdr *nlh, size_t len);
size_t pair_rule_prefixes(struct nlmsghdr *nlh, size_t len, size_t cap);

#define ROUNDS		800000

/*
 * Only a lone message whose nlmsg_len is intact says where its attributes
 * end, so a batch is left out, and so is a message the generator gave a
 * corrupt length.  An attribute that does not fit its buffer is cut short to
 * fill it, which no policy takes, so a message as long as the smallest
 * buffer is left out too.
 */
#define SMALLEST_BUFFER	(NLMSG_HDRLEN + 1280)

/* lo, which every netns has. */
#define LOOPBACK_IFINDEX	1

/* A fraction of whole that part is, held to [lo, hi]. */
static void expect_fraction(unsigned int part, unsigned int whole, double lo,
			    double hi, const char *what, const char *bug)
{
	if (whole < 500 || part < whole * lo || part > whole * hi) {
		fprintf(stderr, "%s: %u of %u, want a fraction in [%.2f, %.2f]\n",
			what, part, whole, lo, hi);
		BUG(bug);
	}
}

/* The attribute at p of the len bytes left, or NULL when it does not fit. */
static const struct nlattr *fit_attr(const unsigned char *p, size_t len)
{
	const struct nlattr *nla = (const struct nlattr *) p;

	if (len < NLA_HDRLEN || nla->nla_len < NLA_HDRLEN || nla->nla_len > len)
		return NULL;
	return nla;
}

/* ---------- RTM_GETMULTICAST and RTM_GETANYCAST -------------------------- */

struct addr_dump {
	unsigned int msgs;
	unsigned int whole;		/* an ifaddrmsg in full */
	unsigned int packet, inet, inet6, other;	/* by ifa_family */
	unsigned int zero;		/* prefixlen, flags and scope all 0 */
	unsigned int index_all, index_lo;	/* ifa_index 0, and lo's */
	unsigned int attrs_ok;		/* IFA_TARGET_NETNSID alone, or nothing */
	unsigned int with_attr;		/* ... and at least one */
	unsigned int nsids, unassigned, small;	/* the ids, -1, and 0 to 3 */
	unsigned int packet_msgs, takes;	/* AF_PACKET, and those taken */
};

/*
 * The attributes of a request to one of the address dumps, whose attribute
 * policy is IFA_TARGET_NETNSID alone, an NLA_S32, parsed strictly: how many
 * it carries, or -1 when one is another id, is not four bytes or is flagged
 * a nest, or when the stream ends in bytes that are no attribute, which the
 * strict parse refuses as trailing garbage.
 */
static int target_netnsid_attrs(const unsigned char *p, size_t len)
{
	int n = 0;

	while (len >= NLA_HDRLEN) {
		const struct nlattr *nla = (const struct nlattr *) p;
		size_t total;

		if (nla->nla_len < NLA_HDRLEN || nla->nla_len > len ||
		    (nla->nla_type & NLA_TYPE_MASK) != IFA_TARGET_NETNSID ||
		    (nla->nla_type & NLA_F_NESTED) ||
		    nla->nla_len != NLA_HDRLEN + sizeof(int32_t))
			return -1;
		total = NLA_ALIGN(nla->nla_len);
		if (total > len)
			return -1;
		p += total;
		len -= total;
		n++;
	}
	return len ? -1 : n;
}

static void tally_nsids(struct addr_dump *t, const unsigned char *p, size_t len)
{
	while (len >= NLA_HDRLEN) {
		const struct nlattr *nla = (const struct nlattr *) p;
		int32_t id;

		memcpy(&id, p + NLA_HDRLEN, sizeof(id));
		t->nsids++;
		t->unassigned += id == -1;
		t->small += id >= 0 && id < 4;
		p += NLA_ALIGN(nla->nla_len);
		len -= NLA_ALIGN(nla->nla_len);
	}
}

/*
 * dev_mc_valid_dump_req() in net/core/dev_addr_lists.c, which takes the
 * AF_PACKET dump of RTM_GETMULTICAST: a whole ifaddrmsg with prefixlen,
 * flags and scope 0, and no attribute but IFA_TARGET_NETNSID.  The
 * address dumps of IPv4 and IPv6 hold their requests to the same, when the
 * socket asks for strict checking.
 */
static void tally_addr_dump(struct addr_dump *t, const struct nlmsghdr *nlh)
{
	const struct ifaddrmsg *ifm;
	const unsigned char *attrs;
	size_t attrs_len;
	bool zero;
	int n;

	t->msgs++;
	if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(*ifm)))
		return;
	t->whole++;

	ifm = NLMSG_DATA(nlh);
	switch (ifm->ifa_family) {
	case AF_PACKET:	t->packet++; break;
	case AF_INET:	t->inet++; break;
	case AF_INET6:	t->inet6++; break;
	default:	t->other++;
	}
	zero = !ifm->ifa_prefixlen && !ifm->ifa_flags && !ifm->ifa_scope;
	t->zero += zero;
	t->index_all += ifm->ifa_index == 0;
	t->index_lo += ifm->ifa_index == LOOPBACK_IFINDEX;

	attrs = (const unsigned char *) nlh + NLMSG_SPACE(sizeof(*ifm));
	attrs_len = nlh->nlmsg_len - NLMSG_SPACE(sizeof(*ifm));
	n = target_netnsid_attrs(attrs, attrs_len);
	t->attrs_ok += n >= 0;
	t->with_attr += n > 0;
	if (n > 0)
		tally_nsids(t, attrs, attrs_len);

	if (ifm->ifa_family == AF_PACKET) {
		t->packet_msgs++;
		t->takes += zero && n >= 0;
	}
}

/*
 * RTM_GETMULTICAST is registered for PF_INET, PF_INET6 and, since
 * ebff14be20c3, PF_PACKET, and RTM_GETANYCAST for PF_INET6 alone; both have
 * a dumpit and no doit.  The builder sends AF_PACKET three times in four for
 * the first, and the other two a quarter of the time between them, and
 * AF_INET6 for the second, the families it is registered for, but for the
 * one request in sixteen with a family at random; so AF_PACKET is 0.71 of
 * the first's requests and AF_INET and AF_INET6 0.13 each, and AF_INET6 0.95
 * of the second's.  The header's prefixlen, flags and scope are 0 seven
 * times in eight and random the eighth, and the index is 0 half the time and
 * lo's a quarter.  Each of up to seven attributes is an IFA_TARGET_NETNSID
 * of four bytes seven times in eight, but one draw in seven is a nest of
 * them, so about 0.48 of the requests are clear of anything the strict
 * parse refuses and 0.35 of them hold one; the ids are -1 one time in eight
 * and 0 to 3 the rest.  Over the 7800 requests or so each type has the
 * fractions have standard deviations under 0.006, and the bounds are five of
 * them out or more.
 */
static void expect_addr_dump(const struct addr_dump *t, bool multicast,
			     const char *what)
{
	expect_fraction(t->whole, t->msgs, 0.99, 1.0, what,
			"rtnl: a dump request is shorter than an ifaddrmsg");
	if (multicast) {
		expect_fraction(t->packet, t->whole, 0.60, 1.0, what,
				"rtnl: RTM_GETMULTICAST is not mostly AF_PACKET");
		expect_fraction(t->inet, t->whole, 0.05, 1.0, what,
				"rtnl: RTM_GETMULTICAST is never AF_INET");
		expect_fraction(t->inet6, t->whole, 0.05, 1.0, what,
				"rtnl: RTM_GETMULTICAST is never AF_INET6");
		expect_fraction(t->other, t->whole, 0.01, 0.15, what,
				"rtnl: RTM_GETMULTICAST is not sometimes a family it has no dumpit for");
		expect_fraction(t->takes, t->packet_msgs, 0.30, 0.50, what,
				"rtnl: AF_PACKET dump requests are not taken by dev_mc_valid_dump_req()");
	} else {
		expect_fraction(t->inet6, t->whole, 0.85, 1.0, what,
				"rtnl: RTM_GETANYCAST is not mostly AF_INET6");
		expect_fraction(t->packet, t->whole, 0.0, 0.10, what,
				"rtnl: RTM_GETANYCAST is sent as AF_PACKET, which it is not registered for");
	}
	expect_fraction(t->zero, t->whole, 0.80, 0.95, what,
			"rtnl: a dump request's prefixlen, flags and scope are not 0 seven times in eight");
	expect_fraction(t->index_all, t->whole, 0.40, 0.60, what,
			"rtnl: a dump request does not ask for every device half the time");
	expect_fraction(t->index_lo, t->whole, 0.18, 0.32, what,
			"rtnl: a dump request does not ask for lo a quarter of the time");
	expect_fraction(t->attrs_ok, t->whole, 0.38, 0.60, what,
			"rtnl: a dump request does not carry only IFA_TARGET_NETNSID");
	expect_fraction(t->with_attr, t->whole, 0.25, 0.45, what,
			"rtnl: a dump request does not carry an IFA_TARGET_NETNSID");
	expect_fraction(t->unassigned, t->nsids, 0.06, 0.20, what,
			"rtnl: an IFA_TARGET_NETNSID is not unassigned one time in eight");
	expect_fraction(t->small, t->nsids, 0.80, 0.94, what,
			"rtnl: an IFA_TARGET_NETNSID is not a small id");
}

/* ---------- The ifinfomsg of the link and linkprop types ---------------- */

struct link_header {
	unsigned int msgs;
	unsigned int zero;	/* ifi_type, ifi_flags and ifi_change all 0 */
	unsigned int index_all, index_lo;
};

static void tally_link_header(struct link_header *t, const struct nlmsghdr *nlh)
{
	const struct ifinfomsg *ifi = NLMSG_DATA(nlh);

	if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(*ifi)))
		return;
	t->msgs++;
	t->zero += !ifi->ifi_type && !ifi->ifi_flags && !ifi->ifi_change;
	t->index_all += ifi->ifi_index == 0;
	t->index_lo += ifi->ifi_index == LOOPBACK_IFINDEX;
}

/*
 * rtnl_getlink() and rtnl_linkprop() answer an index that names no device
 * -ENODEV, and a lane child's netns holds lo alone, so the builder names lo
 * half the time for RTM_GETLINK and the linkprop types.  On a socket that
 * asks for strict checking, rtnl_valid_getlink_req() refuses a GET with a
 * nonzero ifi_type, ifi_flags or ifi_change, and the dump's check any index
 * but 0 as well: a GET has the three 0 seven times in eight and asks for
 * every device a quarter of the time.  RTM_NEWLINK and RTM_SETLINK hand
 * their flags to whatever device the index names, so the other link types
 * keep a random small index, lo's one time in 64, and random flags.
 */
static void expect_link_header(const struct link_header *get,
			       const struct link_header *prop,
			       const struct link_header *other)
{
	expect_fraction(get->index_lo, get->msgs, 0.45, 0.56, "RTM_GETLINK",
			"rtnl: RTM_GETLINK does not name lo half the time");
	expect_fraction(get->index_all, get->msgs, 0.20, 0.31, "RTM_GETLINK",
			"rtnl: RTM_GETLINK does not ask for every device a quarter of the time");
	expect_fraction(get->zero, get->msgs, 0.84, 0.91, "RTM_GETLINK",
			"rtnl: RTM_GETLINK's type, flags and change are not 0 seven times in eight");
	expect_fraction(prop->index_lo, prop->msgs, 0.45, 0.56, "the linkprop types",
			"rtnl: the linkprop types do not name lo half the time");
	expect_fraction(other->index_lo, other->msgs, 0.0, 0.03,
			"RTM_NEWLINK, RTM_DELLINK and RTM_SETLINK",
			"rtnl: RTM_NEWLINK, RTM_DELLINK or RTM_SETLINK names lo more often than a random small index does");
	expect_fraction(other->zero, other->msgs, 0.0, 0.001,
			"RTM_NEWLINK, RTM_DELLINK and RTM_SETLINK",
			"rtnl: RTM_NEWLINK, RTM_DELLINK and RTM_SETLINK lose their random type, flags and change");
}

/* ---------- The tcmsg of the qdisc, class, filter and chain types ------- */

struct tc_header {
	unsigned int msgs;
	unsigned int lo;
	unsigned int block, small_block;	/* TCM_IFINDEX_MAGIC_BLOCK */
	unsigned int device, parent;	/* a device named, a parent it can have */
	unsigned int handle;	/* a qdisc's or class's handle its handler takes */
	unsigned int info;	/* a filter's priority and protocol */
};

/* A handle of the small range the builder draws from, 1:0 to 4:4. */
static bool small_tc_handle(__u32 h)
{
	return TC_H_MAJ(h) >= 0x10000 && TC_H_MAJ(h) <= 0x40000 &&
	       TC_H_MIN(h) <= 4;
}

static void tally_tc_header(struct tc_header *t, const struct nlmsghdr *nlh)
{
	const struct tcmsg *tc = NLMSG_DATA(nlh);
	unsigned short base = nlh->nlmsg_type & ~3;
	__u32 parent = tc->tcm_parent;
	__u16 proto = TC_H_MIN(tc->tcm_info);

	if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(*tc)))
		return;
	t->msgs++;
	t->lo += tc->tcm_ifindex == LOOPBACK_IFINDEX;
	if ((__u32) tc->tcm_ifindex == TCM_IFINDEX_MAGIC_BLOCK) {
		t->block++;
		t->small_block += tc->tcm_block_index >= 1 &&
				  tc->tcm_block_index <= 63;
	} else {
		t->device++;
		t->parent += parent == TC_H_ROOT || parent == TC_H_UNSPEC ||
			     small_tc_handle(parent) ||
			     (base != RTM_NEWTCLASS &&
			      (parent == TC_H_INGRESS ||
			       parent == TC_H_MAKE(TC_H_CLSACT, TC_H_MIN_INGRESS) ||
			       parent == TC_H_MAKE(TC_H_CLSACT, TC_H_MIN_EGRESS)));
	}
	switch (base) {
	case RTM_NEWQDISC:
		t->handle += TC_H_MIN(tc->tcm_handle) == 0;
		break;
	case RTM_NEWTCLASS:
		t->handle += parent == TC_H_ROOT || !TC_H_MAJ(parent) ||
			     !TC_H_MAJ(tc->tcm_handle) ||
			     TC_H_MAJ(tc->tcm_handle) == TC_H_MAJ(parent);
		break;
	case RTM_NEWTFILTER:
		t->info += TC_H_MAJ(tc->tcm_info) <= 0x80000 &&
			   (proto == htons(ETH_P_ALL) || proto == htons(ETH_P_IP) ||
			    proto == htons(ETH_P_IPV6));
		break;
	}
}

/*
 * Every qdisc, class, filter and chain request names a device first, or
 * -ENODEV, and a lane child's netns, the only one where the changes hold
 * CAP_NET_ADMIN, has lo alone: the builder names lo half the time, and a
 * filter or chain names a shared block (TCM_IFINDEX_MAGIC_BLOCK) one time
 * in eight instead, with an index a qdisc's TCA_INGRESS_BLOCK or
 * TCA_EGRESS_BLOCK can make, 1 to 63.  Past the device, seven headers in
 * eight hold to what a device whose qdiscs trinity made can answer:
 * a parent of TC_H_ROOT, 0, a small X:Y or, but for a class, which only a
 * qdisc's classes can parent, TC_H_INGRESS or a clsact minor, since any
 * other must name a qdisc that exists (-ENOENT, -EINVAL); a qdisc handle
 * with no minor (tc_modify_qdisc(), -EINVAL); a class handle whose major
 * is 0 or the parent's (tc_ctl_tclass(), -EINVAL); and a filter priority
 * of 0 or a small one, which a later request can name, beside a protocol
 * that matches traffic (ETH_P_ALL, ETH_P_IP or ETH_P_IPV6), where creating
 * a filter wants one nonzero.  The eighth header is random past the device.
 */
static void expect_tc_header(const struct tc_header *t, const char *what,
			     bool blocks)
{
	if (blocks) {
		expect_fraction(t->lo, t->msgs, 0.39, 0.49, what,
				"rtnl: a filter or chain does not name lo seven times in sixteen");
		expect_fraction(t->block, t->msgs, 0.10, 0.15, what,
				"rtnl: a filter or chain does not name a shared block one time in eight");
		expect_fraction(t->small_block, t->block, 0.84, 0.91, what,
				"rtnl: a filter's or chain's shared block is not one a qdisc can make");
	} else {
		expect_fraction(t->lo, t->msgs, 0.45, 0.56, what,
				"rtnl: a qdisc or class does not name lo half the time");
		expect_fraction(t->block, t->msgs, 0.0, 0.0, what,
				"rtnl: a qdisc or class names a shared block");
	}
	expect_fraction(t->parent, t->device, 0.84, 0.91, what,
			"rtnl: a tc parent does not name what a device of trinity's can have seven times in eight");
}

static void expect_tc_headers(const struct tc_header *qdisc,
			      const struct tc_header *tclass,
			      const struct tc_header *filter,
			      const struct tc_header *chain)
{
	expect_tc_header(qdisc, "the qdisc types", false);
	expect_fraction(qdisc->handle, qdisc->msgs, 0.84, 0.91, "the qdisc types",
			"rtnl: a qdisc handle has a minor more than one time in eight");
	expect_tc_header(tclass, "the class types", false);
	expect_fraction(tclass->handle, tclass->msgs, 0.84, 0.91, "the class types",
			"rtnl: a class handle's major is not 0 or the parent's seven times in eight");
	expect_tc_header(filter, "the filter types", true);
	expect_fraction(filter->info, filter->msgs, 0.84, 0.91, "the filter types",
			"rtnl: a filter's priority and protocol are not small and real seven times in eight");
	expect_tc_header(chain, "the chain types", true);
}

/* ---------- The TCA_* a qdisc add and the tc dumps read ----------------- */

struct tca_hints {
	unsigned int qdisc_dumps, invisible;	/* ... with TCA_DUMP_INVISIBLE */
	unsigned int filter_dumps, terse;	/* ... with TCA_DUMP_FLAGS */
	unsigned int blocks, blocks_taken;	/* a qdisc add's, 1 to 63 */
};

/* NLA_POLICY_BITFIELD32(TCA_DUMP_FLAGS_TERSE): no bit outside it in the
 * value or the selector, and none in the value outside the selector. */
static bool dump_flags_taken(const struct nlattr *nla)
{
	struct nla_bitfield32 bf;

	if (nla->nla_len != NLA_HDRLEN + sizeof(bf))
		return false;
	memcpy(&bf, (const unsigned char *) nla + NLA_HDRLEN, sizeof(bf));
	return !(bf.value & ~TCA_DUMP_FLAGS_TERSE) &&
	       !(bf.selector & ~TCA_DUMP_FLAGS_TERSE) &&
	       !(bf.value & ~bf.selector);
}

static void tally_tca_hints(struct tca_hints *t, const struct nlmsghdr *nlh)
{
	const unsigned char *p = (const unsigned char *) nlh +
				 NLMSG_SPACE(sizeof(struct tcmsg));
	bool dump = nlh->nlmsg_flags & NLM_F_DUMP;
	bool invisible = false, terse = false;
	const struct nlattr *nla;
	size_t len;
	uint32_t v;

	if (nlh->nlmsg_len < NLMSG_SPACE(sizeof(struct tcmsg)))
		return;
	len = nlh->nlmsg_len - NLMSG_SPACE(sizeof(struct tcmsg));
	while ((nla = fit_attr(p, len)) != NULL) {
		unsigned short type = nla->nla_type & NLA_TYPE_MASK;
		size_t total = NLA_ALIGN(nla->nla_len);

		if (!(nla->nla_type & NLA_F_NESTED)) {
			invisible |= type == TCA_DUMP_INVISIBLE &&
				     nla->nla_len == NLA_HDRLEN;
			terse |= type == TCA_DUMP_FLAGS && dump_flags_taken(nla);
			if (nlh->nlmsg_type == RTM_NEWQDISC &&
			    (type == TCA_INGRESS_BLOCK ||
			     type == TCA_EGRESS_BLOCK)) {
				t->blocks++;
				if (nla->nla_len == NLA_HDRLEN + sizeof(v)) {
					memcpy(&v, p + NLA_HDRLEN, sizeof(v));
					t->blocks_taken += v >= 1 && v <= 63;
				}
			}
		}
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	if (nlh->nlmsg_type == RTM_GETQDISC && dump) {
		t->qdisc_dumps++;
		t->invisible += invisible;
	} else if (nlh->nlmsg_type == RTM_GETTFILTER && dump) {
		t->filter_dumps++;
		t->terse += terse;
	}
}

/*
 * tc_dump_qdisc() reads TCA_DUMP_INVISIBLE, an NLA_FLAG, which
 * validate_nla() refuses with a payload, and tc_dump_tfilter() parses
 * tcf_tfilter_dump_policy, TCA_CHAIN and TCA_DUMP_FLAGS, an
 * NLA_BITFIELD32 of TCA_DUMP_FLAGS_TERSE; qdisc_block_indexes_set()
 * refuses a block index of 0.  The builder draws a dump's attributes from
 * what it reads all but one time in eight, sends the flag empty all but
 * one time in eight, and keeps a qdisc add's blocks to 1 to 63; with up to
 * seven attributes, one in seven a nest, 0.78 of the qdisc dumps ask for
 * the invisible qdiscs and 0.64 of the filter dumps for a terse dump.
 */
static void expect_tca_hints(const struct tca_hints *t)
{
	expect_fraction(t->invisible, t->qdisc_dumps, 0.72, 0.84,
			"RTM_GETQDISC dumps",
			"rtnl: a qdisc dump seldom asks for the invisible qdiscs");
	expect_fraction(t->terse, t->filter_dumps, 0.58, 0.70,
			"RTM_GETTFILTER dumps",
			"rtnl: a filter dump seldom asks for a terse dump");
	expect_fraction(t->blocks_taken, t->blocks, 0.99, 1.0,
			"a qdisc add's TCA_INGRESS_BLOCK and TCA_EGRESS_BLOCK",
			"rtnl: a qdisc add's block index is not one of 1 to 63");
}

/* ---------- The qdisc adds ---------------------------------------------- */

enum {
	SCH_PFIFO, SCH_BFIFO, SCH_PRIO, SCH_SFQ, SCH_TBF, SCH_HTB,
	SCH_INGRESS, SCH_CLSACT, SCH_NR,
};

static const char *const sch_kinds[SCH_NR] = {
	"pfifo", "bfifo", "prio", "sfq", "tbf", "htb", "ingress", "clsact",
};

struct qdisc_shape {
	unsigned int adds;
	unsigned int named[SCH_NR];	/* ... naming the kind */
	unsigned int kind[SCH_NR];	/* ... a qdisc its init() takes */
	unsigned int egress;		/* ... clsact making an egress block */
};

/* The nested attribute of @type in the payload of @nest, or NULL. */
static const struct nlattr *nested_attr(const struct nlattr *nest,
					unsigned short type)
{
	const unsigned char *p = (const unsigned char *) nest + NLA_HDRLEN;
	size_t len = nest->nla_len - NLA_HDRLEN;
	const struct nlattr *nla;

	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);

		if ((nla->nla_type & NLA_TYPE_MASK) == type)
			return nla;
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	return NULL;
}

/* prio_tune(): 2 to TCQ_PRIO_BANDS bands, each priority mapped to one. */
static bool prio_takes(const struct nlattr *opt)
{
	struct tc_prio_qopt q;
	unsigned int i;

	if (opt->nla_len < NLA_HDRLEN + sizeof(q))
		return false;
	memcpy(&q, (const unsigned char *) opt + NLA_HDRLEN, sizeof(q));
	if (q.bands < TCQ_MIN_PRIO_BANDS || q.bands > TCQ_PRIO_BANDS)
		return false;
	for (i = 0; i <= TC_PRIO_MAX; i++)
		if (q.priomap[i] >= q.bands)
			return false;
	return true;
}

/* sfq_change(): a power-of-two divisor up to 65536, a quantum up to 1 << 20,
 * a perturb period that HZ times keeps an int, a v1's RED thresholds as
 * red_check_params() takes them, and a limit that does not come to 1. */
static bool sfq_takes(const struct nlattr *opt)
{
	struct tc_sfq_qopt_v1 q;
	unsigned int flows, depth = 127;
	size_t plen;

	memset(&q, 0, sizeof(q));
	if (opt->nla_len < NLA_HDRLEN + sizeof(q.v0))
		return false;
	plen = opt->nla_len - NLA_HDRLEN;
	memcpy(&q, (const unsigned char *) opt + NLA_HDRLEN,
	       plen < sizeof(q) ? plen : sizeof(q));
	if (plen >= sizeof(q)) {
		if (q.Wlog >= 32 || q.Scell_log >= 32 ||
		    q.qth_max < q.qth_min)
			return false;
		if (q.depth)
			depth = q.depth < 127 ? q.depth : 127;
	}
	flows = q.v0.flows ? q.v0.flows : 128;
	return (!q.v0.divisor || (!(q.v0.divisor & (q.v0.divisor - 1)) &&
				  q.v0.divisor <= 65536)) &&
	       q.v0.quantum <= 1U << 20 && q.v0.perturb_period >= 0 &&
	       q.v0.perturb_period <= INT_MAX / 1000 && q.v0.limit != 1 &&
	       !(q.v0.limit && depth * flows == 1);
}

/* tbf_change(): TCA_TBF_PARMS, whose rate names a link layer or comes with
 * a rate table, and whose burst, from TCA_TBF_BURST or the buffer's ticks
 * of 64ns at that rate, is a byte at least; a peak rate past the rate, with
 * an MTU that comes to a byte at it. */
static bool tbf_takes(const struct nlattr *opt)
{
	const struct nlattr *parms = nested_attr(opt, TCA_TBF_PARMS);
	const struct nlattr *burst = nested_attr(opt, TCA_TBF_BURST);
	struct tc_tbf_qopt q;

	if (parms == NULL || parms->nla_len < NLA_HDRLEN + sizeof(q))
		return false;
	memcpy(&q, (const unsigned char *) parms + NLA_HDRLEN, sizeof(q));
	if (q.rate.linklayer == TC_LINKLAYER_UNAWARE &&
	    nested_attr(opt, TCA_TBF_RTAB) == NULL)
		return false;
	if (burst == NULL &&
	    ((uint64_t) q.buffer << 6) * q.rate.rate < 1000000000ULL)
		return false;
	return !q.peakrate.rate ||
	       (q.peakrate.rate > q.rate.rate &&
		((uint64_t) q.mtu << 6) * q.peakrate.rate >= 1000000000ULL);
}

/* htb_init(): TCA_HTB_INIT of TC_HTB_PROTOVER, and no offload, which takes
 * a device that can. */
static bool htb_takes(const struct nlattr *opt)
{
	const struct nlattr *init = nested_attr(opt, TCA_HTB_INIT);
	struct tc_htb_glob g;

	if (init == NULL || init->nla_len < NLA_HDRLEN + sizeof(g) ||
	    nested_attr(opt, TCA_HTB_OFFLOAD) != NULL)
		return false;
	memcpy(&g, (const unsigned char *) init + NLA_HDRLEN, sizeof(g));
	return g.version == TC_HTB_PROTOVER;
}

static bool block_takes(const struct nlattr *nla)
{
	uint32_t v;

	if (nla->nla_len != NLA_HDRLEN + sizeof(v))
		return false;
	memcpy(&v, (const unsigned char *) nla + NLA_HDRLEN, sizeof(v));
	return v >= 1 && v <= 63;
}

/* The kind the add names, or SCH_NR, and whether its init() and
 * qdisc_create() take it: the parent the kind wants, a block only for a
 * direction the kind has, and its options. */
static unsigned int qdisc_add_kind(const struct nlmsghdr *nlh, bool *taken,
				   bool *egress)
{
	const struct tcmsg *tcm = NLMSG_DATA(nlh);
	const unsigned char *p = (const unsigned char *) nlh +
				 NLMSG_SPACE(sizeof(*tcm));
	size_t len = nlh->nlmsg_len - NLMSG_SPACE(sizeof(*tcm));
	const struct nlattr *nla, *kind = NULL, *opt = NULL;
	const struct nlattr *in_block = NULL, *out_block = NULL;
	bool ingress, other = false;
	unsigned int k;

	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);

		switch (nla->nla_type & NLA_TYPE_MASK) {
		case TCA_KIND:		kind = nla; break;
		case TCA_OPTIONS:	opt = nla; break;
		case TCA_INGRESS_BLOCK:	in_block = nla; break;
		case TCA_EGRESS_BLOCK:	out_block = nla; break;
		default:		other = true;
		}
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	if (kind == NULL)
		return SCH_NR;
	for (k = 0; k < SCH_NR; k++)
		if (kind->nla_len == NLA_HDRLEN + strlen(sch_kinds[k]) + 1 &&
		    !memcmp((const unsigned char *) kind + NLA_HDRLEN,
			    sch_kinds[k], strlen(sch_kinds[k]) + 1))
			break;
	if (k == SCH_NR)
		return SCH_NR;

	ingress = k == SCH_INGRESS || k == SCH_CLSACT;
	*egress = out_block != NULL;
	*taken = false;
	if (other ||
	    (ingress ? tcm->tcm_parent != TC_H_INGRESS :
		       tcm->tcm_parent != TC_H_ROOT &&
		       TC_H_MAJ(tcm->tcm_parent) == TC_H_MAJ(TC_H_INGRESS)))
		return k;
	if ((in_block && (!ingress || !block_takes(in_block))) ||
	    (out_block && (k != SCH_CLSACT || !block_takes(out_block))))
		return k;
	switch (k) {
	case SCH_PFIFO:
	case SCH_BFIFO:
		*taken = !opt || opt->nla_len >= NLA_HDRLEN + sizeof(__u32);
		break;
	case SCH_PRIO:
		*taken = opt && prio_takes(opt);
		break;
	case SCH_SFQ:
		*taken = !opt || sfq_takes(opt);
		break;
	case SCH_TBF:
		*taken = opt && tbf_takes(opt);
		break;
	case SCH_HTB:
		*taken = opt && htb_takes(opt);
		break;
	default:
		*taken = true;
	}
	return k;
}

static void tally_qdisc_shape(struct qdisc_shape *t, const struct nlmsghdr *nlh)
{
	bool taken, egress;
	unsigned int k;

	if (nlh->nlmsg_len < NLMSG_SPACE(sizeof(struct tcmsg)))
		return;
	t->adds++;
	k = qdisc_add_kind(nlh, &taken, &egress);
	if (k == SCH_NR)
		return;
	t->named[k]++;
	if (!taken)
		return;
	t->kind[k]++;
	t->egress += k == SCH_CLSACT && egress;
}

/*
 * Every qdisc parses its own TCA_OPTIONS, flat for pfifo, bfifo, prio and
 * sfq, a nest of its own namespace for tbf and htb, and ingress and clsact
 * none, but want TC_H_INGRESS for a parent, under which qdisc_create()
 * refuses any other kind, as tc_modify_qdisc() does under a clsact minor;
 * qdisc_block_indexes_set() refuses a block for a direction the kind does
 * not have.  The builder sends seven qdisc adds in eight as one of the
 * eight kinds, drawn evenly, that its init() takes, and a clsact makes an
 * egress block half the time.
 */
static void expect_qdisc_shape(const struct qdisc_shape *t)
{
	unsigned int taken = 0, k;

	for (k = 0; k < SCH_NR; k++) {
		expect_fraction(t->named[k], t->adds, 0.08, 0.14, sch_kinds[k],
				"rtnl: a qdisc kind is not drawn for one qdisc add in eight");
		expect_fraction(t->kind[k], t->named[k], 0.97, 1.0, sch_kinds[k],
				"rtnl: a qdisc add of a kind is not one its init() takes");
		taken += t->kind[k];
	}
	expect_fraction(taken, t->adds, 0.84, 0.92, "RTM_NEWQDISC",
			"rtnl: a qdisc add is seldom one of a kind its init() takes");
	expect_fraction(t->egress, t->kind[SCH_CLSACT], 0.40, 0.60, "clsact",
			"rtnl: a clsact qdisc does not make an egress block half the time");
}

/* ---------- The ifaddrmsg of RTM_NEWADDR, RTM_DELADDR and RTM_GETADDR ---- */

struct addr_header {
	unsigned int msgs;
	unsigned int zero;	/* prefixlen, flags and scope all 0 */
	unsigned int index_all, index_lo;
	unsigned int inet;	/* AF_INET or AF_INET6 */
	unsigned int v4, v4_prefix;	/* AF_INET, with a prefix of 32 bits at most */
};

static void tally_addr_header(struct addr_header *t, const struct nlmsghdr *nlh)
{
	const struct ifaddrmsg *ifm = NLMSG_DATA(nlh);

	if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(*ifm)))
		return;
	t->msgs++;
	t->zero += !ifm->ifa_prefixlen && !ifm->ifa_flags && !ifm->ifa_scope;
	t->index_all += ifm->ifa_index == 0;
	t->index_lo += ifm->ifa_index == LOOPBACK_IFINDEX;
	t->inet += ifm->ifa_family == AF_INET || ifm->ifa_family == AF_INET6;
	if (ifm->ifa_family == AF_INET) {
		t->v4++;
		t->v4_prefix += ifm->ifa_prefixlen <= 32;
	}
}

/*
 * inet_valid_dump_ifaddr_req() and inet6_valid_dump_ifaddr_req(), the IPv4
 * and IPv6 address dumps, and inet6_rtm_valid_getaddr_req(), the IPv6 doit,
 * refuse a GET with a nonzero prefixlen, flags or scope on a socket that
 * asks for strict checking, and the dumps an index that names no device.
 * The builder leaves the three 0 seven times in eight for a GET, and its
 * index is 0 half the time and lo's a quarter.  NEW and DEL have handlers
 * under AF_INET and AF_INET6, and phonet's and MCTP's, which answer an
 * index that names no device -ENODEV, and inet_validate_rtm() refuses an
 * IPv4 add with a prefix past 32 bits; the builder names AF_INET or
 * AF_INET6 seven times in eight, with an IPv4 prefix of 32 bits at most and
 * lo's index half of those, and draws the prefixlen, flags and scope at
 * random, which leaves them all 0 about once in a few million.
 */
static void expect_addr_header(const struct addr_header *get,
			       const struct addr_header *newdel)
{
	expect_fraction(get->zero, get->msgs, 0.84, 0.91, "RTM_GETADDR",
			"rtnl: RTM_GETADDR's prefixlen, flags and scope are not 0 seven times in eight");
	expect_fraction(get->index_all, get->msgs, 0.44, 0.57, "RTM_GETADDR",
			"rtnl: RTM_GETADDR does not ask for every device half the time");
	expect_fraction(get->index_lo, get->msgs, 0.20, 0.31, "RTM_GETADDR",
			"rtnl: RTM_GETADDR does not ask for lo a quarter of the time");
	expect_fraction(newdel->zero, newdel->msgs, 0.0, 0.001,
			"RTM_NEWADDR and RTM_DELADDR",
			"rtnl: RTM_NEWADDR and RTM_DELADDR lose their random prefixlen, flags and scope");
	expect_fraction(newdel->inet, newdel->msgs, 0.88, 0.94,
			"RTM_NEWADDR and RTM_DELADDR",
			"rtnl: RTM_NEWADDR and RTM_DELADDR do not name AF_INET or AF_INET6 seven times in eight");
	expect_fraction(newdel->v4_prefix, newdel->v4, 0.94, 1.0,
			"IPv4 RTM_NEWADDR and RTM_DELADDR",
			"rtnl: an IPv4 RTM_NEWADDR or RTM_DELADDR has a prefix past 32 bits more than one time in sixteen");
	expect_fraction(newdel->index_lo, newdel->msgs, 0.39, 0.50,
			"RTM_NEWADDR and RTM_DELADDR",
			"rtnl: RTM_NEWADDR and RTM_DELADDR do not name lo about half the time");
	expect_fraction(newdel->index_all, newdel->msgs, 0.0, 0.02,
			"RTM_NEWADDR and RTM_DELADDR",
			"rtnl: RTM_NEWADDR and RTM_DELADDR name index 0, which no device has, more than one time in fifty");
}

/* ---------- The ndmsg of RTM_NEWNEIGH, RTM_DELNEIGH and RTM_GETNEIGH ---- */

struct neigh_header {
	unsigned int msgs;
	unsigned int tabled;	/* AF_INET, AF_INET6 or AF_BRIDGE */
	unsigned int taken;	/* pads, state and type 0, and a flag a GET takes */
	unsigned int index_all, index_lo;
};

static void tally_neigh_header(struct neigh_header *t, const struct nlmsghdr *nlh)
{
	const struct ndmsg *ndm = NLMSG_DATA(nlh);
	uint8_t get_flags;

	if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(*ndm)))
		return;
	t->msgs++;
	t->tabled += ndm->ndm_family == AF_INET || ndm->ndm_family == AF_INET6 ||
		     ndm->ndm_family == AF_BRIDGE;
	get_flags = ndm->ndm_family == AF_BRIDGE ? NTF_MASTER | NTF_SELF : NTF_PROXY;
	t->taken += !ndm->ndm_pad1 && !ndm->ndm_pad2 && !ndm->ndm_state &&
		    !ndm->ndm_type && !(ndm->ndm_flags & ~get_flags);
	t->index_all += ndm->ndm_ifindex == 0;
	t->index_lo += ndm->ndm_ifindex == LOOPBACK_IFINDEX;
}

/*
 * neigh_add(), neigh_delete() and neigh_get() answer -EAFNOSUPPORT to a
 * family with no neighbour table, all but AF_INET and AF_INET6, AF_BRIDGE
 * going to the fdb handlers instead, -ENODEV to an index that names no
 * device and, but for a proxy entry, -EINVAL to an index of 0, which a
 * strict dump wants.  neigh_get() and rtnl_fdb_get() refuse a nonzero pad,
 * state or type, and a flag but NTF_PROXY, or NTF_MASTER and NTF_SELF for
 * the fdb, on every socket, and the dumps the same on a socket that asks
 * for strict checking.  The builder names one of the three families seven
 * times in eight and holds a GET's header to that seven times in eight;
 * its index is 0 half the time and lo's a quarter, and NEW and DEL keep
 * their state, flags and type random, but for the bridge's flushes, whose
 * index, state and flags are a flush's (below).
 */
static void expect_neigh_header(const struct neigh_header *get,
				const struct neigh_header *newdel)
{
	unsigned int msgs = get->msgs + newdel->msgs;

	expect_fraction(get->tabled + newdel->tabled, msgs, 0.90, 0.96,
			"RTM_*NEIGH",
			"rtnl: RTM_*NEIGH does not name AF_INET, AF_INET6 or AF_BRIDGE seven times in eight");
	expect_fraction(get->taken, get->msgs, 0.84, 0.91, "RTM_GETNEIGH",
			"rtnl: RTM_GETNEIGH's state, type and flags are not a GET's seven times in eight");
	expect_fraction(get->index_all + newdel->index_all, msgs, 0.44, 0.57,
			"RTM_*NEIGH",
			"rtnl: RTM_*NEIGH does not name index 0 half the time");
	expect_fraction(get->index_lo + newdel->index_lo, msgs, 0.20, 0.31,
			"RTM_*NEIGH",
			"rtnl: RTM_*NEIGH does not name lo a quarter of the time");
	expect_fraction(newdel->taken, newdel->msgs, 0.0, 0.001,
			"RTM_NEWNEIGH and RTM_DELNEIGH",
			"rtnl: RTM_NEWNEIGH and RTM_DELNEIGH lose their random state, flags and type");
}

/* ---------- The attributes of RTM_GETNEIGH ------------------------------ */

struct getneigh_attrs {
	unsigned int doits, doits_taken;	/* AF_INET, AF_INET6 or AF_BRIDGE */
	unsigned int dumps, dumps_taken;
};

/* A GET whose attributes are all flat ones of a type its handler takes, and
 * for a doit at least one, an NDA_DST of the family's key length where the
 * doit is neigh_get(). */
static void tally_getneigh_attrs(struct getneigh_attrs *t,
				 const struct nlmsghdr *nlh)
{
	const struct ndmsg *ndm = NLMSG_DATA(nlh);
	bool dump = nlh->nlmsg_flags & NLM_F_DUMP;
	unsigned int attrs = 0, taken = 0;
	const unsigned char *p;
	const struct nlattr *nla;
	unsigned int key_len;
	size_t len;

	if (nlh->nlmsg_len < NLMSG_SPACE(sizeof(*ndm)))
		return;
	key_len = ndm->ndm_family == AF_INET6 ? 16 : 4;
	p = (const unsigned char *) nlh + NLMSG_SPACE(sizeof(*ndm));
	len = nlh->nlmsg_len - NLMSG_SPACE(sizeof(*ndm));
	while ((nla = fit_attr(p, len)) != NULL) {
		unsigned short type = nla->nla_type & NLA_TYPE_MASK;
		size_t total = NLA_ALIGN(nla->nla_len);

		attrs++;
		if (nla->nla_type & NLA_F_NESTED)
			;
		else if (dump)
			taken += type == NDA_IFINDEX || type == NDA_MASTER;
		else if (ndm->ndm_family == AF_BRIDGE)
			taken += type == NDA_LLADDR || type == NDA_MASTER ||
				 type == NDA_VLAN || type == NDA_VNI;
		else
			taken += type == NDA_DST &&
				 nla->nla_len == NLA_HDRLEN + key_len;
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	if (dump) {
		t->dumps++;
		t->dumps_taken += taken == attrs;
	} else if (ndm->ndm_family == AF_INET || ndm->ndm_family == AF_INET6 ||
		   ndm->ndm_family == AF_BRIDGE) {
		t->doits++;
		t->doits_taken += attrs && taken == attrs;
	}
}

/*
 * neigh_valid_get_req() parses neigh_get()'s attributes strictly on every
 * socket and refuses any but NDA_DST, which it needs, and neigh_get() one
 * that is not the family's key length; the bridge's rtnl_fdb_get() takes
 * NDA_LLADDR, which it needs, NDA_MASTER, NDA_VLAN and NDA_VNI, and the
 * strict neighbour and fdb dumps NDA_IFINDEX and NDA_MASTER.  The builder
 * draws a GETNEIGH's types from those seven times in eight, and the rest
 * of the attribute path still makes one in eight a random type and one in
 * seven a nested container, so about 0.24 of the doits and 0.36 of the
 * dumps carry nothing else; drawing from every NDA_* type left 0.01 and
 * 0.14.
 */
static void expect_getneigh_attrs(const struct getneigh_attrs *t)
{
	expect_fraction(t->doits_taken, t->doits, 0.17, 0.30,
			"RTM_GETNEIGH doits",
			"rtnl: a GETNEIGH doit rarely carries only what neigh_get() or rtnl_fdb_get() takes");
	expect_fraction(t->dumps_taken, t->dumps, 0.30, 0.42,
			"RTM_GETNEIGH dumps",
			"rtnl: a GETNEIGH dump rarely carries only the NDA_IFINDEX and NDA_MASTER the strict dump takes");
}

/* ---------- The NDA_* scalars ------------------------------------------ */

struct nda_scalars {
	unsigned int flags_ext, flags_ext_taken;	/* in NTF_EXT_MASK */
	unsigned int masks, masks_taken;	/* the bulk masks, u16 and u8 */
	unsigned int nh_ids, nh_ids_taken;	/* 1 to 16 */
	unsigned int indexes, indexes_taken;	/* IFINDEX and MASTER, 1 to 63 */
	unsigned int vnis, vnis_taken;		/* VNI and SRC_VNI, 24 bits */
	unsigned int vlans, vlans_taken;	/* 1 to 4094 */
};

/* A scalar's u32, or UINT32_MAX when the attribute is not four bytes. */
static uint32_t nda_u32(const struct nlattr *nla)
{
	uint32_t v;

	if (nla->nla_len != NLA_HDRLEN + sizeof(v))
		return UINT32_MAX;
	memcpy(&v, (const unsigned char *) nla + NLA_HDRLEN, sizeof(v));
	return v;
}

static void tally_nda_scalars(struct nda_scalars *t, const struct nlmsghdr *nlh)
{
	const unsigned char *p = (const unsigned char *) nlh +
				 NLMSG_SPACE(sizeof(struct ndmsg));
	size_t len;
	const struct nlattr *nla;
	uint16_t vid;
	uint32_t v;

	if (nlh->nlmsg_len < NLMSG_SPACE(sizeof(struct ndmsg)))
		return;
	len = nlh->nlmsg_len - NLMSG_SPACE(sizeof(struct ndmsg));
	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);

		v = nda_u32(nla);
		switch ((nla->nla_type & NLA_F_NESTED) ? 0 :
			nla->nla_type & NLA_TYPE_MASK) {
		case NDA_FLAGS_EXT:
			t->flags_ext++;
			t->flags_ext_taken += v != UINT32_MAX &&
				!(v & ~(NTF_EXT_MANAGED | NTF_EXT_EXT_VALIDATED));
			break;
		case NDA_NDM_STATE_MASK:
			t->masks++;
			t->masks_taken += nla->nla_len == NLA_HDRLEN + 2;
			break;
		case NDA_NDM_FLAGS_MASK:
			t->masks++;
			t->masks_taken += nla->nla_len == NLA_HDRLEN + 1;
			break;
		case NDA_NH_ID:
			t->nh_ids++;
			t->nh_ids_taken += v >= 1 && v <= 16;
			break;
		case NDA_IFINDEX:
		case NDA_MASTER:
			t->indexes++;
			t->indexes_taken += v >= 1 && v <= 63;
			break;
		case NDA_VNI:
		case NDA_SRC_VNI:
			t->vnis++;
			t->vnis_taken += v < 1U << 24;
			break;
		case NDA_VLAN:
			t->vlans++;
			if (nla->nla_len != NLA_HDRLEN + sizeof(vid))
				break;
			memcpy(&vid, p + NLA_HDRLEN, sizeof(vid));
			t->vlans_taken += vid >= 1 && vid <= 4094;
			break;
		}
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
}

/*
 * nda_policy (net/core/neighbour.c) holds NDA_FLAGS_EXT to NTF_EXT_MASK,
 * NTF_EXT_MANAGED and NTF_EXT_EXT_VALIDATED, and refuses neigh_add()'s
 * message for another bit; the bridge's bulk delete takes
 * NDA_NDM_STATE_MASK as a u16 and NDA_NDM_FLAGS_MASK as a u8, and
 * fdb_vid_parse() and the bulk policy a vid of 1 to 4094.  A device is a
 * small index, a vxlan VNI 24 bits, and a nexthop id one the nexthop shape
 * makes, 1 to 16.  The builder keeps NDA_FLAGS_EXT inside the mask seven
 * times in eight and the rest to their ranges always, but where an
 * attribute is cut short at the end of the buffer.
 */
static void expect_nda_scalars(const struct nda_scalars *t)
{
	expect_fraction(t->flags_ext_taken, t->flags_ext, 0.84, 0.91,
			"NDA_FLAGS_EXT",
			"rtnl: NDA_FLAGS_EXT is not inside NTF_EXT_MASK seven times in eight");
	expect_fraction(t->masks_taken, t->masks, 0.99, 1.0,
			"NDA_NDM_STATE_MASK and NDA_NDM_FLAGS_MASK",
			"rtnl: the fdb flush masks are not a u16 and a u8");
	expect_fraction(t->nh_ids_taken, t->nh_ids, 0.99, 1.0, "NDA_NH_ID",
			"rtnl: an NDA_NH_ID is not a nexthop id the nexthop shape makes");
	expect_fraction(t->indexes_taken, t->indexes, 0.99, 1.0,
			"NDA_IFINDEX and NDA_MASTER",
			"rtnl: an NDA_IFINDEX or NDA_MASTER is not a small device index");
	expect_fraction(t->vnis_taken, t->vnis, 0.99, 1.0,
			"NDA_VNI and NDA_SRC_VNI",
			"rtnl: an NDA_VNI or NDA_SRC_VNI does not fit a vxlan VNI's 24 bits");
	expect_fraction(t->vlans_taken, t->vlans, 0.99, 1.0, "NDA_VLAN",
			"rtnl: an NDA_VLAN is not a vid of 1 to 4094");
}

/* ---------- The nhmsg of RTM_*NEXTHOP and RTM_GETNEXTHOPBUCKET ---------- */

struct nexthop_header {
	unsigned int msgs;
	unsigned int taken;	/* a header the request's handler takes */
	unsigned int onlink;	/* flags RTNH_F_ONLINK */
};

static void tally_nexthop_header(struct nexthop_header *t,
				 const struct nlmsghdr *nlh, bool add)
{
	const struct nhmsg *nhm = NLMSG_DATA(nlh);

	if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(*nhm)))
		return;
	t->msgs++;
	t->onlink += nhm->nh_flags == RTNH_F_ONLINK;
	if (nhm->resvd || nhm->nh_scope)
		return;
	if (add)
		t->taken += !(nhm->nh_flags & ~RTNH_F_ONLINK) &&
			    (nhm->nh_family == AF_INET ||
			     nhm->nh_family == AF_INET6 ||
			     nhm->nh_family == AF_UNSPEC);
	else
		t->taken += !nhm->nh_protocol && !nhm->nh_flags;
}

/*
 * rtm_to_nh_config() refuses a nexthop add whose scope or reserved byte is
 * nonzero, whose flags hold any but RTNH_F_ONLINK or whose family is not
 * AF_INET, AF_INET6 or, for a group, AF_UNSPEC, and nh_valid_get_del_req()
 * and the dumps refuse a delete or a GET whose protocol, scope, reserved
 * byte or flags are nonzero, on every socket.  The builder keeps both to
 * that seven times in eight, and an add carries RTNH_F_ONLINK half of
 * those, but for the blackholes, fdb nexthops and fdb groups a shape
 * clears it from: about 0.30 of the adds.
 */
static void expect_nexthop_header(const struct nexthop_header *add,
				  const struct nexthop_header *other)
{
	expect_fraction(add->taken, add->msgs, 0.84, 0.91, "RTM_NEWNEXTHOP",
			"rtnl: RTM_NEWNEXTHOP's header is not one rtm_to_nh_config() takes seven times in eight");
	expect_fraction(add->onlink, add->msgs, 0.25, 0.35, "RTM_NEWNEXTHOP",
			"rtnl: RTM_NEWNEXTHOP does not carry RTNH_F_ONLINK where its shape lets it");
	expect_fraction(other->taken, other->msgs, 0.84, 0.91,
			"RTM_DELNEXTHOP, RTM_GETNEXTHOP and RTM_GETNEXTHOPBUCKET",
			"rtnl: a nexthop delete or GET does not have a zero protocol, scope and flags seven times in eight");
}

/* ---------- The NLA_FLAG attributes of RTM_*NEXTHOP --------------------- */

struct nexthop_flags {
	unsigned int flags;	/* NHA_BLACKHOLE, NHA_FDB or NHA_GROUPS */
	unsigned int empty;	/* ... with no payload and no NLA_F_NESTED */
};

static void tally_nexthop_flags(struct nexthop_flags *t,
				const struct nlmsghdr *nlh)
{
	const unsigned char *p;
	const struct nlattr *nla;
	size_t len;

	if (nlh->nlmsg_len < NLMSG_SPACE(sizeof(struct nhmsg)))
		return;
	p = (const unsigned char *) nlh + NLMSG_SPACE(sizeof(struct nhmsg));
	len = nlh->nlmsg_len - NLMSG_SPACE(sizeof(struct nhmsg));
	while ((nla = fit_attr(p, len)) != NULL) {
		unsigned short type = nla->nla_type & NLA_TYPE_MASK;
		size_t total = NLA_ALIGN(nla->nla_len);

		if (type == NHA_BLACKHOLE || type == NHA_FDB || type == NHA_GROUPS) {
			t->flags++;
			t->empty += nla->nla_len == NLA_HDRLEN &&
				    !(nla->nla_type & NLA_F_NESTED);
		}
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
}

/*
 * NHA_BLACKHOLE, NHA_FDB and NHA_GROUPS are NLA_FLAGs, which validate_nla()
 * refuses with any payload (-ERANGE), and the nexthop parses are strict, so
 * they refuse one flagged NLA_F_NESTED as well.  The builder sends them
 * empty all but one time in eight where the attribute path does not make
 * one a nested container's outer attribute, about 0.73 of them, and a
 * nexthop add's shape always does, which brings them to about 0.79; random
 * bytes left about one in a hundred empty.
 */
static void expect_nexthop_flags(const struct nexthop_flags *t)
{
	expect_fraction(t->empty, t->flags, 0.72, 0.86, "nexthop flags",
			"rtnl: NHA_BLACKHOLE, NHA_FDB and NHA_GROUPS mostly carry the payload an NLA_FLAG refuses");
}

/* ---------- NHA_GATEWAY ------------------------------------------------- */

struct nexthop_gateway {
	unsigned int gateways;	/* in AF_INET and AF_INET6 adds */
	unsigned int sized;	/* ... flat and the family's address width */
};

static void tally_nexthop_gateway(struct nexthop_gateway *t,
				  const struct nlmsghdr *nlh)
{
	const struct nhmsg *nhm = NLMSG_DATA(nlh);
	const unsigned char *p;
	const struct nlattr *nla;
	unsigned int width;
	size_t len;

	if (nlh->nlmsg_len < NLMSG_SPACE(sizeof(*nhm)) ||
	    (nhm->nh_family != AF_INET && nhm->nh_family != AF_INET6))
		return;
	width = nhm->nh_family == AF_INET6 ? 16 : 4;
	p = (const unsigned char *) nlh + NLMSG_SPACE(sizeof(*nhm));
	len = nlh->nlmsg_len - NLMSG_SPACE(sizeof(*nhm));
	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);

		if ((nla->nla_type & NLA_TYPE_MASK) == NHA_GATEWAY) {
			t->gateways++;
			t->sized += nla->nla_len == NLA_HDRLEN + width &&
				    !(nla->nla_type & NLA_F_NESTED);
		}
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
}

/*
 * rtm_to_nh_config() refuses an NHA_GATEWAY that is not the nhmsg family's
 * address, 4 bytes for AF_INET and 16 for AF_INET6.  The builder sizes it
 * to the family where the attribute path does not make it a nested
 * container's outer attribute, about 0.84 of them, and a nexthop add's
 * shape always does, which brings them to about 0.99; random bytes were
 * the right width about one time in a hundred.
 */
static void expect_nexthop_gateway(const struct nexthop_gateway *t)
{
	expect_fraction(t->sized, t->gateways, 0.94, 1.00, "NHA_GATEWAY",
			"rtnl: a nexthop's NHA_GATEWAY is mostly not its family's address width");
}

/* ---------- The attribute types of the nexthop ops ---------------------- */

enum { NH_NEW, NH_DEL, NH_GET, NH_DUMP, NH_GET_BUCKET, NH_DUMP_BUCKET, NH_OPS };

/* The NHA_* types of each op's policy in net/ipv4/nexthop.c. */
static const unsigned short nh_new_policy[] = {
	NHA_ID, NHA_GROUP, NHA_GROUP_TYPE, NHA_BLACKHOLE, NHA_OIF,
	NHA_GATEWAY, NHA_ENCAP_TYPE, NHA_ENCAP, NHA_FDB, NHA_DST_PORT,
	NHA_RES_GROUP, NHA_HW_STATS_ENABLE,
};
static const unsigned short nh_del_policy[] = { NHA_ID };
static const unsigned short nh_get_policy[] = { NHA_ID, NHA_OP_FLAGS };
static const unsigned short nh_dump_policy[] = {
	NHA_OIF, NHA_GROUPS, NHA_MASTER, NHA_FDB, NHA_OP_FLAGS,
};
static const unsigned short nh_get_bucket_policy[] = { NHA_ID, NHA_RES_BUCKET };
static const unsigned short nh_dump_bucket_policy[] = {
	NHA_ID, NHA_OIF, NHA_MASTER, NHA_RES_BUCKET,
};

static const struct {
	const unsigned short *types;
	size_t n;
	bool needs_id;		/* -EINVAL without NHA_ID */
	const char *name;
} nh_policies[NH_OPS] = {
	[NH_NEW]	= { nh_new_policy, ARRAY_SIZE(nh_new_policy), false,
			    "RTM_NEWNEXTHOP" },
	[NH_DEL]	= { nh_del_policy, ARRAY_SIZE(nh_del_policy), true,
			    "RTM_DELNEXTHOP" },
	[NH_GET]	= { nh_get_policy, ARRAY_SIZE(nh_get_policy), true,
			    "RTM_GETNEXTHOP doits" },
	[NH_DUMP]	= { nh_dump_policy, ARRAY_SIZE(nh_dump_policy), false,
			    "RTM_GETNEXTHOP dumps" },
	[NH_GET_BUCKET]	= { nh_get_bucket_policy, ARRAY_SIZE(nh_get_bucket_policy),
			    true, "RTM_GETNEXTHOPBUCKET doits" },
	[NH_DUMP_BUCKET] = { nh_dump_bucket_policy,
			     ARRAY_SIZE(nh_dump_bucket_policy), false,
			     "RTM_GETNEXTHOPBUCKET dumps" },
};

struct nexthop_attrs {
	unsigned int msgs;
	unsigned int taken;	/* types all the op's, with an NHA_ID it needs */
};

static void tally_nexthop_attrs(struct nexthop_attrs *t, const struct nlmsghdr *nlh)
{
	bool dump = nlh->nlmsg_flags & NLM_F_DUMP;
	unsigned int attrs = 0, in = 0, ids = 0;
	const unsigned char *p;
	const struct nlattr *nla;
	size_t len, i;
	int op;

	switch (nlh->nlmsg_type) {
	case RTM_NEWNEXTHOP:	op = NH_NEW; break;
	case RTM_DELNEXTHOP:	op = NH_DEL; break;
	case RTM_GETNEXTHOP:	op = dump ? NH_DUMP : NH_GET; break;
	default:		op = dump ? NH_DUMP_BUCKET : NH_GET_BUCKET; break;
	}
	if (nlh->nlmsg_len < NLMSG_SPACE(sizeof(struct nhmsg)))
		return;
	p = (const unsigned char *) nlh + NLMSG_SPACE(sizeof(struct nhmsg));
	len = nlh->nlmsg_len - NLMSG_SPACE(sizeof(struct nhmsg));
	while ((nla = fit_attr(p, len)) != NULL) {
		unsigned short type = nla->nla_type & NLA_TYPE_MASK;
		size_t total = NLA_ALIGN(nla->nla_len);

		attrs++;
		for (i = 0; i < nh_policies[op].n; i++)
			in += type == nh_policies[op].types[i];
		ids += type == NHA_ID;
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	t[op].msgs++;
	t[op].taken += in == attrs && (!nh_policies[op].needs_id || ids);
}

/*
 * Every nexthop op parses strictly against a policy of its own, and an
 * attribute outside it refuses the request; a delete, a GET doit and a
 * bucket GET doit answer -EINVAL without NHA_ID too.  The builder draws
 * each op's types from its policy seven times in eight, and the attribute
 * path still makes one in eight of them random, so about 0.38 of the
 * deletes, 0.30 of the doits and 0.53 of the dumps carry only types their
 * op takes, and about 0.62 of the adds left to those draws; with the adds
 * that go out as a shape (expect_nexthop_shapes()), about 0.91 of them.
 * Drawing from one table without NHA_ID left 0.29, none, none and 0.17 or
 * less.
 */
static void expect_nexthop_attrs(const struct nexthop_attrs *t)
{
	static const double lo[NH_OPS] = { 0.86, 0.30, 0.24, 0.46, 0.24, 0.46 };
	static const double hi[NH_OPS] = { 0.95, 0.45, 0.37, 0.61, 0.37, 0.61 };
	int op;

	for (op = 0; op < NH_OPS; op++)
		expect_fraction(t[op].taken, t[op].msgs, lo[op], hi[op],
				nh_policies[op].name,
				"rtnl: a nexthop op's attributes are mostly not the types its policy holds");
}

/* ---------- The shape of RTM_NEWNEXTHOP -------------------------------- */

enum { NH_GROUP_SHAPE, NH_BLACKHOLE_SHAPE, NH_FDB_SHAPE, NH_DEVICE_SHAPE,
       NH_SHAPES };

static const char *const nh_shape_names[NH_SHAPES] = {
	"group", "blackhole", "fdb", "device",
};

/*
 * Whether nlmsg_parse()'s strict parse against rtm_nh_policy_new keeps the
 * attribute @nla: the width its type takes, NLA_F_NESTED on a nest and only
 * there, NHA_DST_PORT at least 1 and NHA_HW_STATS_ENABLE at most 1; a type
 * the policy leaves NLA_UNSPEC, or past it, is refused.
 */
static bool nh_new_attr_ok(const struct nlattr *nla)
{
	unsigned short type = nla->nla_type & NLA_TYPE_MASK;
	bool nested = nla->nla_type & NLA_F_NESTED;
	size_t plen = nla->nla_len - NLA_HDRLEN;
	const void *data = (const unsigned char *) nla + NLA_HDRLEN;
	uint16_t port;
	uint32_t on;

	switch (type) {
	case NHA_ENCAP:
	case NHA_RES_GROUP:
		return nested;
	case NHA_GROUP:
	case NHA_GATEWAY:
		return !nested;
	case NHA_BLACKHOLE:
	case NHA_FDB:
		return !nested && plen == 0;
	case NHA_GROUP_TYPE:
	case NHA_ENCAP_TYPE:
		return !nested && plen == 2;
	case NHA_ID:
	case NHA_OIF:
		return !nested && plen == 4;
	case NHA_DST_PORT:
		if (nested || plen != sizeof(port))
			return false;
		memcpy(&port, data, sizeof(port));
		return ntohs(port) >= 1;
	case NHA_HW_STATS_ENABLE:
		if (nested || plen != sizeof(on))
			return false;
		memcpy(&on, data, sizeof(on));
		return on <= 1;
	default:
		return false;
	}
}

/*
 * nh_check_attr_group(): a nonzero whole number of entries, none with a
 * reserved word or the weight 0x10000, no id twice; and no attribute past
 * NHA_GROUP_TYPE but NHA_HW_STATS_ENABLE, NHA_FDB and, for a resilient
 * group, NHA_RES_GROUP.
 */
static bool nh_group_ok(const struct nlattr *const *tb, unsigned int last)
{
	const struct nlattr *grp = tb[NHA_GROUP];
	size_t len = grp->nla_len - NLA_HDRLEN;
	struct nexthop_grp e[64];
	uint16_t type = NEXTHOP_GRP_TYPE_MPATH;
	size_t n, i, j;

	if (tb[NHA_GROUP_TYPE] != NULL)
		memcpy(&type, (const unsigned char *) tb[NHA_GROUP_TYPE] +
		       NLA_HDRLEN, sizeof(type));
	if (type > NEXTHOP_GRP_TYPE_MAX)
		return false;
	if (len == 0 || len % sizeof(e[0]) != 0 || len > sizeof(e))
		return false;
	n = len / sizeof(e[0]);
	memcpy(e, (const unsigned char *) grp + NLA_HDRLEN, len);
	for (i = 0; i < n; i++) {
		if (e[i].resvd2 != 0 ||
		    (e[i].weight == 0xff && e[i].weight_high == 0xff))
			return false;
		for (j = i + 1; j < n; j++)
			if (e[i].id == e[j].id)
				return false;
	}
	for (i = NHA_GROUP_TYPE + 1; i <= last; i++) {
		if (tb[i] == NULL || i == NHA_HW_STATS_ENABLE || i == NHA_FDB)
			continue;
		if (i == NHA_RES_GROUP && type == NEXTHOP_GRP_TYPE_RES)
			continue;
		return false;
	}
	return true;
}

/*
 * The shape rtm_to_nh_config() takes the nexthop add @nlh as, after the
 * strict parse, or -1 when one of them refuses it.  Each type's last
 * attribute is the one the parse keeps.
 */
static int nexthop_add_shape(const struct nlmsghdr *nlh)
{
	const struct nhmsg *nhm = NLMSG_DATA(nlh);
	const struct nlattr *tb[NHA_DST_PORT + 1] = { NULL };
	const unsigned char *p;
	const struct nlattr *nla;
	size_t len, width;

	if (nlh->nlmsg_len < NLMSG_SPACE(sizeof(*nhm)))
		return -1;
	p = (const unsigned char *) nlh + NLMSG_SPACE(sizeof(*nhm));
	len = nlh->nlmsg_len - NLMSG_SPACE(sizeof(*nhm));
	while (len > 0) {
		size_t total;

		nla = fit_attr(p, len);
		if (nla == NULL || !nh_new_attr_ok(nla))
			return -1;
		tb[nla->nla_type & NLA_TYPE_MASK] = nla;
		total = NLA_ALIGN(nla->nla_len);
		if (total >= len)
			break;
		p += total;
		len -= total;
	}

	if (nhm->resvd || nhm->nh_scope || (nhm->nh_flags & ~RTNH_F_ONLINK))
		return -1;
	if (nhm->nh_family != AF_INET && nhm->nh_family != AF_INET6 &&
	    !(nhm->nh_family == AF_UNSPEC && tb[NHA_GROUP] != NULL))
		return -1;
	if (tb[NHA_FDB] != NULL &&
	    (tb[NHA_OIF] != NULL || tb[NHA_BLACKHOLE] != NULL ||
	     tb[NHA_ENCAP] != NULL || tb[NHA_ENCAP_TYPE] != NULL ||
	     nhm->nh_flags))
		return -1;
	if (tb[NHA_DST_PORT] != NULL &&
	    (tb[NHA_FDB] == NULL || tb[NHA_GATEWAY] == NULL))
		return -1;
	if (tb[NHA_GROUP] != NULL)
		return nhm->nh_family == AF_UNSPEC &&
		       nh_group_ok(tb, NHA_DST_PORT) ? NH_GROUP_SHAPE : -1;
	if (tb[NHA_BLACKHOLE] != NULL)
		return tb[NHA_GATEWAY] == NULL && tb[NHA_OIF] == NULL &&
		       tb[NHA_ENCAP] == NULL && tb[NHA_ENCAP_TYPE] == NULL &&
		       tb[NHA_FDB] == NULL ? NH_BLACKHOLE_SHAPE : -1;
	if (tb[NHA_FDB] == NULL && tb[NHA_OIF] == NULL)
		return -1;
	width = nhm->nh_family == AF_INET6 ? 16 : 4;
	if (tb[NHA_GATEWAY] != NULL ?
	    tb[NHA_GATEWAY]->nla_len != NLA_HDRLEN + width :
	    (nhm->nh_flags & RTNH_F_ONLINK))
		return -1;
	if ((tb[NHA_ENCAP] == NULL) != (tb[NHA_ENCAP_TYPE] == NULL) ||
	    tb[NHA_HW_STATS_ENABLE] != NULL)
		return -1;
	return tb[NHA_FDB] != NULL ? NH_FDB_SHAPE : NH_DEVICE_SHAPE;
}

struct nexthop_shapes {
	unsigned int adds;
	unsigned int taken[NH_SHAPES];
};

static void tally_nexthop_shape(struct nexthop_shapes *t,
				const struct nlmsghdr *nlh)
{
	int shape = nexthop_add_shape(nlh);

	t->adds++;
	if (shape >= 0)
		t->taken[shape]++;
}

/*
 * rtm_to_nh_config() takes a nexthop add in one of four shapes and refuses
 * another's attributes beside it, so seven adds in eight whose header it
 * takes, about 0.76 of them, go out as one: a group for AF_UNSPEC, a third
 * of them, and a blackhole, an fdb nexthop and a device nexthop, a quarter,
 * a quarter and a half of the rest.  Independent draws made about 0.015 of
 * them that it took.
 */
static void expect_nexthop_shapes(const struct nexthop_shapes *t)
{
	static const double lo[NH_SHAPES] = { 0.22, 0.10, 0.10, 0.22 };
	static const double hi[NH_SHAPES] = { 0.30, 0.16, 0.16, 0.30 };
	unsigned int taken = 0;
	int shape;

	for (shape = 0; shape < NH_SHAPES; shape++) {
		expect_fraction(t->taken[shape], t->adds, lo[shape], hi[shape],
				nh_shape_names[shape],
				"rtnl: a nexthop add seldom takes this shape whole");
		taken += t->taken[shape];
	}
	expect_fraction(taken, t->adds, 0.72, 0.84, "RTM_NEWNEXTHOP",
			"rtnl: a nexthop add is mostly not one rtm_to_nh_config() takes");
}

/* ---------- The fib_rule_hdr of RTM_NEWRULE, RTM_DELRULE and RTM_GETRULE - */

struct rule_header {
	unsigned int msgs;
	unsigned int taken;	/* a header the request's handler takes */
	unsigned int unspec;	/* AF_UNSPEC, every family's rules */
	unsigned int ruled;	/* an add or delete in a family with rules ops */
	unsigned int prefixed;	/* ... with a nonzero src_len or dst_len */
	unsigned int paired;	/* ... each one taken with its address */
};

/* The address size of a family's rules ops, 0 for a family without. */
static unsigned int rule_addr_size(unsigned char family)
{
	switch (family) {
	case AF_INET:
	case RTNL_FAMILY_IPMR:
		return 4;
	case AF_INET6:
	case RTNL_FAMILY_IP6MR:
		return 16;
	}
	return 0;
}

/*
 * fib_nl2rule() takes a prefix length of 0, or one within the family's
 * address bits whose FRA_SRC or FRA_DST holds an address of the family's
 * size: the last of its type, which the liberal parse keeps, in the
 * attributes of the message's first len bytes, the parse stopping at the
 * first one that does not fit.
 */
static bool rule_prefix_paired(const struct nlmsghdr *nlh, size_t len,
			       unsigned int plen, unsigned short type,
			       unsigned int size)
{
	const unsigned char *p = (const unsigned char *) nlh +
				 NLMSG_SPACE(sizeof(struct fib_rule_hdr));
	const struct nlattr *nla;
	int last = -1;

	if (plen == 0)
		return true;
	if (plen > size * 8 || len < NLMSG_SPACE(sizeof(struct fib_rule_hdr)))
		return false;
	len -= NLMSG_SPACE(sizeof(struct fib_rule_hdr));
	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);

		if ((nla->nla_type & NLA_TYPE_MASK) == type)
			last = nla->nla_len - NLA_HDRLEN;
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	return last == (int) size;
}

static void tally_rule_header(struct rule_header *t, const struct nlmsghdr *nlh,
			      bool get)
{
	const struct fib_rule_hdr *frh = NLMSG_DATA(nlh);
	unsigned int size;
	bool paired;

	if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(*frh)))
		return;
	t->msgs++;
	t->unspec += frh->family == AF_UNSPEC;
	if (frh->res1 || frh->res2)
		return;
	size = rule_addr_size(frh->family);
	if (get) {
		t->taken += (size || frh->family == AF_UNSPEC) &&
			    !frh->src_len && !frh->dst_len && !frh->tos &&
			    !frh->table && !frh->action && !frh->flags;
		return;
	}
	if (!size)
		return;
	paired = rule_prefix_paired(nlh, nlh->nlmsg_len, frh->src_len,
				    FRA_SRC, size) &&
		 rule_prefix_paired(nlh, nlh->nlmsg_len, frh->dst_len,
				    FRA_DST, size);
	t->ruled++;
	if (frh->src_len || frh->dst_len) {
		t->prefixed++;
		t->paired += paired;
	}
	t->taken += paired && !(frh->tos & IPTOS_ECN_MASK) &&
		    (frh->family != AF_INET || !(frh->tos & ~IPTOS_TOS_MASK));
}

/*
 * fib_newrule() and fib_delrule() answer -EAFNOSUPPORT to a family with no
 * rules ops, all but AF_INET, AF_INET6, RTNL_FAMILY_IPMR and
 * RTNL_FAMILY_IP6MR, and fib_nl2rule() refuses a nonzero src_len or dst_len
 * without the FRA_SRC or FRA_DST it needs; the IPv4 and IPv6 rules refuse a
 * tos with an ECN bit, and IPv4 a bit outside IPTOS_TOS_MASK.  The dump
 * takes those families and AF_UNSPEC, and on a socket that asks for strict
 * checking refuses anything else in the header that is not 0.  The builder
 * keeps a dump to that seven times in eight, asking for every family one
 * time in five.  An add or delete names a family with rules ops seven
 * times in eight and draws each prefix half the time, and seven prefixed
 * rules in eight get the addresses they lack once the attributes are in
 * (pairs_rule_prefixes_with_addresses() holds that step to the rate), so
 * about 0.8 of them are taken.
 */
static void expect_rule_header(const struct rule_header *get,
			       const struct rule_header *newdel)
{
	expect_fraction(get->taken, get->msgs, 0.84, 0.91, "RTM_GETRULE",
			"rtnl: RTM_GETRULE's header is not one the rule dump takes seven times in eight");
	expect_fraction(get->unspec, get->msgs, 0.15, 0.24, "RTM_GETRULE",
			"rtnl: RTM_GETRULE does not ask for every family's rules one time in five");
	expect_fraction(newdel->taken, newdel->msgs, 0.76, 0.85,
			"RTM_NEWRULE and RTM_DELRULE",
			"rtnl: a rule add or delete is not one fib_nl2rule() and its family take about 0.8 of the time");
	expect_fraction(newdel->prefixed, newdel->ruled, 0.70, 0.82,
			"rule add or delete prefixes",
			"rtnl: a rule add or delete does not carry a prefix about three times in four");
	expect_fraction(newdel->paired, newdel->prefixed, 0.82, 0.93,
			"rule prefixes with their addresses",
			"rtnl: a prefixed rule does not carry the addresses fib_nl2rule() wants seven times in eight");
}

/* ---------- The ifaddrlblmsg of RTM_*ADDRLABEL --------------------------- */

struct addrlabel_header {
	unsigned int msgs;
	unsigned int inet6;	/* AF_INET6 */
	unsigned int index_all, index_lo, index_small;	/* 0, lo's, under 64 */
	unsigned int taken;	/* no flags, seq or reserved, a prefix of 0 or 128 */
};

static void tally_addrlabel_header(struct addrlabel_header *t,
				   const struct nlmsghdr *nlh)
{
	const struct ifaddrlblmsg *ifal = NLMSG_DATA(nlh);

	if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(*ifal)))
		return;
	t->msgs++;
	t->inet6 += ifal->ifal_family == AF_INET6;
	t->index_all += ifal->ifal_index == 0;
	t->index_lo += ifal->ifal_index == LOOPBACK_IFINDEX;
	t->index_small += ifal->ifal_index < 64;
	t->taken += !ifal->__ifal_reserved && !ifal->ifal_flags &&
		    !ifal->ifal_seq &&
		    (ifal->ifal_prefixlen == 0 || ifal->ifal_prefixlen == 128);
}

/*
 * net/ipv6/addrlabel.c registers the three types for PF_INET6 alone, and
 * an add and the GET doit refuse an index that names no device.  The GET
 * doit wants a prefix of 128 and, on a socket that asks for strict
 * checking, no flags or seq, and the dump a header of zeros.  The builder
 * names AF_INET6 and an index of 0, lo's or one under 64 seven times in
 * eight, 0 half of those and lo's a quarter, and a GET a prefix of 128 or
 * 0 with no flags or seq; an add or delete keeps its random flags and seq,
 * which neither reads.
 */
static void expect_addrlabel_header(const struct addrlabel_header *get,
				    const struct addrlabel_header *newdel)
{
	unsigned int msgs = get->msgs + newdel->msgs;

	expect_fraction(get->inet6 + newdel->inet6, msgs, 0.86, 0.93,
			"RTM_*ADDRLABEL",
			"rtnl: RTM_*ADDRLABEL does not name AF_INET6 seven times in eight");
	expect_fraction(get->index_small + newdel->index_small, msgs, 0.84, 0.91,
			"RTM_*ADDRLABEL",
			"rtnl: RTM_*ADDRLABEL's index is not 0, lo's or a small one seven times in eight");
	expect_fraction(get->index_all + newdel->index_all, msgs, 0.38, 0.50,
			"RTM_*ADDRLABEL",
			"rtnl: RTM_*ADDRLABEL does not name index 0 about half the time");
	expect_fraction(get->index_lo + newdel->index_lo, msgs, 0.17, 0.28,
			"RTM_*ADDRLABEL",
			"rtnl: RTM_*ADDRLABEL does not name lo about a quarter of the time");
	expect_fraction(get->taken, get->msgs, 0.84, 0.91, "RTM_GETADDRLABEL",
			"rtnl: RTM_GETADDRLABEL's header is not one the GET takes seven times in eight");
	expect_fraction(newdel->taken, newdel->msgs, 0.0, 0.001,
			"RTM_NEWADDRLABEL and RTM_DELADDRLABEL",
			"rtnl: RTM_NEWADDRLABEL and RTM_DELADDRLABEL lose their random flags and seq");
}

/* ---------- The if_stats_msg of RTM_GETSTATS and RTM_SETSTATS ------------ */

struct stats_header {
	unsigned int msgs;
	unsigned int taken;	/* a header the request's handler takes */
	unsigned int index_lo;
};

static void tally_stats_header(struct stats_header *t,
			       const struct nlmsghdr *nlh, bool set)
{
	const struct if_stats_msg *ifsm = NLMSG_DATA(nlh);

	if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(*ifsm)))
		return;
	t->msgs++;
	t->index_lo += ifsm->ifindex == LOOPBACK_IFINDEX;
	if (ifsm->pad1 || ifsm->pad2 || ifsm->ifindex >= 64)
		return;
	if (set)
		t->taken += ifsm->family == AF_UNSPEC && ifsm->ifindex &&
			    !ifsm->filter_mask;
	else
		t->taken += ifsm->filter_mask &&
			    ifsm->filter_mask < IFLA_STATS_FILTER_BIT(IFLA_STATS_MAX + 1);
}

/*
 * rtnl_stats_get() and rtnl_stats_set() answer an index that names no
 * device -ENODEV, or -EINVAL for 0; the GET and the dump refuse a filter
 * mask of 0, and on a socket that asks for strict checking one past the
 * IFLA_STATS_* bits; the SET refuses any filter mask and a family but
 * AF_UNSPEC.  The builder keeps both to that seven times in eight, a GET
 * naming lo a quarter of the time, as RTM_GETADDR does, and a SET half.
 */
static void expect_stats_header(const struct stats_header *get,
				const struct stats_header *set)
{
	expect_fraction(get->taken, get->msgs, 0.84, 0.91, "RTM_GETSTATS",
			"rtnl: RTM_GETSTATS's filter mask is not a few IFLA_STATS_* bits seven times in eight");
	expect_fraction(get->index_lo, get->msgs, 0.17, 0.28, "RTM_GETSTATS",
			"rtnl: RTM_GETSTATS does not name lo about a quarter of the time");
	expect_fraction(set->taken, set->msgs, 0.83, 0.91, "RTM_SETSTATS",
			"rtnl: RTM_SETSTATS's header is not one rtnl_stats_set() takes seven times in eight");
	expect_fraction(set->index_lo, set->msgs, 0.39, 0.50, "RTM_SETSTATS",
			"rtnl: RTM_SETSTATS does not name lo about half the time");
}

/* ---------- The br_port_msg of RTM_*MDB and br_vlan_msg of RTM_*VLAN ----- */

struct bridge_header {
	unsigned int msgs;
	unsigned int bridge;	/* AF_BRIDGE */
	unsigned int index_all;	/* index 0 */
};

static void tally_bridge_header(struct bridge_header *t,
				const struct nlmsghdr *nlh, bool mdb)
{
	const struct br_port_msg *bpm = NLMSG_DATA(nlh);
	const struct br_vlan_msg *bvm = NLMSG_DATA(nlh);

	if (nlh->nlmsg_len < NLMSG_LENGTH(mdb ? sizeof(*bpm) : sizeof(*bvm)))
		return;
	t->msgs++;
	t->bridge += (mdb ? bpm->family : bvm->family) == AF_BRIDGE;
	t->index_all += (mdb ? bpm->ifindex : bvm->ifindex) == 0;
}

/*
 * rtnetlink.c registers the MDB types for PF_BRIDGE alone, and br_vlan.c
 * the VLAN ones, so rtnetlink_rcv_msg() answers any other family
 * -EOPNOTSUPP.  The MDB dump refuses an index but 0 on a socket that asks
 * for strict checking, and the VLAN dump one that names no device, where
 * 0 dumps every device; an add or a delete needs a bridge, or a vxlan for
 * the MDB, which 0 and lo never are.  The builder names AF_BRIDGE but one
 * time in sixteen, and gives a GET index 0 half the time and an add or a
 * delete a small index.
 */
static void expect_bridge_header(const struct bridge_header *get,
				 const struct bridge_header *newdel)
{
	expect_fraction(get->bridge + newdel->bridge, get->msgs + newdel->msgs,
			0.92, 0.97, "RTM_*MDB and RTM_*VLAN",
			"rtnl: RTM_*MDB and RTM_*VLAN do not name AF_BRIDGE fifteen times in sixteen");
	expect_fraction(get->index_all, get->msgs, 0.44, 0.57,
			"RTM_GETMDB and RTM_GETVLAN",
			"rtnl: RTM_GETMDB and RTM_GETVLAN do not ask for every device half the time");
	expect_fraction(newdel->index_all, newdel->msgs, 0.0, 0.04,
			"RTM_NEWMDB, RTM_DELMDB, RTM_NEWVLAN and RTM_DELVLAN",
			"rtnl: a bridge add or delete names index 0, which its handler refuses, more than one time in 25");
}

/* ---------- The headers that carry a family alone ----------------------- */

struct family_header {
	unsigned int msgs;
	unsigned int taken;	/* a family with a handler for the request */
};

/* The family byte that opens the header, against the n a handler takes. */
static void tally_family(struct family_header *t, const struct nlmsghdr *nlh,
			 const unsigned char *families, size_t n)
{
	const unsigned char *family = NLMSG_DATA(nlh);
	size_t i;

	if (nlh->nlmsg_len < NLMSG_LENGTH(1))
		return;
	t->msgs++;
	for (i = 0; i < n; i++)
		t->taken += *family == families[i];
}

/* RTM_GETNETCONF's doit is registered for these alone, and
 * rtnetlink_rcv_msg() answers a doit under any other family -EOPNOTSUPP. */
static const unsigned char netconf_families[] = { AF_INET, AF_INET6, AF_MPLS };

/* Only AF_INET and AF_INET6 have neighbour tables, and neightbl_set() and
 * the dump skip one whose family is not the header's unless it names none. */
static const unsigned char neightbl_families[] = { AF_UNSPEC, AF_INET, AF_INET6 };

/*
 * The builder names a family with a handler but one time in eight, when
 * rand_family() still lands on one about half the time.
 */
static void expect_family_headers(const struct family_header *netconf,
				  const struct family_header *neightbl)
{
	expect_fraction(netconf->taken, netconf->msgs, 0.90, 0.96, "RTM_GETNETCONF",
			"rtnl: RTM_GETNETCONF does not name AF_INET, AF_INET6 or AF_MPLS seven times in eight");
	expect_fraction(neightbl->taken, neightbl->msgs, 0.90, 0.96,
			"RTM_GETNEIGHTBL and RTM_SETNEIGHTBL",
			"rtnl: a neighbour table request does not name AF_UNSPEC, AF_INET or AF_INET6 seven times in eight");
}

/* ---------- The VNI filter entries of RTM_*TUNNEL ------------------------ */

struct tunnel_attrs {
	unsigned int msgs;
	unsigned int bridge;	/* tunnel_msg.family AF_BRIDGE */
	unsigned int flags_ok;	/* no flag but TUNNEL_MSG_FLAG_STATS */
	unsigned int index_all;	/* ifindex 0 */
	unsigned int attrs;
	unsigned int entries;	/* of type VXLAN_VNIFILTER_ENTRY */
	unsigned int flagged;	/* ... flagged NLA_F_NESTED */
};

static void tally_tunnel_attrs(struct tunnel_attrs *t, const struct nlmsghdr *nlh)
{
	const struct tunnel_msg *tm = NLMSG_DATA(nlh);
	const unsigned char *p;
	const struct nlattr *nla;
	size_t len;

	if (nlh->nlmsg_len < NLMSG_SPACE(sizeof(struct tunnel_msg)))
		return;
	t->msgs++;
	t->bridge += tm->family == AF_BRIDGE;
	t->flags_ok += !(tm->flags & ~TUNNEL_MSG_FLAG_STATS);
	t->index_all += tm->ifindex == 0;

	p = (const unsigned char *) nlh + NLMSG_SPACE(sizeof(struct tunnel_msg));
	len = nlh->nlmsg_len - NLMSG_SPACE(sizeof(struct tunnel_msg));
	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);

		t->attrs++;
		if ((nla->nla_type & NLA_TYPE_MASK) == VXLAN_VNIFILTER_ENTRY) {
			t->entries++;
			t->flagged += !!(nla->nla_type & NLA_F_NESTED);
		}
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
}

/*
 * vxlan_vnifilter.c registers the three types for PF_BRIDGE alone, and
 * rtnetlink_rcv_msg() answers any other family -EOPNOTSUPP;
 * vxlan_vnifilter_dump() refuses a flag but TUNNEL_MSG_FLAG_STATS and walks
 * every device for ifindex 0.  The builder names AF_BRIDGE but one request
 * in sixteen, which takes one of six families seven times in eight, holds
 * valid flags seven times in eight and asks for every device half the time.
 * vxlan_vnifilter_process() parses RTM_NEWTUNNEL and RTM_DELTUNNEL strictly
 * against vni_filter_policy, whose one attribute is VXLAN_VNIFILTER_ENTRY,
 * so a request of any other type is refused whole, and the dump reads only
 * that type.  An attribute takes its group's type seven times in eight,
 * whether it is a nest of the builder's or built by the type's own payload
 * generator, so about seven in eight of them are entries.  The strict parse
 * refuses an entry without NLA_F_NESTED, which the builder's nests always
 * carry and the payload generator's seven times in eight: about 0.89 of the
 * entries.
 */
static void expect_tunnel_attrs(const struct tunnel_attrs *t)
{
	expect_fraction(t->bridge, t->msgs, 0.91, 0.98, "RTM_*TUNNEL",
			"rtnl: a tunnel request does not name AF_BRIDGE but one time in sixteen");
	expect_fraction(t->flags_ok, t->msgs, 0.84, 0.91, "RTM_*TUNNEL",
			"rtnl: a tunnel request's flags are not valid seven times in eight");
	expect_fraction(t->index_all, t->msgs, 0.44, 0.57, "RTM_*TUNNEL",
			"rtnl: a tunnel request does not ask for every device half the time");
	expect_fraction(t->entries, t->attrs, 0.80, 0.95, "RTM_*TUNNEL",
			"rtnl: a tunnel request's attributes are not mostly VXLAN_VNIFILTER_ENTRY");
	expect_fraction(t->flagged, t->entries, 0.82, 0.95, "RTM_*TUNNEL",
			"rtnl: a VNI filter entry mostly lacks NLA_F_NESTED, which the strict parse wants");
}

#define ENTRIES		40000

/*
 * Whether the VXLAN_VNIFILTER_ENTRY payload of len bytes at p holds a GROUP
 * or GROUP6 of a length other than an address's, which the exact-length
 * policy refuses.
 */
static bool short_group(const unsigned char *p, size_t len)
{
	const struct nlattr *nla;

	while ((nla = fit_attr(p, len)) != NULL) {
		unsigned short type = nla->nla_type & NLA_TYPE_MASK;
		size_t total = NLA_ALIGN(nla->nla_len);

		if ((type == VXLAN_VNIFILTER_ENTRY_GROUP &&
		     nla->nla_len != NLA_HDRLEN + sizeof(struct in_addr)) ||
		    (type == VXLAN_VNIFILTER_ENTRY_GROUP6 &&
		     nla->nla_len != NLA_HDRLEN + sizeof(struct in6_addr)))
			return true;
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	return false;
}

/*
 * vni_filter_policy validates every entry against vni_filter_entry_policy,
 * whose GROUP and GROUP6 are NLA_POLICY_EXACT_LEN, so one short entry
 * refuses the whole message.  An entry has up to three siblings after
 * START, each a GROUP or GROUP6 two times in three and short one time in
 * 32, so about 0.03 of the entries are short.
 */
static void builds_vni_entries_the_policy_takes(void)
{
	static unsigned char buf[256];
	unsigned int i, bad = 0;

	for (i = 0; i < ENTRIES; i++) {
		size_t len = gen_rta_tunnel_payload(buf, sizeof(buf),
						    VXLAN_VNIFILTER_ENTRY);

		if (len == 0)
			BUG("rtnl: no VXLAN_VNIFILTER_ENTRY payload fits 256 bytes");
		bad += short_group(buf, len);
	}
	expect_fraction(bad, ENTRIES, 0.015, 0.05, "VXLAN_VNIFILTER_ENTRY",
			"rtnl: a VNI filter entry is not short about one time in 32");
}

/* ---------- The link size limits and IFLA_PACING_OFFLOAD ----------------- */

/*
 * What the kernel takes of them, from ifla_policy and validate_linkmsg() in
 * net/core/rtnetlink.c.  IFLA_GSO_MAX_SIZE and IFLA_GSO_IPV4_MAX_SIZE are
 * NLA_POLICY_MIN(NLA_U32, MAX_TCP_HEADER + 1), and MAX_TCP_HEADER is
 * L1_CACHE_ALIGN(128 + MAX_HEADER): 512 at most, with the 176 bytes of header
 * room that tunnels and wireless give it and a 256 byte cache line, so 513
 * clears the floor on any config.  validate_linkmsg() then refuses either
 * above the device's tso_max_size, which is TSO_LEGACY_MAX_SIZE until a
 * driver raises it, as lo and veth do to GSO_MAX_SIZE, and refuses
 * IFLA_GRO_MAX_SIZE and IFLA_GRO_IPV4_MAX_SIZE above GRO_MAX_SIZE.
 * IFLA_PACING_OFFLOAD is NLA_POLICY_MAX(NLA_U32, 1), and ifla_policy parses
 * the types from IFLA_DPLL_PIN up strictly, so it takes four bytes exactly.
 */
#define FLOOR_CLEARED		513u
#define TSO_LEGACY_MAX_SIZE	65536u
#define GSO_MAX_SIZE		(8 * 65535u)
#define GRO_MAX_SIZE		(8 * 65535u)

/* A few segments of a 1500 byte MTU: what a limit has to be under to bite. */
#define FEW_SEGMENTS		4096u

enum limit_kind { GSO_LIMIT, GRO_LIMIT, PACING };

static const struct {
	unsigned short type;
	enum limit_kind kind;
	const char *name;
} limit_types[] = {
	{ IFLA_GSO_MAX_SIZE,      GSO_LIMIT, "IFLA_GSO_MAX_SIZE" },
	{ IFLA_GSO_IPV4_MAX_SIZE, GSO_LIMIT, "IFLA_GSO_IPV4_MAX_SIZE" },
	{ IFLA_GRO_MAX_SIZE,      GRO_LIMIT, "IFLA_GRO_MAX_SIZE" },
	{ IFLA_GRO_IPV4_MAX_SIZE, GRO_LIMIT, "IFLA_GRO_IPV4_MAX_SIZE" },
	{ IFLA_PACING_OFFLOAD,    PACING,    "IFLA_PACING_OFFLOAD" },
};

struct limit {
	unsigned int seen;
	unsigned int exact;		/* four bytes, without the nest flag */
	unsigned int below;		/* under FLOOR_CLEARED */
	unsigned int few;		/* up to FEW_SEGMENTS */
	unsigned int legacy;		/* up to TSO_LEGACY_MAX_SIZE */
	unsigned int big;		/* up to GSO_MAX_SIZE, as a raised limit takes */
	unsigned int over;		/* past it, which no device takes */
	unsigned int zero, one;
};

/*
 * The limit attributes among the top-level ones of an RTM_*LINK request, by
 * the size of the number each carries.
 */
static void tally_link_limits(struct limit *t, const struct nlmsghdr *nlh)
{
	const unsigned char *p = (const unsigned char *) nlh +
				 NLMSG_SPACE(sizeof(struct ifinfomsg));
	const struct nlattr *nla;
	size_t len;

	if (nlh->nlmsg_len < NLMSG_SPACE(sizeof(struct ifinfomsg)))
		return;
	len = nlh->nlmsg_len - NLMSG_SPACE(sizeof(struct ifinfomsg));

	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);
		unsigned int i;

		for (i = 0; i < ARRAY_SIZE(limit_types); i++) {
			struct limit *l = &t[i];
			uint32_t v;

			if ((nla->nla_type & NLA_TYPE_MASK) != limit_types[i].type)
				continue;
			l->seen++;
			if ((nla->nla_type & NLA_F_NESTED) ||
			    nla->nla_len != NLA_HDRLEN + sizeof(v))
				break;
			l->exact++;
			memcpy(&v, p + NLA_HDRLEN, sizeof(v));
			l->below += v < FLOOR_CLEARED;
			l->few += v <= FEW_SEGMENTS;
			l->legacy += v <= TSO_LEGACY_MAX_SIZE;
			l->big += v > TSO_LEGACY_MAX_SIZE && v <= GSO_MAX_SIZE;
			l->over += v > GSO_MAX_SIZE;
			l->zero += v == 0;
			l->one += v == 1;
			break;
		}
		if (total > len)
			break;
		p += total;
		len -= total;
	}
}

/*
 * A draw has to clear the policy and validate_linkmsg() of a device that has
 * the legacy limit to reach do_setlink() on every device, and a limit bites
 * only when it is under what the flow sends, which since 32bfd220cd6f is when
 * a device re-segments an oversized skb instead of dropping its GSO features.
 * So the GSO limits are mostly between the floor and TSO_LEGACY_MAX_SIZE, a
 * quarter of them within a few segments, and some take the BIG TCP sizes that
 * lo and veth do, where the legacy limit refuses them.  The GRO limits are as
 * often above 64 KiB as under it, and the pacing switch is 0 or 1.  One draw
 * in seven of the shared attribute loop is a nest of the type instead of a
 * number, so about six in seven of each are the four bytes.
 */
static void expect_link_limits(const struct limit *t)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(limit_types); i++) {
		const struct limit *l = &t[i];
		const char *name = limit_types[i].name;

		expect_fraction(l->exact, l->seen, 0.75, 0.95, name,
				"rtnl: a link limit is not mostly a four byte number");
		switch (limit_types[i].kind) {
		case GSO_LIMIT:
			expect_fraction(l->legacy - l->below, l->exact, 0.75, 1.0, name,
					"rtnl: a gso limit is not mostly in the policy's range");
			expect_fraction(l->below, l->exact, 0.0, 0.05, name,
					"rtnl: a gso limit is under the policy's floor");
			expect_fraction(l->few - l->below, l->exact, 0.15, 0.45, name,
					"rtnl: a gso limit is not often within a few segments");
			expect_fraction(l->big, l->exact, 0.03, 0.25, name,
					"rtnl: a gso limit is never a BIG TCP size");
			expect_fraction(l->over, l->exact, 0.0, 0.01, name,
					"rtnl: a gso limit is past what any device takes");
			break;
		case GRO_LIMIT:
			expect_fraction(l->over, l->exact, 0.0, 0.01, name,
					"rtnl: a gro limit is past GRO_MAX_SIZE");
			expect_fraction(l->big, l->exact, 0.35, 0.65, name,
					"rtnl: a gro limit is not often a BIG TCP size");
			expect_fraction(l->legacy, l->exact, 0.35, 0.65, name,
					"rtnl: a gro limit is not often a legacy size");
			break;
		case PACING:
			expect_fraction(l->zero, l->exact, 0.35, 0.65, name,
					"rtnl: pacing offload is not often 0");
			expect_fraction(l->one, l->exact, 0.35, 0.65, name,
					"rtnl: pacing offload is not often 1");
			break;
		}
	}
}

/* ---------- NDTPA_INTERVAL_PROBE_TIME_MS --------------------------------- */

/*
 * neightbl_set() in net/core/neighbour.c parses the NDTPA_* attributes of
 * NDTA_PARMS against nl_ntbl_parm_policy, which holds
 * NDTPA_INTERVAL_PROBE_TIME_MS, an NLA_U64, to nl_ntbl_parm_ms_range: 1000
 * through 86400000 since 7a71343ba1a6, and answers any other value -ERANGE.
 */
#define NTBL_PARM_MS_MIN	1000u
#define NTBL_PARM_MS_MAX	86400000u

/* The interval at which neigh_managed_work() runs often. */
#define SHORT_INTERVAL_MS	10000u

struct probe_interval {
	unsigned int seen;		/* the attribute, inside an NDTA_PARMS */
	unsigned int exact;		/* of eight bytes */
	unsigned int below, above;	/* under nl_ntbl_parm_ms_range, and over it */
	unsigned int short_ms;		/* in it, and up to SHORT_INTERVAL_MS */
};

/* The children of one NDTA_PARMS, the policy's NDTPA_* attributes. */
static void tally_parms(struct probe_interval *t, const unsigned char *p,
			size_t len)
{
	const struct nlattr *nla;

	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);
		uint64_t v;

		if ((nla->nla_type & NLA_TYPE_MASK) == NDTPA_INTERVAL_PROBE_TIME_MS) {
			t->seen++;
			if (!(nla->nla_type & NLA_F_NESTED) &&
			    nla->nla_len == NLA_HDRLEN + sizeof(v)) {
				memcpy(&v, p + NLA_HDRLEN, sizeof(v));
				t->exact++;
				t->below += v < NTBL_PARM_MS_MIN;
				t->above += v > NTBL_PARM_MS_MAX;
				t->short_ms += v >= NTBL_PARM_MS_MIN &&
					       v <= SHORT_INTERVAL_MS;
			}
		}
		if (total > len)
			break;
		p += total;
		len -= total;
	}
}

/* The probe interval among the NDTPA_* attributes of an RTM_*NEIGHTBL request. */
static void tally_probe_interval(struct probe_interval *t,
				 const struct nlmsghdr *nlh)
{
	const unsigned char *p = (const unsigned char *) nlh +
				 NLMSG_SPACE(sizeof(struct ndtmsg));
	const struct nlattr *nla;
	size_t len;

	if (nlh->nlmsg_len < NLMSG_SPACE(sizeof(struct ndtmsg)))
		return;
	len = nlh->nlmsg_len - NLMSG_SPACE(sizeof(struct ndtmsg));

	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);

		if ((nla->nla_type & NLA_TYPE_MASK) == NDTA_PARMS)
			tally_parms(t, p + NLA_HDRLEN, nla->nla_len - NLA_HDRLEN);
		if (total > len)
			break;
		p += total;
		len -= total;
	}
}

/*
 * The builder draws the interval from nl_ntbl_parm_ms_range seven times in
 * eight, and random bytes the eighth, which land in it about once in 2^38 and
 * over it the rest of the time.  Half of the draws in range are up to ten
 * seconds, where neigh_managed_work() reruns often.  None is under the floor,
 * which a draw from the range the policy had before 7a71343ba1a6 would be.
 */
static void expect_probe_interval(const struct probe_interval *t)
{
	const char *name = "NDTPA_INTERVAL_PROBE_TIME_MS";

	expect_fraction(t->exact, t->seen, 0.99, 1.0, name,
			"rtnl: the probe interval is not eight bytes");
	expect_fraction(t->exact - t->below - t->above, t->exact, 0.75, 0.95, name,
			"rtnl: the probe interval is not mostly in the policy's range");
	expect_fraction(t->below, t->exact, 0.0, 0.001, name,
			"rtnl: the probe interval is under the policy's floor");
	expect_fraction(t->short_ms, t->exact, 0.30, 0.55, name,
			"rtnl: the probe interval is not often a short one");
}

/* ---------- The types no kernel handler takes ---------------------------- */

#ifndef RTM_GETLINKPROP
#define RTM_GETLINKPROP		110
#endif

/*
 * The types the kernel only sends, as replies or notifications, and the two
 * it has never registered: rtnetlink_rcv_msg() finds no handler for them
 * and answers -EOPNOTSUPP whatever they carry.  Only the random type in 20
 * names one, about once in 160000 messages.
 */
static bool unhandled(unsigned short type)
{
	switch (type) {
	case RTM_NEWPREFIX:
	case RTM_NEWNDUSEROPT:
	case RTM_NEWNEIGHTBL:
	case RTM_NEWNETCONF:
	case RTM_NEWSTATS:
	case RTM_NEWNEXTHOPBUCKET:
	case RTM_DELNEXTHOPBUCKET:
	case RTM_GETLINKPROP:
		return true;
	default:
		return false;
	}
}

static void expect_handled_types(unsigned int unhandled_msgs, unsigned int msgs)
{
	expect_fraction(unhandled_msgs, msgs, 0.0, 0.001, "rtnl types",
			"rtnl: a type no kernel handler takes is drawn from the table");
}

/* ---------- The dump bits of a GET -------------------------------------- */

/*
 * rtnetlink_rcv_msg() routes a GET to its dumpit on either dump bit and
 * answers -EOPNOTSUPP to one routed to a handler the type does not have,
 * under the request's family or PF_UNSPEC.  These GETs have only a dumpit
 * under every family; RTM_GETDCB has only a doit.
 */
static bool dumpit_only(unsigned short type)
{
	switch (type) {
	case RTM_GETNEIGHTBL:
	case RTM_GETRULE:
	case RTM_GETMULTICAST:
	case RTM_GETANYCAST:
	case RTM_GETVLAN:
	case RTM_GETTUNNEL:
		return true;
	default:
		return false;
	}
}

struct dump_bits {
	unsigned int msgs;
	unsigned int dumps;	/* routed to the dumpit */
};

static void tally_dump_bits(struct dump_bits *t, const struct nlmsghdr *nlh)
{
	t->msgs++;
	t->dumps += (nlh->nlmsg_flags & NLM_F_DUMP) != 0;
}

/*
 * Only the chaos message in ten keeps a random flags word, which holds
 * neither dump bit a quarter of the time and one or both the rest, so
 * 0.025 of the dumpit-only GETs' requests and 0.075 of RTM_GETDCB's are
 * routed to the handler the type lacks.  The other GETs have both handlers,
 * under some family at least, and are left to the draw: NLM_F_DUMP half the
 * time, and the NEW and DELETE modifiers, which no GET's doit reads and
 * which set one dump bit or both 27 times in 32, one time in eight, so 0.57
 * of their requests go to the dumpit.  Over thousands of requests the
 * bounds are many standard deviations out.
 */
static void expect_dump_bits(const struct dump_bits *dumps,
			     const struct dump_bits *dcb,
			     const struct dump_bits *both)
{
	expect_fraction(dumps->dumps, dumps->msgs, 0.96, 1.0,
			"the dumpit-only GETs",
			"rtnl: a GET with only a dumpit is sent without NLM_F_DUMP");
	expect_fraction(dcb->dumps, dcb->msgs, 0.0, 0.12, "RTM_GETDCB",
			"rtnl: RTM_GETDCB, which has only a doit, is sent a dump bit");
	expect_fraction(both->dumps, both->msgs, 0.50, 0.65, "the other GETs",
			"rtnl: a GET with both handlers seldom reaches its doit");
}

/* ---------- NLM_F_BULK on a delete --------------------------------------- */

struct bulk_flags {
	unsigned int refused, refused_bulk;	/* deletes but the bridge's two */
	unsigned int bridge, bridge_bulk;	/* the bridge's DELNEIGH and DELMDB */
	unsigned int delaction, flushes;	/* ROOT and no BULK */
};

/* Both an ndmsg and a br_port_msg open with their family. */
static void tally_bulk_flags(struct bulk_flags *t, const struct nlmsghdr *nlh)
{
	unsigned short type = nlh->nlmsg_type;
	bool bulk = nlh->nlmsg_flags & NLM_F_BULK;

	if (type < RTM_BASE || type >= RTM_MAX || (type - RTM_BASE) % 4 != 1 ||
	    nlh->nlmsg_len < NLMSG_LENGTH(1))
		return;
	if ((type == RTM_DELNEIGH || type == RTM_DELMDB) &&
	    *(const unsigned char *) NLMSG_DATA(nlh) == AF_BRIDGE) {
		t->bridge++;
		t->bridge_bulk += bulk;
		return;
	}
	t->refused++;
	t->refused_bulk += bulk;
	if (type == RTM_DELACTION) {
		t->delaction++;
		t->flushes += (nlh->nlmsg_flags & NLM_F_ROOT) && !bulk;
	}
}

/*
 * rtnetlink_rcv_msg() turns away a delete that carries NLM_F_BULK unless
 * its handler has RTNL_FLAG_BULK_DEL_SUPPORTED, which only the bridge's
 * rtnl_fdb_del() and rtnl_mdb_del() have.  BULK is the EXCL/MATCH bit,
 * which the dump draw sets half the time and the modifiers drawn on every
 * delete more, 13 times in 16 between them; the other deletes keep it one
 * time in eight of those, and the chaos message in ten has it half the
 * time, so 0.14 of them carry it, and 0.78 of the bridge's two.  The other
 * dump bit, ROOT, is RTM_DELACTION's flush in tca_action_gd(), which a
 * request reaches only without BULK: 0.68 of them.
 */
static void expect_bulk_flags(const struct bulk_flags *t)
{
	expect_fraction(t->refused_bulk, t->refused, 0.11, 0.17,
			"the deletes but the bridge's fdb and mdb ones",
			"rtnl: a delete whose handler refuses NLM_F_BULK carries it more than one time in eight");
	expect_fraction(t->bridge_bulk, t->bridge, 0.72, 0.84,
			"the bridge's RTM_DELNEIGH and RTM_DELMDB",
			"rtnl: the bridge's fdb and mdb deletes, which take NLM_F_BULK, lose it");
	expect_fraction(t->flushes, t->delaction, 0.60, 0.75, "RTM_DELACTION",
			"rtnl: an RTM_DELACTION seldom asks for a flush without the NLM_F_BULK that refuses it");
}

/* ---------- The bridge's bulk deletes ------------------------------------ */

/* br_fdb_delete_bulk()'s FDB_FLUSH_ALLOWED_NDM_STATES and _FLAGS. */
#define FDB_FLUSH_STATES	(NUD_PERMANENT | NUD_NOARP)
#define FDB_FLUSH_FLAGS		(NTF_USE | NTF_EXT_LEARNED | NTF_STICKY | \
				 NTF_OFFLOADED)

struct bulk_deletes {
	unsigned int fdb, fdb_flush;	/* the bridge's DELNEIGH with BULK */
	unsigned int fdb_taken;		/* ... a flush's header and attributes */
	unsigned int mdb, mdb_taken;	/* the bridge's DELMDB with BULK */
};

/* Whether an attribute of br_fdb_del_bulk_policy, which a strict parse holds
 * to its width, is one it takes. */
static bool fdb_flush_attr_taken(const struct nlattr *nla)
{
	const unsigned char *data = (const unsigned char *) nla + NLA_HDRLEN;
	uint16_t u16;
	int32_t s32;

	if (nla->nla_type & NLA_F_NESTED)
		return false;
	switch (nla->nla_type & NLA_TYPE_MASK) {
	case NDA_VLAN:
		if (nla->nla_len != NLA_HDRLEN + sizeof(u16))
			return false;
		memcpy(&u16, data, sizeof(u16));
		return u16 >= 1 && u16 <= 4094;
	case NDA_IFINDEX:
		if (nla->nla_len != NLA_HDRLEN + sizeof(s32))
			return false;
		memcpy(&s32, data, sizeof(s32));
		return s32 >= 1;
	case NDA_NDM_STATE_MASK:
		return nla->nla_len == NLA_HDRLEN + sizeof(uint16_t);
	case NDA_NDM_FLAGS_MASK:
		return nla->nla_len == NLA_HDRLEN + sizeof(uint8_t);
	default:
		return false;
	}
}

/*
 * rtnl_fdb_del() wants a device and routes the flush on its flags, to the
 * bridge for none or NTF_MASTER, to the device for NTF_SELF, and the flush
 * refuses a state or a flag outside FDB_FLUSH_*, besides those two.
 */
static bool fdb_flush_header(const struct ndmsg *ndm)
{
	return ndm->ndm_ifindex && !(ndm->ndm_state & ~FDB_FLUSH_STATES) &&
	       !(ndm->ndm_flags & ~(NTF_MASTER | NTF_SELF | FDB_FLUSH_FLAGS)) &&
	       (!ndm->ndm_flags || (ndm->ndm_flags & (NTF_MASTER | NTF_SELF)));
}

/* No attribute the policy refuses, and no trailing bytes. */
static bool fdb_flush_attrs_taken(const struct nlmsghdr *nlh)
{
	const unsigned char *p = (const unsigned char *) nlh +
				 NLMSG_SPACE(sizeof(struct ndmsg));
	size_t len = nlh->nlmsg_len - NLMSG_SPACE(sizeof(struct ndmsg));
	const struct nlattr *nla;

	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);

		if (!fdb_flush_attr_taken(nla))
			return false;
		if (total >= len)
			return true;
		p += total;
		len -= total;
	}
	return len == 0;
}

/* br_mdbe_attrs_del_bulk_pol, parsed strictly: a routing protocol from
 * RTPROT_STATIC and a state mask of MDB_PERMANENT, a u8 each. */
static bool mdb_flush_attrs_taken(const struct nlattr *outer)
{
	const unsigned char *p = (const unsigned char *) outer + NLA_HDRLEN;
	size_t len = outer->nla_len - NLA_HDRLEN;
	const struct nlattr *nla;

	if (!(outer->nla_type & NLA_F_NESTED))
		return false;
	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);

		if ((nla->nla_type & NLA_F_NESTED) ||
		    nla->nla_len != NLA_HDRLEN + 1)
			return false;
		switch (nla->nla_type & NLA_TYPE_MASK) {
		case MDBE_ATTR_RTPROT:
			if (p[NLA_HDRLEN] < RTPROT_STATIC)
				return false;
			break;
		case MDBE_ATTR_STATE_MASK:
			if (p[NLA_HDRLEN] & ~MDB_PERMANENT)
				return false;
			break;
		default:
			return false;
		}
		if (total >= len)
			return true;
		p += total;
		len -= total;
	}
	return len == 0;
}

/*
 * rtnl_mdb_del() wants a device and an MDBA_SET_ENTRY, which
 * rtnl_validate_mdb_entry_del_bulk() wants exactly a struct br_mdb_entry
 * with a zero address, a permanent or temporary state, no flags and a vid
 * below 4095; mdba_del_bulk_policy takes MDBA_SET_ENTRY_ATTRS beside it and
 * nothing else.
 */
static bool mdb_flush_taken(const struct nlmsghdr *nlh)
{
	const struct br_port_msg *bpm = NLMSG_DATA(nlh);
	const unsigned char *p = (const unsigned char *) nlh +
				 NLMSG_SPACE(sizeof(*bpm));
	size_t len = nlh->nlmsg_len - NLMSG_SPACE(sizeof(*bpm));
	static const struct br_mdb_entry zero;
	const struct nlattr *nla;
	struct br_mdb_entry e;
	bool entry = false;

	if (!bpm->ifindex)
		return false;
	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);

		switch (nla->nla_type & NLA_TYPE_MASK) {
		case MDBA_SET_ENTRY:
			if ((nla->nla_type & NLA_F_NESTED) ||
			    nla->nla_len != NLA_HDRLEN + sizeof(e))
				return false;
			memcpy(&e, p + NLA_HDRLEN, sizeof(e));
			if ((e.state != MDB_PERMANENT &&
			     e.state != MDB_TEMPORARY) || e.flags ||
			    e.vid >= 4095 ||
			    memcmp(&e.addr, &zero.addr, sizeof(e.addr)))
				return false;
			entry = true;
			break;
		case MDBA_SET_ENTRY_ATTRS:
			if (!mdb_flush_attrs_taken(nla))
				return false;
			break;
		default:
			return false;
		}
		if (total >= len)
			return entry;
		p += total;
		len -= total;
	}
	return entry && len == 0;
}

static void tally_bulk_deletes(struct bulk_deletes *t,
			       const struct nlmsghdr *nlh)
{
	const unsigned char *family = NLMSG_DATA(nlh);

	if (!(nlh->nlmsg_flags & NLM_F_BULK))
		return;
	if (nlh->nlmsg_type == RTM_DELNEIGH &&
	    nlh->nlmsg_len >= NLMSG_SPACE(sizeof(struct ndmsg)) &&
	    *family == AF_BRIDGE) {
		t->fdb++;
		if (!fdb_flush_header(NLMSG_DATA(nlh)))
			return;
		t->fdb_flush++;
		t->fdb_taken += fdb_flush_attrs_taken(nlh);
	} else if (nlh->nlmsg_type == RTM_DELMDB &&
		   nlh->nlmsg_len >= NLMSG_SPACE(sizeof(struct br_port_msg)) &&
		   *family == AF_BRIDGE) {
		t->mdb++;
		t->mdb_taken += mdb_flush_taken(nlh);
	}
}

/*
 * The builder makes seven of the bridge's bulk deletes in eight a flush its
 * handler takes, and leaves the eighth to the random draws, whose header
 * and attributes a flush all but never takes; a flush's header goes out with
 * a flush's attributes alone.
 */
static void expect_bulk_deletes(const struct bulk_deletes *t)
{
	expect_fraction(t->fdb_flush, t->fdb, 0.83, 0.92,
			"the bridge's RTM_DELNEIGH with NLM_F_BULK",
			"rtnl: a bridge fdb delete with NLM_F_BULK seldom has a header br_fdb_delete_bulk() takes");
	expect_fraction(t->fdb_taken, t->fdb_flush, 0.99, 1.0,
			"the bridge's fdb flushes",
			"rtnl: a bridge fdb flush carries an attribute br_fdb_del_bulk_policy refuses");
	expect_fraction(t->mdb_taken, t->mdb, 0.83, 0.92,
			"the bridge's RTM_DELMDB with NLM_F_BULK",
			"rtnl: a bridge mdb delete with NLM_F_BULK is seldom a flush rtnl_mdb_del() takes");
}

/* ---------- The rtmsg of RTM_NEWROUTE and RTM_DELROUTE ------------------ */

struct route_header {
	unsigned int v4, v4_tos, v4_len;	/* AF_INET; ECN bits clear; prefix <= 32 */
	unsigned int v4_scope;			/* ... a type and a scope the fib takes */
	unsigned int v4_flags;			/* ... neither DEAD nor LINKDOWN */
	unsigned int v6, v6_tos;		/* AF_INET6; tos 0 */
	unsigned int v6_type, v6_flags;		/* ... type <= RTN_MAX; not CLONED */
	unsigned int v6_src;			/* ... no source prefix */
};

/* fib_props[]'s scopes: the narrowest a route of each type may have. */
static const unsigned char fib_type_scope[RTN_MAX + 1] = {
	[RTN_UNSPEC]		= RT_SCOPE_NOWHERE,
	[RTN_UNICAST]		= RT_SCOPE_UNIVERSE,
	[RTN_LOCAL]		= RT_SCOPE_HOST,
	[RTN_BROADCAST]		= RT_SCOPE_LINK,
	[RTN_ANYCAST]		= RT_SCOPE_LINK,
	[RTN_MULTICAST]		= RT_SCOPE_UNIVERSE,
	[RTN_BLACKHOLE]		= RT_SCOPE_UNIVERSE,
	[RTN_UNREACHABLE]	= RT_SCOPE_UNIVERSE,
	[RTN_PROHIBIT]		= RT_SCOPE_UNIVERSE,
	[RTN_THROW]		= RT_SCOPE_UNIVERSE,
	[RTN_NAT]		= RT_SCOPE_NOWHERE,
	[RTN_XRESOLVE]		= RT_SCOPE_NOWHERE,
};

static void tally_route_header(struct route_header *t, const struct nlmsghdr *nlh)
{
	const struct rtmsg *rtm = NLMSG_DATA(nlh);

	if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(*rtm)))
		return;
	if (rtm->rtm_family == AF_INET) {
		t->v4++;
		t->v4_tos += !(rtm->rtm_tos & 0x03);
		t->v4_len += rtm->rtm_dst_len <= 32;
		t->v4_scope += rtm->rtm_type <= RTN_MAX &&
			       rtm->rtm_scope >= fib_type_scope[rtm->rtm_type] &&
			       rtm->rtm_scope <= RT_SCOPE_HOST;
		t->v4_flags += !(rtm->rtm_flags & (RTNH_F_DEAD | RTNH_F_LINKDOWN));
	} else if (rtm->rtm_family == AF_INET6) {
		t->v6++;
		t->v6_tos += rtm->rtm_tos == 0;
		t->v6_type += rtm->rtm_type <= RTN_MAX;
		t->v6_flags += !(rtm->rtm_flags & RTM_F_CLONED);
		t->v6_src += rtm->rtm_src_len == 0;
	}
}

/*
 * rtm_to_fib_config() refuses an IPv4 route whose tos has an ECN bit set or
 * whose prefix is longer than 32 bits, and rtm_to_fib6_config() an IPv6 one
 * with any tos, before either reads an attribute.  The builder keeps a
 * random rtmsg one time in eight and holds the rest to that, so about 0.91
 * of the IPv4 routes clear each check and 0.88 of the IPv6 ones the tos;
 * random fields cleared them a quarter of the time and one time in 256.
 * fib_create_info() refuses an IPv4 route whose type is past RTN_MAX, whose
 * scope is narrower than its type's fib_props[] one or wider than host, or
 * whose flags hold DEAD or LINKDOWN, and fib6_config_validate() an IPv6 one
 * whose type is past RTN_MAX or whose flags hold RTM_F_CLONED, which sets
 * RTF_CACHE.  About 0.91 of the IPv4 routes clear the first two, and 0.94
 * of the IPv6 ones each of theirs; random fields cleared them a quarter,
 * a quarter, a half and a half of the time.  Without CONFIG_IPV6_SUBTREES,
 * fib6_config_validate() also refuses an IPv6 route with a source prefix,
 * which about 0.44 of them leave out, so a kernel with subtrees still sees
 * source-specific routes; a random length left it out one time in 129.
 */
static void expect_route_header(const struct route_header *t)
{
	expect_fraction(t->v4_tos, t->v4, 0.82, 0.97, "IPv4 route tos",
			"rtnl: an IPv4 route's tos mostly carries the ECN bits rtm_to_fib_config() refuses");
	expect_fraction(t->v4_len, t->v4, 0.82, 0.97, "IPv4 route prefix",
			"rtnl: an IPv4 route's prefix is mostly longer than 32 bits");
	expect_fraction(t->v6_tos, t->v6, 0.80, 0.95, "IPv6 route tos",
			"rtnl: an IPv6 route mostly carries the tos rtm_to_fib6_config() refuses");
	expect_fraction(t->v4_scope, t->v4, 0.84, 0.97, "IPv4 route type and scope",
			"rtnl: an IPv4 route's type and scope are mostly ones fib_create_info() refuses");
	expect_fraction(t->v4_flags, t->v4, 0.84, 0.97, "IPv4 route flags",
			"rtnl: an IPv4 route's flags mostly hold the DEAD or LINKDOWN fib_create_info() refuses");
	expect_fraction(t->v6_type, t->v6, 0.88, 0.99, "IPv6 route type",
			"rtnl: an IPv6 route's type is mostly past the RTN_MAX fib6_config_validate() refuses");
	expect_fraction(t->v6_flags, t->v6, 0.88, 0.99, "IPv6 route flags",
			"rtnl: an IPv6 route's flags mostly hold the RTM_F_CLONED fib6_config_validate() refuses");
	expect_fraction(t->v6_src, t->v6, 0.38, 0.50, "IPv6 route source prefix",
			"rtnl: an IPv6 route does not leave out the source prefix a kernel without subtrees refuses about half the time");
}

/* ---------- An IPv4 route's RTA_DST under its rtm_dst_len -------------- */

struct route_dst {
	unsigned int prefixed;	/* IPv4, a prefix under 32 bits, an RTA_DST */
	unsigned int held;	/* ... every RTA_DST inside the prefix */
};

static void tally_route_dst(struct route_dst *t, const struct nlmsghdr *nlh)
{
	const struct rtmsg *rtm = NLMSG_DATA(nlh);
	const struct rtattr *rta;
	unsigned int dsts = 0, inside = 0;
	int len;

	if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(*rtm)) ||
	    rtm->rtm_family != AF_INET || rtm->rtm_dst_len >= 32)
		return;
	len = (int) (nlh->nlmsg_len - NLMSG_LENGTH(sizeof(*rtm)));
	for (rta = RTM_RTA(rtm); RTA_OK(rta, len); rta = RTA_NEXT(rta, len)) {
		uint32_t dst;

		if ((rta->rta_type & NLA_TYPE_MASK) != RTA_DST ||
		    RTA_PAYLOAD(rta) < sizeof(dst))
			continue;
		memcpy(&dst, RTA_DATA(rta), sizeof(dst));
		dsts++;
		inside += (uint32_t) (ntohl(dst) << rtm->rtm_dst_len) == 0;
	}
	if (dsts == 0)
		return;
	t->prefixed++;
	t->held += inside == dsts;
}

/*
 * rtm_to_fib_config() refuses an IPv4 route add or delete whose RTA_DST has
 * a bit set past rtm_dst_len, which a random address under a short prefix
 * nearly always has.  Once the attributes are in, the builder cuts each
 * RTA_DST of such a route to its prefix seven times in eight
 * (cuts_route_dsts_to_their_prefix() holds it to the rate); the rounds draw
 * a few hundred of them, enough to show the cut is made.
 */
static void expect_route_dst(const struct route_dst *t)
{
	if (t->prefixed < 100 || t->held * 2 < t->prefixed) {
		fprintf(stderr, "IPv4 route RTA_DST: %u of %u inside the prefix\n",
			t->held, t->prefixed);
		BUG("rtnl: a built IPv4 route's RTA_DST is mostly outside its prefix");
	}
}

/* Two RTA_DSTs of all ones in a route message of @type, @family and
 * @dst_len, through mask_route_dst(): 1 when both come back cut to the
 * prefix with its bits kept, 0 when both come back whole, -1 otherwise. */
static int cut_route(unsigned short type, unsigned char family,
		     unsigned int dst_len)
{
	static unsigned char buf[NLMSG_SPACE(sizeof(struct rtmsg)) + 2 * RTA_SPACE(4)];
	struct nlmsghdr *nlh = (struct nlmsghdr *) buf;
	struct rtmsg *rtm = NLMSG_DATA(nlh);
	const uint32_t ones = 0xffffffffU;
	uint32_t prefix, dst;
	unsigned int cut = 0, whole = 0, i;
	struct rtattr *rta;
	int len;

	memset(buf, 0, sizeof(buf));
	nlh->nlmsg_type = type;
	nlh->nlmsg_len = sizeof(buf);
	rtm->rtm_family = family;
	rtm->rtm_dst_len = dst_len;
	for (i = 0; i < 2; i++) {
		rta = (struct rtattr *) ((char *) RTM_RTA(rtm) + i * RTA_SPACE(sizeof(ones)));
		rta->rta_type = RTA_DST;
		rta->rta_len = RTA_LENGTH(sizeof(ones));
		memcpy(RTA_DATA(rta), &ones, sizeof(ones));
	}
	mask_route_dst(nlh, sizeof(buf));

	prefix = dst_len < 32 ? htonl(~(0xffffffffU >> dst_len)) : ones;
	len = (int) (sizeof(buf) - NLMSG_LENGTH(sizeof(*rtm)));
	for (rta = RTM_RTA(rtm); RTA_OK(rta, len); rta = RTA_NEXT(rta, len)) {
		memcpy(&dst, RTA_DATA(rta), sizeof(dst));
		whole += dst == ones;
		cut += dst != ones && dst == prefix;
	}
	return cut == 2 ? 1 : whole == 2 ? 0 : -1;
}

/* mask_route_dst() cuts both RTA_DSTs of an IPv4 add or delete with a
 * prefix under 32 bits seven times in eight, and no RTA_DST of a route the
 * kernel takes whole: a GET, an IPv6 one, one with a 32-bit prefix. */
static void cuts_route_dsts_to_their_prefix(void)
{
	unsigned int i, cut = 0;
	int r;

	for (i = 0; i < ENTRIES; i++) {
		r = cut_route(i % 2 ? RTM_NEWROUTE : RTM_DELROUTE, AF_INET, i % 32);
		if (r < 0)
			BUG("rtnl: an IPv4 route's RTA_DSTs were cut apart, or past the prefix");
		cut += r;
		if (cut_route(RTM_GETROUTE, AF_INET, i % 32) != 0 ||
		    cut_route(RTM_NEWROUTE, AF_INET6, i % 32) != 0 ||
		    cut_route(RTM_NEWROUTE, AF_INET, 32) != 0)
			BUG("rtnl: an RTA_DST was cut where the kernel takes it whole");
	}
	expect_fraction(cut, ENTRIES, 0.84, 0.91, "IPv4 route RTA_DST cuts",
			"rtnl: an IPv4 route's RTA_DSTs are not cut to its prefix seven times in eight");
}

/* ---------- A rule's prefixes and their addresses ----------------------- */

/*
 * A rule message of @type and @family with both prefix lengths @plen,
 * carrying an FRA_SRC of @have bytes when @have is nonzero, with @room bytes
 * of buffer past it, through pair_rule_prefixes(): 1 when each prefix now
 * has its address, only the missing ones appended; 2 when each prefix
 * without one went back to 0 and nothing else changed; 0 when nothing
 * changed; -1 otherwise.
 */
static int pair_rule(unsigned short type, unsigned char family,
		     unsigned int plen, size_t have, size_t room)
{
	static unsigned char buf[256], before[256];
	struct nlmsghdr *nlh = (struct nlmsghdr *) buf;
	struct fib_rule_hdr *frh = NLMSG_DATA(nlh);
	unsigned int size = rule_addr_size(family);
	size_t len = NLMSG_SPACE(sizeof(*frh)), grown, missing;

	memset(buf, 0, sizeof(buf));
	nlh->nlmsg_type = type;
	frh->family = family;
	frh->src_len = plen;
	frh->dst_len = plen;
	if (have) {
		struct nlattr nla = {
			.nla_len = NLA_HDRLEN + have,
			.nla_type = FRA_SRC,
		};

		memcpy(buf + len, &nla, sizeof(nla));
		memset(buf + len + NLA_HDRLEN, 0xa5, have);
		len += NLA_ALIGN(nla.nla_len);
	}
	memcpy(before, buf, sizeof(buf));

	grown = pair_rule_prefixes(nlh, len, len + room);
	if (grown == len && !memcmp(buf, before, sizeof(buf)))
		return 0;
	if (grown == len) {
		if (frh->dst_len || frh->src_len != (have == size ? plen : 0))
			return -1;
		frh->src_len = plen;
		frh->dst_len = plen;
		return memcmp(buf, before, sizeof(buf)) ? -1 : 2;
	}
	missing = have == size ? 1 : 2;
	if (grown != len + missing * NLA_ALIGN(NLA_HDRLEN + size) ||
	    memcmp(buf, before, len) ||
	    !rule_prefix_paired(nlh, grown, plen, FRA_SRC, size) ||
	    !rule_prefix_paired(nlh, grown, plen, FRA_DST, size))
		return -1;
	return 1;
}

/*
 * pair_rule_prefixes() gives each prefix of a rule add or delete in a family
 * with rules ops the address it lacks, four or sixteen bytes by family and
 * after an FRA_SRC of another size, seven times in eight, and never one it
 * has; with no room for one, the prefix goes back to 0.  A GET, a family
 * without rules ops and a rule without a prefix are left alone.
 */
static void pairs_rule_prefixes_with_addresses(void)
{
	static const unsigned char families[] = {
		AF_INET, AF_INET6, RTNL_FAMILY_IPMR, RTNL_FAMILY_IP6MR,
	};
	static const size_t haves[] = { 0, 4, 16 };
	unsigned int i, paired = 0, zeroed = 0;

	for (i = 0; i < ENTRIES; i++) {
		unsigned char family = families[i % ARRAY_SIZE(families)];
		unsigned short type = i % 2 ? RTM_NEWRULE : RTM_DELRULE;
		size_t have = haves[(i / 8) % ARRAY_SIZE(haves)];
		unsigned int plen = 1 + i % 32;
		int r = pair_rule(type, family, plen, have, 64);
		int z = pair_rule(type, family, plen, have, 0);

		if (r < 0 || r == 2 || z < 0 || z == 1)
			BUG("rtnl: a rule's prefixes did not come back with their addresses, or at 0");
		paired += r;
		zeroed += z == 2;
		if (pair_rule(RTM_GETRULE, family, plen, have, 64) != 0 ||
		    pair_rule(type, AF_UNSPEC, plen, have, 64) != 0 ||
		    pair_rule(type, AF_BRIDGE, plen, have, 64) != 0 ||
		    pair_rule(type, family, 0, have, 64) != 0)
			BUG("rtnl: a rule message without a prefix fib_nl2rule() judges was changed");
	}
	expect_fraction(paired, ENTRIES, 0.84, 0.91, "rule prefixes paired",
			"rtnl: a rule's prefixes do not get their addresses seven times in eight");
	expect_fraction(zeroed, ENTRIES, 0.84, 0.91, "rule prefixes zeroed",
			"rtnl: a rule's prefixes with no room for an address do not go back to 0 seven times in eight");
}

/* ---------- RTA_FLOWLABEL ---------------------------------------------- */

struct route_flowlabel {
	unsigned int changes;	/* RTM_NEWROUTE and RTM_DELROUTE requests */
	unsigned int labelled;	/* ... carrying an RTA_FLOWLABEL */
};

static void tally_route_flowlabel(struct route_flowlabel *t,
				  const struct nlmsghdr *nlh)
{
	const unsigned char *p;
	const struct nlattr *nla;
	size_t len;

	if (nlh->nlmsg_len < NLMSG_SPACE(sizeof(struct rtmsg)))
		return;
	t->changes++;
	p = (const unsigned char *) nlh + NLMSG_SPACE(sizeof(struct rtmsg));
	len = nlh->nlmsg_len - NLMSG_SPACE(sizeof(struct rtmsg));
	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);

		if ((nla->nla_type & NLA_TYPE_MASK) == RTA_FLOWLABEL) {
			t->labelled++;
			return;
		}
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
}

/*
 * rtm_to_fib6_config() refuses an IPv6 route add or delete that carries an
 * RTA_FLOWLABEL at all, and rtm_to_fib_config() ignores one, so only a
 * GETROUTE reads it.  The builder draws the type again when an add or a
 * delete drew it, all but one time in eight, so about 0.02 of them carry
 * one, where 0.12 did.
 */
static void expect_route_flowlabel(const struct route_flowlabel *t)
{
	expect_fraction(t->labelled, t->changes, 0.0, 0.05,
			"route add or delete with RTA_FLOWLABEL",
			"rtnl: a route add or delete carries the RTA_FLOWLABEL rtm_to_fib6_config() refuses");
}

/*
 * A strict IPv6 GETROUTE refuses a flow label with a bit set outside
 * IPV6_FLOWLABEL_MASK, the low 20 bits of the big-endian word, so about
 * 0.88 of the labels are inside it, where one in 4096 was.
 */
static void draws_flowlabels_inside_the_mask(void)
{
	static unsigned char buf[16];
	unsigned int i, inside = 0;

	for (i = 0; i < ENTRIES; i++) {
		uint32_t label;

		if (gen_rta_route_payload(buf, sizeof(buf), RTA_FLOWLABEL,
					  AF_INET6) != sizeof(label))
			BUG("rtnl: an RTA_FLOWLABEL payload is not four bytes");
		memcpy(&label, buf, sizeof(label));
		inside += !(ntohl(label) & ~0x000fffffu);
	}
	expect_fraction(inside, ENTRIES, 0.82, 0.93, "RTA_FLOWLABEL",
			"rtnl: a flow label is mostly outside IPV6_FLOWLABEL_MASK");
}

/*
 * RTM_NEWNSID: alloc_netid() takes any id up to INT_MAX, and
 * get_net_ns_by_pid() finds the caller's own netns by its own pid, which
 * a random pid rarely names.
 */
static void draws_nsids_at_the_top_and_its_own_pid(void)
{
	static unsigned char buf[4];
	unsigned int i, top = 0, own = 0;

	for (i = 0; i < ENTRIES; i++) {
		int32_t nsid;
		uint32_t pid;

		if (gen_rta_nsid_payload(buf, sizeof(buf), NETNSA_NSID) !=
		    sizeof(nsid))
			BUG("rtnl: a NETNSA_NSID payload is not four bytes");
		memcpy(&nsid, buf, sizeof(nsid));
		top += nsid >= INT_MAX - 1;
		if (gen_rta_nsid_payload(buf, sizeof(buf), NETNSA_PID) !=
		    sizeof(pid))
			BUG("rtnl: a NETNSA_PID payload is not four bytes");
		memcpy(&pid, buf, sizeof(pid));
		own += pid == (uint32_t) getpid();
	}
	if (top == 0)
		BUG("rtnl: no NETNSA_NSID reaches the top of the id space");
	expect_fraction(own, ENTRIES, 0.18, 0.32, "NETNSA_PID",
			"rtnl: a NETNSA_PID rarely names the caller's netns");
}

/* ---------- The RTA_ENCAP_TYPE of RTM_NEWROUTE, DELROUTE and GETROUTE --- */

struct route_encap {
	unsigned int types;	/* RTA_ENCAP_TYPEs of two bytes */
	unsigned int kinds;	/* ... naming LWTUNNEL_ENCAP_MPLS to _MAX */
	unsigned int protos;	/* an IPv4 or IPv6 route's one-byte RTA_IP_PROTOs */
	unsigned int protos_taken;	/* ... rtm_getroute_parse_ip_proto() takes */
};

/* rtm_getroute_parse_ip_proto(): TCP, UDP and the family's ICMP. */
static bool getroute_takes_proto(uint8_t proto, uint8_t family)
{
	switch (proto) {
	case IPPROTO_TCP:
	case IPPROTO_UDP:
		return true;
	case IPPROTO_ICMP:
		return family == AF_INET;
	case IPPROTO_ICMPV6:
		return family == AF_INET6;
	}
	return false;
}

static void tally_route_encap(struct route_encap *t, const struct nlmsghdr *nlh)
{
	const struct rtmsg *rtm = NLMSG_DATA(nlh);
	const unsigned char *p;
	const struct nlattr *nla;
	bool inet;
	size_t len;

	if (nlh->nlmsg_len < NLMSG_SPACE(sizeof(struct rtmsg)))
		return;
	inet = rtm->rtm_family == AF_INET || rtm->rtm_family == AF_INET6;
	p = (const unsigned char *) nlh + NLMSG_SPACE(sizeof(struct rtmsg));
	len = nlh->nlmsg_len - NLMSG_SPACE(sizeof(struct rtmsg));
	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);

		if ((nla->nla_type & NLA_TYPE_MASK) == RTA_ENCAP_TYPE &&
		    nla->nla_len == NLA_HDRLEN + sizeof(uint16_t)) {
			uint16_t type;

			memcpy(&type, p + NLA_HDRLEN, sizeof(type));
			t->types++;
			t->kinds += type > LWTUNNEL_ENCAP_NONE &&
				    type <= LWTUNNEL_ENCAP_MAX;
		}
		if (inet && (nla->nla_type & NLA_TYPE_MASK) == RTA_IP_PROTO &&
		    nla->nla_len == NLA_HDRLEN + sizeof(uint8_t)) {
			uint8_t proto = p[NLA_HDRLEN];

			t->protos++;
			t->protos_taken += getroute_takes_proto(proto,
								rtm->rtm_family);
		}
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
}

/*
 * rtm_to_fib_config() and rtm_to_fib6_config() hand RTA_ENCAP_TYPE to
 * lwtunnel_valid_encap_type(), which refuses LWTUNNEL_ENCAP_NONE and
 * anything past LWTUNNEL_ENCAP_MAX, and the request with it.  The builder
 * draws the type from NONE to MAX, as it does NHA_ENCAP_TYPE, so all but
 * the one draw in LWTUNNEL_ENCAP_MAX + 1 that is NONE name an encap kind;
 * a random 16-bit type named one ten times in 65536.  Over the thousands
 * of types the bounds are many standard deviations out.
 *
 * inet_rtm_getroute() and inet6_rtm_getroute() refuse the request for an
 * RTA_IP_PROTO but TCP, UDP and the family's ICMP.  The builder draws TCP or
 * UDP five times in eight and the family's ICMP two, and a random byte the
 * eighth, so about 0.88 of an IPv4 or IPv6 route's protocols are ones a
 * GETROUTE would have taken (the other two types ignore the attribute, and
 * share the draw so the rounds see enough of them); a random byte was
 * three times in 256.
 */
static void expect_route_encap(const struct route_encap *t)
{
	expect_fraction(t->kinds, t->types, 0.80, 0.97, "RTA_ENCAP_TYPE",
			"rtnl: a route's RTA_ENCAP_TYPE names no encap kind lwtunnel_valid_encap_type() takes");
	expect_fraction(t->protos_taken, t->protos, 0.80, 0.95, "RTA_IP_PROTO",
			"rtnl: a route's RTA_IP_PROTO is mostly one rtm_getroute_parse_ip_proto() refuses");
}

/* ---------- The RTA_ENCAP of RTM_NEWROUTE, DELROUTE and GETROUTE -------- */

/* The fd the stand-in typed pick answers for a program of each type. */
static int typed_prog_fd(unsigned int prog_type)
{
	return 100 + prog_type;
}

/* The last attribute of type in the chain at p, the one a parse keeps. */
static const struct nlattr *last_attr(const unsigned char *p, size_t len,
				      unsigned short type)
{
	const struct nlattr *nla, *last = NULL;

	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);

		if ((nla->nla_type & NLA_TYPE_MASK) == type)
			last = nla;
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	return last;
}

/*
 * bpf_parse_prog(): an LWT_BPF_PROG_FD naming a program of the hook's type
 * and an LWT_BPF_PROG_NAME, an NLA_NUL_STRING of up to MAX_PROG_NAME (256)
 * bytes.
 */
static bool lwt_prog_taken(const struct nlattr *hook, unsigned int prog_type)
{
	const unsigned char *p = (const unsigned char *) hook + NLA_HDRLEN;
	size_t len = hook->nla_len - NLA_HDRLEN;
	const struct nlattr *fd = last_attr(p, len, LWT_BPF_PROG_FD);
	const struct nlattr *name = last_attr(p, len, LWT_BPF_PROG_NAME);
	const char *str;
	size_t slen;
	uint32_t val;

	if (fd == NULL || name == NULL || fd->nla_len < NLA_HDRLEN + sizeof(val))
		return false;
	str = (const char *) name + NLA_HDRLEN;
	slen = name->nla_len - NLA_HDRLEN;
	if (slen == 0 || memchr(str, '\0', slen < 257 ? slen : 257) == NULL ||
	    slen - (str[slen - 1] == '\0') > 256)
		return false;
	memcpy(&val, (const char *) fd + NLA_HDRLEN, sizeof(val));
	return val == (uint32_t) typed_prog_fd(prog_type);
}

/*
 * bpf_build_state(): one or more of LWT_BPF_IN, OUT and XMIT, each taken by
 * bpf_parse_prog() for a program of BPF_PROG_TYPE_LWT_IN, _OUT or _XMIT,
 * and an XMIT_HEADROOM of at most LWT_BPF_MAX_HEADROOM.
 */
static bool lwt_bpf_encap_taken(const struct nlattr *encap)
{
	static const struct {
		unsigned short attr;
		unsigned int prog_type;
	} hooks[] = {
		{ LWT_BPF_IN, BPF_PROG_TYPE_LWT_IN },
		{ LWT_BPF_OUT, BPF_PROG_TYPE_LWT_OUT },
		{ LWT_BPF_XMIT, BPF_PROG_TYPE_LWT_XMIT },
	};
	const unsigned char *p = (const unsigned char *) encap + NLA_HDRLEN;
	size_t len = encap->nla_len - NLA_HDRLEN;
	const struct nlattr *headroom;
	unsigned int i, hooked = 0;
	uint32_t room;

	for (i = 0; i < ARRAY_SIZE(hooks); i++) {
		const struct nlattr *hook = last_attr(p, len, hooks[i].attr);

		if (hook == NULL)
			continue;
		if (!lwt_prog_taken(hook, hooks[i].prog_type))
			return false;
		hooked++;
	}
	headroom = last_attr(p, len, LWT_BPF_XMIT_HEADROOM);
	if (headroom != NULL) {
		if (headroom->nla_len < NLA_HDRLEN + sizeof(room))
			return false;
		memcpy(&room, (const char *) headroom + NLA_HDRLEN, sizeof(room));
		if (room > LWT_BPF_MAX_HEADROOM)
			return false;
	}
	return hooked > 0;
}

struct lwt_encap {
	unsigned int encaps;	/* routes with an RTA_ENCAP */
	unsigned int bpf;	/* ... and LWTUNNEL_ENCAP_BPF the type in force */
	unsigned int taken;	/* ... whose nest bpf_build_state() takes */
};

static void tally_lwt_encap(struct lwt_encap *t, const struct nlmsghdr *nlh)
{
	const struct nlattr *encap, *type;
	const unsigned char *p;
	uint16_t kind;
	size_t len;

	if (nlh->nlmsg_len < NLMSG_SPACE(sizeof(struct rtmsg)))
		return;
	p = (const unsigned char *) nlh + NLMSG_SPACE(sizeof(struct rtmsg));
	len = nlh->nlmsg_len - NLMSG_SPACE(sizeof(struct rtmsg));
	encap = last_attr(p, len, RTA_ENCAP);
	if (encap == NULL)
		return;
	t->encaps++;
	type = last_attr(p, len, RTA_ENCAP_TYPE);
	if (type == NULL || type->nla_len < NLA_HDRLEN + sizeof(kind))
		return;
	memcpy(&kind, (const char *) type + NLA_HDRLEN, sizeof(kind));
	if (kind != LWTUNNEL_ENCAP_BPF)
		return;
	t->bpf++;
	t->taken += lwt_bpf_encap_taken(encap);
}

/*
 * lwtunnel_build_state() hands a route's RTA_ENCAP to the build_state() of
 * the kind RTA_ENCAP_TYPE names, a parse keeping the last of each, so the
 * builder sends the two together, the kind LWTUNNEL_ENCAP_BPF seven times
 * in eight.  A lone RTA_ENCAP_TYPE drawn later in the request now and then
 * names another kind, so about 0.86 of the routes with an encap have BPF in
 * force.  bpf_build_state() wants one or more of the three hooks, each
 * naming a program of its own type, which the builder does seven times in
 * eight with the fd the stand-in typed pick answers, and any program the
 * eighth (none here); it adds an XMIT_HEADROOM half the time, past
 * LWT_BPF_MAX_HEADROOM one time in eight, so about 0.75 of the BPF nests
 * are taken.  Random bytes in RTA_ENCAP never were.
 */
static void expect_lwt_encap(const struct lwt_encap *t)
{
	expect_fraction(t->bpf, t->encaps, 0.75, 0.95, "RTA_ENCAP",
			"rtnl: a route's RTA_ENCAP is seldom beside an LWTUNNEL_ENCAP_BPF type");
	expect_fraction(t->taken, t->bpf, 0.65, 0.85, "LWTUNNEL_ENCAP_BPF nests",
			"rtnl: a route's BPF encap is seldom one bpf_build_state() takes");
}

/* ---------- The attributes of RTM_NEWACTION, DELACTION and GETACTION ---- */

struct action_attrs {
	unsigned int attrs;
	unsigned int tabs;	/* of type TCA_ROOT_TAB */
	unsigned int gacts;	/* actions in them of kind "gact" */
	unsigned int parms;	/* ... with a TCA_GACT_PARMS tcf_gact_init() takes */
	unsigned int indexed;	/* ... of those, naming index 1 to 8 */
	unsigned int probs;	/* ... and with a TCA_GACT_PROB it takes */
	unsigned int ifes;	/* actions of kind "ife", in a tab or a filter */
	unsigned int ife_parms;	/* ... with options tcf_ife_init() takes */
	unsigned int ife_encode;	/* ... of those, encoders */
	unsigned int ife_addressed;	/* ... encoders with a type and both MACs */
	unsigned int ife_lists;	/* ... with a TCA_IFE_METALST */
	unsigned int ife_zero;	/* ... naming a metadatum with a value of 0 */
	unsigned int mirreds;	/* actions of kind "mirred" */
	unsigned int mirred_parms;	/* ... with options tcf_mirred_init() takes */
	unsigned int mirred_lo;	/* ... of those, sending to lo */
	unsigned int mirred_block;	/* ... or to a block a qdisc can make */
	unsigned int skbedits;	/* actions of kind "skbedit" */
	unsigned int skbedit_parms;	/* ... with options tcf_skbedit_init() takes */
	unsigned int skbedit_hash;	/* ... of those, hashing over a queue range */
	unsigned int pedits;	/* actions of kind "pedit" */
	unsigned int pedit_parms;	/* ... with options tcf_pedit_init() takes */
	unsigned int pedit_ex;	/* ... of those, with extended keys */
	unsigned int vlans;	/* actions of kind "vlan" */
	unsigned int vlan_parms;	/* ... with options tcf_vlan_init() takes */
	unsigned int vlan_tagged;	/* ... of those, pushing or modifying a tag */
	unsigned int csums;	/* actions of kind "csum" */
	unsigned int csum_parms;	/* ... with options tcf_csum_init() takes */
	unsigned int csum_known;	/* ... of those, updating known checksums only */
	unsigned int tunnel_keys;	/* actions of kind "tunnel_key" */
	unsigned int tunnel_key_parms;	/* ... with options tunnel_key_init() takes */
	unsigned int tunnel_key_sets;	/* ... of those, sets */
	unsigned int tunnel_key_opts;	/* ... of those, with encap options */
	unsigned int nats;		/* actions of kind "nat" */
	unsigned int nat_parms;		/* ... with options tcf_nat_init() takes */
	unsigned int nat_lo;		/* ... of those, matching lo's address */
	unsigned int connmarks;		/* actions of kind "connmark" */
	unsigned int connmark_parms;	/* ... with options tcf_connmark_init() takes */
	unsigned int connmark_zone0;	/* ... of those, in the default zone */
	unsigned int skbmods;		/* actions of kind "skbmod" */
	unsigned int skbmod_parms;	/* ... with options tcf_skbmod_init() takes */
	unsigned int skbmod_flagged;	/* ... of those, swapping MACs or marking ECN */
	unsigned int mpls_actions;	/* actions of kind "mpls" */
	unsigned int mpls_parms;	/* ... with options tcf_mpls_init() takes */
	unsigned int mpls_pushes;	/* ... of those, pushes */
	unsigned int ctinfos;		/* actions of kind "ctinfo" */
	unsigned int ctinfo_parms;	/* ... with options tcf_ctinfo_init() takes */
	unsigned int ctinfo_dscp;	/* ... of those, restoring DSCP */
	unsigned int samples;		/* actions of kind "sample" */
	unsigned int sample_parms;	/* ... with options tcf_sample_init() takes */
	unsigned int sample_trunc;	/* ... of those, truncating */
	unsigned int polices;		/* actions of kind "police" */
	unsigned int police_parms;	/* ... with options tcf_police_init() takes */
	unsigned int police_pps;	/* ... of those, policing packets per second */
	unsigned int bpf_actions;	/* actions of kind "bpf" */
	unsigned int bpf_parms;		/* ... with options tcf_bpf_init() takes */
	unsigned int bpf_ebpf;		/* ... of those, running an eBPF program */
	unsigned int cts;		/* actions of kind "ct" */
	unsigned int ct_parms;		/* ... with options tcf_ct_init() takes */
	unsigned int ct_commits;	/* ... of those, committing */
};

/* tcf_action_valid() and tcf_action_check_ctrlact(), with no filter for a
 * goto chain to name. */
static bool ctrlact_takes(int action)
{
	int opcode = TC_ACT_EXT_OPCODE(action);

	if (TC_ACT_EXT_CMP(action, TC_ACT_GOTO_CHAIN))
		return false;
	if (!opcode)
		return action <= TC_ACT_VALUE_MAX;
	return opcode <= TC_ACT_EXT_OPCODE_MAX || action == TC_ACT_UNSPEC;
}

/* The TCA_ACT_OPTIONS of one gact action, as tcf_gact_init() reads them. */
static void tally_gact_options(struct action_attrs *t, const unsigned char *p,
			       size_t len)
{
	const struct nlattr *nla;
	bool parms = false, prob = false;

	t->gacts++;
	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);
		const unsigned char *data = p + NLA_HDRLEN;

		switch (nla->nla_type & NLA_TYPE_MASK) {
		case TCA_GACT_PARMS:
			if (nla->nla_len >= NLA_HDRLEN + sizeof(struct tc_gact)) {
				struct tc_gact parm;

				memcpy(&parm, data, sizeof(parm));
				parms = ctrlact_takes(parm.action);
				t->indexed += parms && parm.index >= 1 &&
					      parm.index <= 8;
			}
			break;
		case TCA_GACT_PROB:
			if (nla->nla_len >= NLA_HDRLEN + sizeof(struct tc_gact_p)) {
				struct tc_gact_p pp;

				memcpy(&pp, data, sizeof(pp));
				prob = pp.ptype < MAX_RAND &&
				       ctrlact_takes(pp.paction);
			}
			break;
		}
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	t->parms += parms;
	t->probs += parms && prob;
}

/* The width of an ife metadatum's value: u32 for skbmark and skbprio, u16
 * for tcindex; 0 for one the builder does not name. */
static size_t ife_meta_width(unsigned short id)
{
	switch (id) {
	case IFE_META_SKBMARK:
	case IFE_META_PRIO:
		return sizeof(__u32);
	case IFE_META_TCINDEX:
		return sizeof(__u16);
	}
	return 0;
}

/* A TCA_IFE_METALST as load_metalist() and populate_metalist() read it:
 * each entry a metadatum the builder names, with no value (allow) or a
 * value of its width.  Sets *zero when one carries a value of 0. */
static bool ife_metalist(const unsigned char *p, size_t len, bool *zero)
{
	const struct nlattr *nla;

	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);
		size_t plen = nla->nla_len - NLA_HDRLEN;
		size_t width = ife_meta_width(nla->nla_type & NLA_TYPE_MASK);
		__u32 val = 0;

		if (width == 0 || (plen != 0 && plen != width))
			return false;
		memcpy(&val, p + NLA_HDRLEN, plen);
		*zero |= plen != 0 && val == 0;
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	return true;
}

/* The TCA_ACT_OPTIONS of one ife action, as tcf_ife_init() reads them. */
static void tally_ife_options(struct action_attrs *t, const unsigned char *p,
			      size_t len)
{
	const struct nlattr *nla;
	bool parms = false, encode = false, list_ok = true, list = false;
	bool zero = false;
	unsigned int addressed = 0;

	t->ifes++;
	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);
		size_t plen = nla->nla_len - NLA_HDRLEN;
		const unsigned char *data = p + NLA_HDRLEN;

		switch (nla->nla_type & NLA_TYPE_MASK) {
		case TCA_IFE_PARMS:
			if (plen >= sizeof(struct tc_ife)) {
				struct tc_ife parm;

				memcpy(&parm, data, sizeof(parm));
				parms = !(parm.flags & ~IFE_ENCODE) &&
					ctrlact_takes(parm.action);
				encode = parm.flags & IFE_ENCODE;
			}
			break;
		case TCA_IFE_TYPE:
			addressed += plen == sizeof(__u16);
			break;
		case TCA_IFE_DMAC:
		case TCA_IFE_SMAC:
			addressed += plen == ETH_ALEN;
			break;
		case TCA_IFE_METALST:
			list = true;
			list_ok = ife_metalist(data, plen, &zero);
			break;
		}
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	if (!parms || !list_ok)
		return;
	t->ife_parms++;
	t->ife_encode += encode;
	t->ife_addressed += encode && addressed == 3;
	t->ife_lists += list;
	t->ife_zero += zero;
}

/* The TCA_ACT_OPTIONS of one mirred action, as tcf_mirred_init() reads
 * them: PARMS with one of the four eactions, and a device or a block,
 * not both. */
static void tally_mirred_options(struct action_attrs *t,
				 const unsigned char *p, size_t len)
{
	const struct nlattr *nla;
	struct tc_mirred parm;
	bool parms = false;
	__u32 block = 0;

	t->mirreds++;
	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);
		size_t plen = nla->nla_len - NLA_HDRLEN;

		switch (nla->nla_type & NLA_TYPE_MASK) {
		case TCA_MIRRED_PARMS:
			parms = plen >= sizeof(parm);
			if (parms)
				memcpy(&parm, p + NLA_HDRLEN, sizeof(parm));
			break;
		case TCA_MIRRED_BLOCKID:
			if (plen == sizeof(block))
				memcpy(&block, p + NLA_HDRLEN, sizeof(block));
			break;
		}
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	if (!parms || parm.eaction < TCA_EGRESS_REDIR ||
	    parm.eaction > TCA_INGRESS_MIRROR || !ctrlact_takes(parm.action) ||
	    (parm.ifindex != 0) == (block != 0))
		return;
	t->mirred_parms++;
	t->mirred_lo += parm.ifindex == LOOPBACK_IFINDEX;
	t->mirred_block += block >= 1 && block <= 63;
}

/* The TCA_ACT_OPTIONS of one skbedit action, as tcf_skbedit_init() reads
 * them: PARMS, at least one edit, each its policy's width, a packet type
 * skb_pkt_type_ok() takes, and a queue range below a TXQ_SKBHASH flag
 * whose top is not under its base. */
static void tally_skbedit_options(struct action_attrs *t,
				  const unsigned char *p, size_t len)
{
	const struct nlattr *nla;
	bool parms = false, ok = true, edits = false;
	bool qmap = false, qmax = false;
	__u16 qmin_val = 0, qmax_val = 0;
	__u64 flags = 0;

	t->skbedits++;
	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);
		size_t plen = nla->nla_len - NLA_HDRLEN;
		const unsigned char *data = p + NLA_HDRLEN;
		__u16 v16 = 0;

		if (plen == sizeof(v16))
			memcpy(&v16, data, sizeof(v16));
		switch (nla->nla_type & NLA_TYPE_MASK) {
		case TCA_SKBEDIT_PARMS:
			if (plen >= sizeof(struct tc_skbedit)) {
				struct tc_skbedit parm;

				memcpy(&parm, data, sizeof(parm));
				parms = ctrlact_takes(parm.action);
			}
			break;
		case TCA_SKBEDIT_PRIORITY:
		case TCA_SKBEDIT_MARK:
		case TCA_SKBEDIT_MASK:
			ok &= plen == sizeof(__u32);
			edits = true;
			break;
		case TCA_SKBEDIT_PTYPE:
			ok &= plen == sizeof(__u16) && v16 <= PACKET_OTHERHOST;
			edits = true;
			break;
		case TCA_SKBEDIT_QUEUE_MAPPING:
			ok &= plen == sizeof(__u16);
			qmap = true;
			qmin_val = v16;
			edits = true;
			break;
		case TCA_SKBEDIT_QUEUE_MAPPING_MAX:
			ok &= plen == sizeof(__u16);
			qmax = true;
			qmax_val = v16;
			break;
		case TCA_SKBEDIT_FLAGS:
			ok &= plen == sizeof(__u64);
			if (plen == sizeof(__u64))
				memcpy(&flags, data, sizeof(flags));
			edits |= (flags & (SKBEDIT_F_TXQ_SKBHASH |
					   SKBEDIT_F_INHERITDSFIELD)) != 0;
			break;
		}
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	if ((flags & SKBEDIT_F_TXQ_SKBHASH) &&
	    (!qmap || !qmax || qmax_val < qmin_val))
		ok = false;
	if (!parms || !ok || !edits)
		return;
	t->skbedit_parms++;
	t->skbedit_hash += (flags & SKBEDIT_F_TXQ_SKBHASH) != 0;
}

/* A TCA_PEDIT_KEYS_EX as tcf_pedit_keys_ex_parse() reads it: exactly
 * nkeys TCA_PEDIT_KEY_EX entries, each with a header type and a command
 * inside their policy's maxima. */
static bool pedit_keys_ex(const unsigned char *p, size_t len,
			  unsigned int nkeys)
{
	const struct nlattr *key;
	unsigned int n = 0;

	while ((key = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(key->nla_len);
		const unsigned char *q = p + NLA_HDRLEN;
		size_t qlen = key->nla_len - NLA_HDRLEN;
		const struct nlattr *nla;
		bool htype = false, cmd = false;

		if ((key->nla_type & NLA_TYPE_MASK) != TCA_PEDIT_KEY_EX ||
		    ++n > nkeys)
			return false;
		while ((nla = fit_attr(q, qlen)) != NULL) {
			size_t qtotal = NLA_ALIGN(nla->nla_len);
			__u16 v = 0;

			if (nla->nla_len != NLA_HDRLEN + sizeof(v))
				return false;
			memcpy(&v, q + NLA_HDRLEN, sizeof(v));
			switch (nla->nla_type & NLA_TYPE_MASK) {
			case TCA_PEDIT_KEY_EX_HTYPE:
				htype = v <= TCA_PEDIT_HDR_TYPE_MAX;
				break;
			case TCA_PEDIT_KEY_EX_CMD:
				cmd = v <= TCA_PEDIT_CMD_MAX;
				break;
			}
			if (qtotal >= qlen)
				break;
			q += qtotal;
			qlen -= qtotal;
		}
		if (!htype || !cmd)
			return false;
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	return n == nkeys;
}

/* The TCA_ACT_OPTIONS of one pedit action, as tcf_pedit_init() reads
 * them: PARMS, or PARMS_EX, holding as many keys as nkeys says and at
 * least one, each offset on a 32-bit boundary unless an offmask takes
 * it from the packet, and any extended keys one per key. */
static void tally_pedit_options(struct action_attrs *t,
				const unsigned char *p, size_t len)
{
	const unsigned char *parm = NULL, *keys_ex = NULL;
	size_t parm_len = 0, keys_ex_len = 0;
	const struct nlattr *nla;
	struct tc_pedit_sel sel;
	unsigned int i;

	t->pedits++;
	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);
		size_t plen = nla->nla_len - NLA_HDRLEN;

		switch (nla->nla_type & NLA_TYPE_MASK) {
		case TCA_PEDIT_PARMS:
			parm = p + NLA_HDRLEN;
			parm_len = plen;
			break;
		case TCA_PEDIT_PARMS_EX:
			if (parm == NULL) {
				parm = p + NLA_HDRLEN;
				parm_len = plen;
			}
			break;
		case TCA_PEDIT_KEYS_EX:
			keys_ex = p + NLA_HDRLEN;
			keys_ex_len = plen;
			break;
		}
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	if (parm == NULL || parm_len < sizeof(sel))
		return;
	memcpy(&sel, parm, sizeof(sel));
	if (sel.nkeys == 0 ||
	    parm_len < sizeof(sel) + sel.nkeys * sizeof(struct tc_pedit_key) ||
	    !ctrlact_takes(sel.action))
		return;
	for (i = 0; i < sel.nkeys; i++) {
		struct tc_pedit_key key;

		memcpy(&key, parm + sizeof(sel) + i * sizeof(key), sizeof(key));
		if (!key.offmask && key.off % 4)
			return;
	}
	if (keys_ex != NULL && !pedit_keys_ex(keys_ex, keys_ex_len, sel.nkeys))
		return;
	t->pedit_parms++;
	t->pedit_ex += keys_ex != NULL;
}

/* The TCA_ACT_OPTIONS of one vlan action, as tcf_vlan_init() reads them:
 * PARMS with one of the five v_actions; for a push or a modify a VLAN id
 * under VLAN_VID_MASK and, when it goes in, a protocol of 802.1Q or
 * 802.1ad; for an Ethernet push both MAC addresses. */
static void tally_vlan_options(struct action_attrs *t, const unsigned char *p,
			       size_t len)
{
	const struct nlattr *nla;
	bool parms = false, vid_ok = false, proto_ok = true;
	unsigned int macs = 0;
	struct tc_vlan parm;

	t->vlans++;
	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);
		size_t plen = nla->nla_len - NLA_HDRLEN;
		const unsigned char *data = p + NLA_HDRLEN;
		__u16 v16 = 0;

		if (plen == sizeof(v16))
			memcpy(&v16, data, sizeof(v16));
		switch (nla->nla_type & NLA_TYPE_MASK) {
		case TCA_VLAN_PARMS:
			parms = plen >= sizeof(parm);
			if (parms)
				memcpy(&parm, data, sizeof(parm));
			break;
		case TCA_VLAN_PUSH_VLAN_ID:
			vid_ok = plen == sizeof(v16) && v16 < 0xfff;
			break;
		case TCA_VLAN_PUSH_VLAN_PROTOCOL:
			proto_ok = plen == sizeof(v16) &&
				   (v16 == htons(ETH_P_8021Q) ||
				    v16 == htons(ETH_P_8021AD));
			break;
		case TCA_VLAN_PUSH_ETH_DST:
		case TCA_VLAN_PUSH_ETH_SRC:
			macs += plen == ETH_ALEN;
			break;
		}
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	if (!parms || !ctrlact_takes(parm.action))
		return;
	switch (parm.v_action) {
	case TCA_VLAN_ACT_POP:
	case TCA_VLAN_ACT_POP_ETH:
		break;
	case TCA_VLAN_ACT_PUSH:
	case TCA_VLAN_ACT_MODIFY:
		if (!vid_ok || !proto_ok)
			return;
		t->vlan_tagged++;
		break;
	case TCA_VLAN_ACT_PUSH_ETH:
		if (macs != 2)
			return;
		break;
	default:
		return;
	}
	t->vlan_parms++;
}

/* The update flags of the seven checksums act_csum knows. */
#define CSUM_KNOWN_FLAGS	(TCA_CSUM_UPDATE_FLAG_IPV4HDR | \
				 TCA_CSUM_UPDATE_FLAG_ICMP | \
				 TCA_CSUM_UPDATE_FLAG_IGMP | \
				 TCA_CSUM_UPDATE_FLAG_TCP | \
				 TCA_CSUM_UPDATE_FLAG_UDP | \
				 TCA_CSUM_UPDATE_FLAG_UDPLITE | \
				 TCA_CSUM_UPDATE_FLAG_SCTP)

/* The TCA_ACT_OPTIONS of one csum action, as tcf_csum_init() reads them:
 * PARMS, whose update flags it stores as they come. */
static void tally_csum_options(struct action_attrs *t, const unsigned char *p,
			       size_t len)
{
	const struct nlattr *nla;

	t->csums++;
	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);

		if ((nla->nla_type & NLA_TYPE_MASK) == TCA_CSUM_PARMS &&
		    nla->nla_len >= NLA_HDRLEN + sizeof(struct tc_csum)) {
			struct tc_csum parm;

			memcpy(&parm, p + NLA_HDRLEN, sizeof(parm));
			if (!ctrlact_takes(parm.action))
				return;
			t->csum_parms++;
			t->csum_known += parm.update_flags != 0 &&
					 !(parm.update_flags & ~CSUM_KNOWN_FLAGS);
			return;
		}
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
}

/* One geneve, vxlan or erspan option nest, as tunnel_key_copy_*_opt()
 * reads it. */
static bool tunnel_key_opt(unsigned short type, const unsigned char *p,
			   size_t len)
{
	size_t lens[TCA_TUNNEL_KEY_ENC_OPT_ERSPAN_MAX + 1] = { 0 };
	const struct nlattr *nla;
	__u8 ver = 0;

	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);
		unsigned short t = nla->nla_type & NLA_TYPE_MASK;

		if (t < ARRAY_SIZE(lens))
			lens[t] = nla->nla_len - NLA_HDRLEN;
		if (t == TCA_TUNNEL_KEY_ENC_OPT_ERSPAN_VER &&
		    nla->nla_len == NLA_HDRLEN + sizeof(ver))
			ver = p[NLA_HDRLEN];
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	switch (type) {
	case TCA_TUNNEL_KEY_ENC_OPTS_GENEVE:
		return lens[TCA_TUNNEL_KEY_ENC_OPT_GENEVE_CLASS] == 2 &&
		       lens[TCA_TUNNEL_KEY_ENC_OPT_GENEVE_TYPE] == 1 &&
		       lens[TCA_TUNNEL_KEY_ENC_OPT_GENEVE_DATA] >= 4 &&
		       lens[TCA_TUNNEL_KEY_ENC_OPT_GENEVE_DATA] % 4 == 0;
	case TCA_TUNNEL_KEY_ENC_OPTS_VXLAN:
		return lens[TCA_TUNNEL_KEY_ENC_OPT_VXLAN_GBP] == 4;
	case TCA_TUNNEL_KEY_ENC_OPTS_ERSPAN:
		if (ver == 1)
			return lens[TCA_TUNNEL_KEY_ENC_OPT_ERSPAN_INDEX] == 4;
		return ver == 2 &&
		       lens[TCA_TUNNEL_KEY_ENC_OPT_ERSPAN_DIR] == 1 &&
		       lens[TCA_TUNNEL_KEY_ENC_OPT_ERSPAN_HWID] == 1;
	}
	return false;
}

/* TCA_TUNNEL_KEY_ENC_OPTS, as tunnel_key_get_opts_len() walks it: geneve
 * options, or one vxlan or erspan option, which the strict validation past
 * enc_opts_policy's strict_start_type wants flagged nested. */
static bool tunnel_key_opts(const unsigned char *p, size_t len)
{
	const struct nlattr *nla;
	unsigned short type = 0;

	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);
		unsigned short t = nla->nla_type & NLA_TYPE_MASK;
		bool geneve = t == TCA_TUNNEL_KEY_ENC_OPTS_GENEVE;

		if ((type != 0 && (t != type || !geneve)) ||
		    (!geneve && !(nla->nla_type & NLA_F_NESTED)) ||
		    !tunnel_key_opt(t, p + NLA_HDRLEN,
				    nla->nla_len - NLA_HDRLEN))
			return false;
		type = t;
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	return type != 0;
}

/* The TCA_ACT_OPTIONS of one tunnel_key action, as tunnel_key_init()
 * reads them: PARMS, a set or a release, and for a set a source and
 * destination of one family and any encap options well formed. */
static void tally_tunnel_key_options(struct action_attrs *t,
				     const unsigned char *p, size_t len)
{
	const struct nlattr *nla;
	struct tc_tunnel_key parm;
	unsigned int v4 = 0, v6 = 0;
	bool parms = false, opts = false, opts_ok = true;

	t->tunnel_keys++;
	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);
		size_t plen = nla->nla_len - NLA_HDRLEN;

		switch (nla->nla_type & NLA_TYPE_MASK) {
		case TCA_TUNNEL_KEY_PARMS:
			parms = plen >= sizeof(parm);
			if (parms)
				memcpy(&parm, p + NLA_HDRLEN, sizeof(parm));
			break;
		case TCA_TUNNEL_KEY_ENC_IPV4_SRC:
		case TCA_TUNNEL_KEY_ENC_IPV4_DST:
			v4 += plen == 4;
			break;
		case TCA_TUNNEL_KEY_ENC_IPV6_SRC:
		case TCA_TUNNEL_KEY_ENC_IPV6_DST:
			v6 += plen == 16;
			break;
		case TCA_TUNNEL_KEY_ENC_OPTS:
			opts = true;
			opts_ok = tunnel_key_opts(p + NLA_HDRLEN, plen);
			break;
		}
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	if (!parms || !ctrlact_takes(parm.action))
		return;
	if (parm.t_action == TCA_TUNNEL_KEY_ACT_SET) {
		if ((v4 != 2 && v6 != 2) || !opts_ok)
			return;
		t->tunnel_key_sets++;
		t->tunnel_key_opts += opts;
	} else if (parm.t_action != TCA_TUNNEL_KEY_ACT_RELEASE) {
		return;
	}
	t->tunnel_key_parms++;
}

/* The TCA_ACT_OPTIONS of one nat action, as tcf_nat_init() reads them:
 * TCA_NAT_PARMS alone. */
static void tally_nat_options(struct action_attrs *t, const unsigned char *p,
			      size_t len)
{
	const struct nlattr *nla;
	struct tc_nat parm;
	bool parms = false;

	t->nats++;
	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);
		size_t plen = nla->nla_len - NLA_HDRLEN;

		if ((nla->nla_type & NLA_TYPE_MASK) == TCA_NAT_PARMS &&
		    plen >= sizeof(parm)) {
			memcpy(&parm, p + NLA_HDRLEN, sizeof(parm));
			parms = ctrlact_takes(parm.action);
		}
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	if (!parms)
		return;
	t->nat_parms++;
	t->nat_lo += ((parm.old_addr ^ htonl(INADDR_LOOPBACK)) & parm.mask) == 0;
}

/* The TCA_ACT_OPTIONS of one connmark action, as tcf_connmark_init()
 * reads them: TCA_CONNMARK_PARMS alone. */
static void tally_connmark_options(struct action_attrs *t,
				   const unsigned char *p, size_t len)
{
	const struct nlattr *nla;
	struct tc_connmark parm;
	bool parms = false;

	t->connmarks++;
	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);
		size_t plen = nla->nla_len - NLA_HDRLEN;

		if ((nla->nla_type & NLA_TYPE_MASK) == TCA_CONNMARK_PARMS &&
		    plen >= sizeof(parm)) {
			memcpy(&parm, p + NLA_HDRLEN, sizeof(parm));
			parms = ctrlact_takes(parm.action);
		}
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	if (!parms)
		return;
	t->connmark_parms++;
	t->connmark_zone0 += parm.zone == 0;
}

/* The TCA_ACT_OPTIONS of one skbmod action, as tcf_skbmod_init() reads
 * them: PARMS and something to edit, a MAC, an ethertype or a PARMS flag
 * that swaps the MACs or marks ECN, which displaces the rest. */
static void tally_skbmod_options(struct action_attrs *t,
				 const unsigned char *p, size_t len)
{
	const struct nlattr *nla;
	struct tc_skbmod parm;
	bool parms = false;
	__u64 edits = 0;

	t->skbmods++;
	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);
		size_t plen = nla->nla_len - NLA_HDRLEN;

		switch (nla->nla_type & NLA_TYPE_MASK) {
		case TCA_SKBMOD_PARMS:
			parms = plen >= sizeof(parm);
			if (parms)
				memcpy(&parm, p + NLA_HDRLEN, sizeof(parm));
			break;
		case TCA_SKBMOD_DMAC:
			edits |= plen >= ETH_ALEN ? SKBMOD_F_DMAC : 0;
			break;
		case TCA_SKBMOD_SMAC:
			edits |= plen >= ETH_ALEN ? SKBMOD_F_SMAC : 0;
			break;
		case TCA_SKBMOD_ETYPE:
			edits |= plen == sizeof(__u16) ? SKBMOD_F_ETYPE : 0;
			break;
		}
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	if (!parms || !ctrlact_takes(parm.action))
		return;
	if (parm.flags & SKBMOD_F_SWAPMAC)
		edits = SKBMOD_F_SWAPMAC;
	if (parm.flags & SKBMOD_F_ECN)
		edits = SKBMOD_F_ECN;
	if (edits == 0)
		return;
	t->skbmod_parms++;
	t->skbmod_flagged += edits == SKBMOD_F_SWAPMAC || edits == SKBMOD_F_ECN;
}

/*
 * The TCA_ACT_OPTIONS of one mpls action, as tcf_mpls_init()'s strict
 * parse and mpls_policy take them: PARMS, exact widths, no other type, a
 * label under 2^20 and not implicit null, a TC under 8, a TTL above 0 and
 * a BOS of 0 or 1.  A pop wants an Ethernet protocol and no label field,
 * a dec_ttl nothing, a push a label and no protocol but an MPLS one, and
 * a modify no protocol.
 */
static void tally_mpls_options(struct action_attrs *t, const unsigned char *p,
			       size_t len)
{
	const unsigned int label_fields = 1U << TCA_MPLS_LABEL |
		1U << TCA_MPLS_TC | 1U << TCA_MPLS_TTL | 1U << TCA_MPLS_BOS;
	const struct nlattr *nla;
	struct tc_mpls parm;
	bool parms = false, ok = true;
	unsigned int seen = 0;
	__u16 proto = 0;
	__u32 label;

	t->mpls_actions++;
	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);
		size_t plen = nla->nla_len - NLA_HDRLEN;
		const unsigned char *data = p + NLA_HDRLEN;
		unsigned short type = nla->nla_type & NLA_TYPE_MASK;

		if (type <= TCA_MPLS_MAX)
			seen |= 1U << type;
		switch (type) {
		case TCA_MPLS_PARMS:
			parms = plen == sizeof(parm);
			if (parms)
				memcpy(&parm, data, sizeof(parm));
			break;
		case TCA_MPLS_PROTO:
			ok &= plen == sizeof(proto);
			if (plen == sizeof(proto))
				memcpy(&proto, data, sizeof(proto));
			break;
		case TCA_MPLS_LABEL:
			ok &= plen == sizeof(label);
			if (plen == sizeof(label)) {
				memcpy(&label, data, sizeof(label));
				ok &= label <= MPLS_LS_LABEL_MASK >> MPLS_LS_LABEL_SHIFT &&
				      label != MPLS_LABEL_IMPLNULL;
			}
			break;
		case TCA_MPLS_TC:
			ok &= plen == 1 && data[0] <= 7;
			break;
		case TCA_MPLS_TTL:
			ok &= plen == 1 && data[0] >= 1;
			break;
		case TCA_MPLS_BOS:
			ok &= plen == 1 && data[0] <= 1;
			break;
		default:
			ok = false;
			break;
		}
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	if (!parms || !ok || !ctrlact_takes(parm.action))
		return;
	switch (parm.m_action) {
	case TCA_MPLS_ACT_POP:
		if (!(seen & 1U << TCA_MPLS_PROTO) ||
		    (ntohs(proto) & 0xff00) < ETH_P_802_3_MIN ||
		    (seen & label_fields))
			return;
		break;
	case TCA_MPLS_ACT_DEC_TTL:
		if (seen != 1U << TCA_MPLS_PARMS)
			return;
		break;
	case TCA_MPLS_ACT_PUSH:
	case TCA_MPLS_ACT_MAC_PUSH:
		if (!(seen & 1U << TCA_MPLS_LABEL) ||
		    ((seen & 1U << TCA_MPLS_PROTO) &&
		     proto != htons(ETH_P_MPLS_UC) &&
		     proto != htons(ETH_P_MPLS_MC)))
			return;
		t->mpls_pushes++;
		break;
	case TCA_MPLS_ACT_MODIFY:
		if (seen & 1U << TCA_MPLS_PROTO)
			return;
		break;
	default:
		return;
	}
	t->mpls_parms++;
}

/*
 * The TCA_ACT_OPTIONS of one ctinfo action, as tcf_ctinfo_init()'s strict
 * parse and ctinfo_policy take them: TCA_CTINFO_ACT, exact widths, no
 * other type, and a DSCP mask of six contiguous bits that its statemask
 * does not overlap.
 */
static void tally_ctinfo_options(struct action_attrs *t,
				 const unsigned char *p, size_t len)
{
	const struct nlattr *nla;
	struct tc_ctinfo parm;
	bool parms = false, ok = true, dscp = false;
	__u32 mask = 0, statemask = 0, val;

	t->ctinfos++;
	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);
		size_t plen = nla->nla_len - NLA_HDRLEN;
		const unsigned char *data = p + NLA_HDRLEN;

		val = 0;
		if (plen == sizeof(val))
			memcpy(&val, data, sizeof(val));
		switch (nla->nla_type & NLA_TYPE_MASK) {
		case TCA_CTINFO_ACT:
			parms = plen == sizeof(parm);
			if (parms)
				memcpy(&parm, data, sizeof(parm));
			break;
		case TCA_CTINFO_ZONE:
			ok &= plen == sizeof(__u16);
			break;
		case TCA_CTINFO_PARMS_DSCP_MASK:
			ok &= plen == sizeof(val);
			dscp = true;
			mask = val;
			break;
		case TCA_CTINFO_PARMS_DSCP_STATEMASK:
			ok &= plen == sizeof(val);
			statemask = val;
			break;
		case TCA_CTINFO_PARMS_CPMARK_MASK:
			ok &= plen == sizeof(val);
			break;
		default:
			ok = false;
			break;
		}
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	if (!parms || !ok || !ctrlact_takes(parm.action))
		return;
	if (dscp && (mask == 0 || mask >> __builtin_ctz(mask) != 0x3f ||
		     (mask & statemask)))
		return;
	t->ctinfo_parms++;
	t->ctinfo_dscp += dscp;
}

/* The TCA_ACT_OPTIONS of one sample action, as tcf_sample_init() reads
 * them: PARMS, a rate above 0 and a psample group. */
static void tally_sample_options(struct action_attrs *t,
				 const unsigned char *p, size_t len)
{
	const struct nlattr *nla;
	struct tc_sample parm;
	bool parms = false, rate = false, group = false, trunc = false;
	__u32 val;

	t->samples++;
	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);
		size_t plen = nla->nla_len - NLA_HDRLEN;
		const unsigned char *data = p + NLA_HDRLEN;

		val = 0;
		if (plen == sizeof(val))
			memcpy(&val, data, sizeof(val));
		switch (nla->nla_type & NLA_TYPE_MASK) {
		case TCA_SAMPLE_PARMS:
			parms = plen >= sizeof(parm);
			if (parms)
				memcpy(&parm, data, sizeof(parm));
			break;
		case TCA_SAMPLE_RATE:
			rate = plen == sizeof(val) && val != 0;
			break;
		case TCA_SAMPLE_PSAMPLE_GROUP:
			group = plen == sizeof(val);
			break;
		case TCA_SAMPLE_TRUNC_SIZE:
			trunc = plen == sizeof(val);
			break;
		}
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	if (!parms || !rate || !group || !ctrlact_takes(parm.action))
		return;
	t->sample_parms++;
	t->sample_trunc += trunc;
}

/*
 * The TCA_ACT_OPTIONS of one police action, as tcf_police_init() reads
 * them: a TCA_POLICE_TBF of struct tc_police's size or of the compat
 * struct's, which lacks the counts at its tail; a byte rate only with the
 * rate table qdisc_get_rtab() takes; a packet rate and burst together, of
 * 1 or more and without a byte rate; a conform verdict it takes; and no
 * average rate, which a new action has no estimator for.
 */
static void tally_police_options(struct action_attrs *t,
				 const unsigned char *p, size_t len)
{
	const struct nlattr *nla;
	struct tc_police parm;
	bool parms = false, ok = true, rtab = false;
	unsigned int pps = 0;
	__u64 v64;
	__u32 v32;

	t->polices++;
	memset(&parm, 0, sizeof(parm));
	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);
		size_t plen = nla->nla_len - NLA_HDRLEN;
		const unsigned char *data = p + NLA_HDRLEN;

		switch (nla->nla_type & NLA_TYPE_MASK) {
		case TCA_POLICE_TBF:
			parms = plen == sizeof(parm) ||
				plen == offsetof(struct tc_police, refcnt);
			if (parms)
				memcpy(&parm, data, plen);
			break;
		case TCA_POLICE_RATE:
			rtab = plen == TC_RTAB_SIZE;
			break;
		case TCA_POLICE_PKTRATE64:
		case TCA_POLICE_PKTBURST64:
			ok &= plen == sizeof(v64);
			if (plen == sizeof(v64)) {
				memcpy(&v64, data, sizeof(v64));
				ok &= v64 >= 1;
			}
			pps++;
			break;
		case TCA_POLICE_RESULT:
			ok &= plen == sizeof(v32);
			if (plen == sizeof(v32)) {
				memcpy(&v32, data, sizeof(v32));
				ok &= ctrlact_takes(v32);
			}
			break;
		case TCA_POLICE_AVRATE:
			ok = false;
			break;
		}
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	if (!parms || !ok || !ctrlact_takes(parm.action))
		return;
	if (parm.rate.rate != 0 &&
	    (!rtab || parm.rate.cell_log == 0 || parm.rate.cell_log >= 32))
		return;
	if ((pps != 0 && pps != 2) || (pps != 0 && parm.rate.rate != 0))
		return;
	t->police_parms++;
	t->police_pps += pps != 0;
}

/* A classic program bpf_check_classic() takes: its length, 1 to
 * BPF_MAXINSNS, in nops, its instructions in ops_len bytes, ending on a
 * return. */
static bool classic_prog_ok(const struct sock_filter *ops, size_t ops_len,
			    __u16 nops)
{
	unsigned int pc;

	if (ops == NULL || nops == 0 || nops > BPF_MAXINSNS ||
	    ops_len != nops * sizeof(*ops) ||
	    BPF_CLASS(ops[nops - 1].code) != BPF_RET)
		return false;
	for (pc = 0; pc < nops; pc++)
		if (!classic_insn_ok(&ops[pc], pc, nops))
			return false;
	return true;
}

/*
 * The TCA_ACT_OPTIONS of one bpf action, as tcf_bpf_init() reads them:
 * PARMS and either a classic program, its length 1 to BPF_MAXINSNS in
 * TCA_ACT_BPF_OPS_LEN and as many instructions bpf_check_classic() takes,
 * ending on a return, or the fd of a sched_act program, with a name of at
 * most 256 bytes beside it.
 */
static void tally_bpf_options(struct action_attrs *t, const unsigned char *p,
			      size_t len)
{
	const struct sock_filter *ops = NULL;
	const struct nlattr *nla;
	struct tc_act_bpf parm;
	bool parms = false, ok = true, nops_seen = false;
	bool fd_seen = false, fd_ok = false;
	size_t ops_len = 0;
	__u16 nops = 0;
	__u32 fd;

	t->bpf_actions++;
	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);
		size_t plen = nla->nla_len - NLA_HDRLEN;
		const unsigned char *data = p + NLA_HDRLEN;

		switch (nla->nla_type & NLA_TYPE_MASK) {
		case TCA_ACT_BPF_PARMS:
			parms = plen >= sizeof(parm);
			if (parms)
				memcpy(&parm, data, sizeof(parm));
			break;
		case TCA_ACT_BPF_OPS_LEN:
			nops_seen = true;
			ok &= plen == sizeof(nops);
			if (plen == sizeof(nops))
				memcpy(&nops, data, sizeof(nops));
			break;
		case TCA_ACT_BPF_OPS:
			ops = (const struct sock_filter *) data;
			ops_len = plen;
			break;
		case TCA_ACT_BPF_FD:
			fd_seen = true;
			fd_ok = plen == sizeof(fd);
			if (fd_ok) {
				memcpy(&fd, data, sizeof(fd));
				fd_ok = fd == (__u32) typed_prog_fd(BPF_PROG_TYPE_SCHED_ACT);
			}
			break;
		case TCA_ACT_BPF_NAME:
			ok &= plen >= 1 &&
			      memchr(data, '\0', plen < 257 ? plen : 257) != NULL;
			break;
		}
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	if (!parms || !ok || !ctrlact_takes(parm.action) ||
	    fd_seen == (nops_seen && ops != NULL))
		return;
	if (fd_seen ? !fd_ok : !classic_prog_ok(ops, ops_len, nops))
		return;
	t->bpf_parms++;
	t->bpf_ebpf += fd_seen;
}

/*
 * The TCA_ACT_OPTIONS of one ct action, as tcf_ct_init()'s strict parse
 * and ct_policy take them: PARMS, exact widths, labels of at most 16
 * bytes and no other type.  Unless the action clears, which ends the
 * parse, it does not NAT both ways, and a helper name is at most 15
 * characters, NUL-ended, of a helper registered for its protocol (TCP
 * unless named): ftp over TCP, tftp over UDP, sip over either, any of
 * them over IPv4 or IPv6.
 */
static void tally_ct_options(struct action_attrs *t, const unsigned char *p,
			     size_t len)
{
	static const struct {
		const char *name;
		__u8 proto;
	} helpers[] = {
		{ "ftp", IPPROTO_TCP }, { "tftp", IPPROTO_UDP },
		{ "sip", IPPROTO_UDP }, { "sip", IPPROTO_TCP },
	};
	const char *helper = NULL;
	const struct nlattr *nla;
	struct tc_ct parm;
	bool parms = false, ok = true, known = false;
	__u8 family = AF_INET, proto = IPPROTO_TCP;
	__u16 action = 0;
	unsigned int i;

	t->cts++;
	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);
		size_t plen = nla->nla_len - NLA_HDRLEN;
		const unsigned char *data = p + NLA_HDRLEN;

		switch (nla->nla_type & NLA_TYPE_MASK) {
		case TCA_CT_PARMS:
			parms = plen == sizeof(parm);
			if (parms)
				memcpy(&parm, data, sizeof(parm));
			break;
		case TCA_CT_ACTION:
			ok &= plen == sizeof(action);
			if (plen == sizeof(action))
				memcpy(&action, data, sizeof(action));
			break;
		case TCA_CT_ZONE:
		case TCA_CT_NAT_PORT_MIN:
		case TCA_CT_NAT_PORT_MAX:
			ok &= plen == sizeof(__u16);
			break;
		case TCA_CT_MARK:
		case TCA_CT_MARK_MASK:
		case TCA_CT_NAT_IPV4_MIN:
		case TCA_CT_NAT_IPV4_MAX:
			ok &= plen == sizeof(__u32);
			break;
		case TCA_CT_LABELS:
		case TCA_CT_LABELS_MASK:
			ok &= plen <= 16;
			break;
		case TCA_CT_NAT_IPV6_MIN:
		case TCA_CT_NAT_IPV6_MAX:
			ok &= plen == sizeof(struct in6_addr);
			break;
		case TCA_CT_HELPER_NAME:
			helper = (const char *) data;
			ok &= plen >= 1 && plen <= 16 && data[plen - 1] == '\0';
			break;
		case TCA_CT_HELPER_FAMILY:
			ok &= plen == 1;
			family = data[0];
			break;
		case TCA_CT_HELPER_PROTO:
			ok &= plen == 1;
			proto = data[0];
			break;
		default:
			ok = false;
			break;
		}
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	if (!parms || !ok || !ctrlact_takes(parm.action))
		return;
	if (!(action & TCA_CT_ACT_CLEAR)) {
		if ((action & TCA_CT_ACT_NAT) && (action & TCA_CT_ACT_NAT_SRC) &&
		    (action & TCA_CT_ACT_NAT_DST))
			return;
		for (i = 0; helper != NULL && i < ARRAY_SIZE(helpers); i++)
			known |= !strcmp(helper, helpers[i].name) &&
				 proto == helpers[i].proto;
		if (helper != NULL &&
		    (!known || (family != AF_INET && family != AF_INET6)))
			return;
	}
	t->ct_parms++;
	t->ct_commits += (action & TCA_CT_ACT_COMMIT) != 0;
}

/*
 * The kinds the builder types, as its typed[] table lists them.  Each
 * tally counts its kind's action, then reads the TCA_ACT_OPTIONS when the
 * action has any.
 */
static const struct {
	const char *kind;
	void (*tally)(struct action_attrs *t, const unsigned char *p,
		      size_t len);
} typed_kinds[] = {
	{ "gact",	tally_gact_options },
	{ "ife",	tally_ife_options },
	{ "mirred",	tally_mirred_options },
	{ "skbedit",	tally_skbedit_options },
	{ "pedit",	tally_pedit_options },
	{ "vlan",	tally_vlan_options },
	{ "csum",	tally_csum_options },
	{ "tunnel_key",	tally_tunnel_key_options },
	{ "nat",	tally_nat_options },
	{ "connmark",	tally_connmark_options },
	{ "skbmod",	tally_skbmod_options },
	{ "mpls",	tally_mpls_options },
	{ "ctinfo",	tally_ctinfo_options },
	{ "sample",	tally_sample_options },
	{ "police",	tally_police_options },
	{ "bpf",	tally_bpf_options },
	{ "ct",		tally_ct_options },
};

/* One action of a TCA_ROOT_TAB or a filter's action array: its kind, and
 * the options of the kinds the builder types. */
static void tally_tab_action(struct action_attrs *t, const unsigned char *p,
			     size_t len)
{
	const unsigned char *kind = NULL, *options = NULL;
	size_t kind_len = 0, options_len = 0;
	const struct nlattr *nla;
	unsigned int i;

	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);
		size_t plen = nla->nla_len - NLA_HDRLEN;

		switch (nla->nla_type & NLA_TYPE_MASK) {
		case TCA_ACT_KIND:
			kind = p + NLA_HDRLEN;
			kind_len = plen;
			break;
		case TCA_ACT_OPTIONS:
			options = p + NLA_HDRLEN;
			options_len = plen;
			break;
		}
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	if (kind == NULL)
		return;
	for (i = 0; i < ARRAY_SIZE(typed_kinds); i++) {
		if (kind_len == strlen(typed_kinds[i].kind) + 1 &&
		    !memcmp(kind, typed_kinds[i].kind, kind_len)) {
			typed_kinds[i].tally(t, options, options_len);
			return;
		}
	}
}

static void tally_tab(struct action_attrs *t, const unsigned char *p,
		      size_t len)
{
	const struct nlattr *act;

	while ((act = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(act->nla_len);

		tally_tab_action(t, p + NLA_HDRLEN, act->nla_len - NLA_HDRLEN);
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
}

static void tally_action_attrs(struct action_attrs *t, const struct nlmsghdr *nlh)
{
	const unsigned char *p;
	const struct nlattr *nla;
	size_t len;

	if (nlh->nlmsg_len < NLMSG_SPACE(sizeof(struct tcamsg)))
		return;
	p = (const unsigned char *) nlh + NLMSG_SPACE(sizeof(struct tcamsg));
	len = nlh->nlmsg_len - NLMSG_SPACE(sizeof(struct tcamsg));
	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);

		t->attrs++;
		if ((nla->nla_type & NLA_TYPE_MASK) == TCA_ROOT_TAB) {
			t->tabs++;
			tally_tab(t, p + NLA_HDRLEN, nla->nla_len - NLA_HDRLEN);
		}
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
}

/*
 * tc_ctl_action() refuses a request without TCA_ACT_TAB, which is
 * TCA_ROOT_TAB, before it reads anything else, and tc_dump_action() finds
 * the kind to list in it.  An attribute takes the group's hint seven times
 * in eight, and the hint is one of the five TCA_ROOT_* types, so about
 * 0.18 of the attributes are TCA_ROOT_TAB; a random 16-bit type is that one
 * time in 65536.  Over the ninety thousand attributes the bounds are many
 * standard deviations out.
 *
 * tcf_gact_init() refuses a gact action without TCA_ACT_OPTIONS or without
 * a TCA_GACT_PARMS in them, and a TCA_GACT_PROB whose ptype is past
 * PGACT_DETERM or whose fallback verdict is no verdict or a goto chain;
 * the PARMS verdict goes to tcf_action_check_ctrlact(), which refuses a
 * goto chain on an action with no filter.  The builder gives every gact
 * action PARMS the kernel takes, unless the action outgrows its room,
 * naming index 1 to 8 three times in four, so a NLM_F_REPLACE can meet an
 * action an earlier call made, and adds a PROB it takes half the time.
 * Over the thousand or more gact actions the bounds are several standard
 * deviations out.
 *
 * Each typed kind is held to 0.98 of its actions valid: only an action
 * that outgrows its room should fall short, well under one in a hundred,
 * so a builder that breaks a rule for one action in twenty fails.
 */
static void expect_action_attrs(const struct action_attrs *t)
{
	expect_fraction(t->tabs, t->attrs, 0.12, 0.25, "RTM_*ACTION attributes",
			"rtnl: an action request almost never carries a TCA_ROOT_TAB");
	expect_fraction(t->parms, t->gacts, 0.98, 1.0, "gact actions",
			"rtnl: a gact action carries no TCA_GACT_PARMS tcf_gact_init() takes");
	expect_fraction(t->indexed, t->parms, 0.65, 0.85, "gact PARMS",
			"rtnl: a gact action does not name a small index three times in four");
	expect_fraction(t->probs, t->parms, 0.40, 0.60, "gact PROBs",
			"rtnl: a gact action does not carry a TCA_GACT_PROB half the time");
	expect_fraction(t->ife_parms, t->ifes, 0.98, 1.0, "ife actions",
			"rtnl: an ife action carries no options tcf_ife_init() takes");
	expect_fraction(t->ife_encode, t->ife_parms, 0.40, 0.60, "ife actions",
			"rtnl: an ife action is not an encoder half the time");
	expect_fraction(t->ife_addressed, t->ife_encode, 0.65, 0.85, "ife encoders",
			"rtnl: an ife encoder does not carry a type and both MACs three times in four");
	expect_fraction(t->ife_lists, t->ife_parms, 0.40, 0.60, "ife actions",
			"rtnl: an ife action does not carry a metadata list half the time");
	expect_fraction(t->ife_zero, t->ife_lists, 0.30, 0.80, "ife metadata lists",
			"rtnl: an ife metadata list seldom configures a value of 0");
	expect_fraction(t->mirred_parms, t->mirreds, 0.98, 1.0, "mirred actions",
			"rtnl: a mirred action carries no options tcf_mirred_init() takes");
	expect_fraction(t->mirred_lo, t->mirred_parms, 0.84, 0.91, "mirred actions",
			"rtnl: a mirred action does not send to lo seven times in eight");
	expect_fraction(t->mirred_block, t->mirred_parms, 0.09, 0.16, "mirred actions",
			"rtnl: a mirred action does not send to a block one time in eight");
	expect_fraction(t->skbedit_parms, t->skbedits, 0.98, 1.0, "skbedit actions",
			"rtnl: an skbedit action carries no options tcf_skbedit_init() takes");
	expect_fraction(t->skbedit_hash, t->skbedit_parms, 0.05, 0.25, "skbedit actions",
			"rtnl: an skbedit action seldom hashes over a queue range");
	expect_fraction(t->pedit_parms, t->pedits, 0.98, 1.0, "pedit actions",
			"rtnl: a pedit action carries no options tcf_pedit_init() takes");
	expect_fraction(t->pedit_ex, t->pedit_parms, 0.40, 0.60, "pedit actions",
			"rtnl: a pedit action does not carry extended keys half the time");
	expect_fraction(t->vlan_parms, t->vlans, 0.98, 1.0, "vlan actions",
			"rtnl: a vlan action carries no options tcf_vlan_init() takes");
	expect_fraction(t->vlan_tagged, t->vlan_parms, 0.30, 0.50, "vlan actions",
			"rtnl: a vlan action does not push or modify a tag two times in five");
	expect_fraction(t->csum_parms, t->csums, 0.98, 1.0, "csum actions",
			"rtnl: a csum action carries no options tcf_csum_init() takes");
	expect_fraction(t->csum_known, t->csum_parms, 0.80, 0.95, "csum actions",
			"rtnl: a csum action does not update known checksums seven times in eight");
	expect_fraction(t->tunnel_key_parms, t->tunnel_keys, 0.98, 1.0, "tunnel_key actions",
			"rtnl: a tunnel_key action carries no options tunnel_key_init() takes");
	expect_fraction(t->tunnel_key_sets, t->tunnel_key_parms, 0.80, 0.95, "tunnel_key actions",
			"rtnl: a tunnel_key action is not a set seven times in eight");
	expect_fraction(t->tunnel_key_opts, t->tunnel_key_sets, 0.40, 0.60, "tunnel_key actions",
			"rtnl: a tunnel_key set does not carry encap options half the time");
	expect_fraction(t->nat_parms, t->nats, 0.98, 1.0, "nat actions",
			"rtnl: a nat action carries no options tcf_nat_init() takes");
	expect_fraction(t->nat_lo, t->nat_parms, 0.45, 0.65, "nat actions",
			"rtnl: a nat action does not rewrite lo's address half the time");
	expect_fraction(t->connmark_parms, t->connmarks, 0.98, 1.0, "connmark actions",
			"rtnl: a connmark action carries no options tcf_connmark_init() takes");
	expect_fraction(t->connmark_zone0, t->connmark_parms, 0.40, 0.60, "connmark actions",
			"rtnl: a connmark action does not look in the default zone half the time");
	expect_fraction(t->skbmod_parms, t->skbmods, 0.98, 1.0, "skbmod actions",
			"rtnl: a skbmod action carries no options tcf_skbmod_init() takes");
	expect_fraction(t->skbmod_flagged, t->skbmod_parms, 0.15, 0.35, "skbmod actions",
			"rtnl: a skbmod action does not swap MACs or mark ECN one time in four");
	expect_fraction(t->mpls_parms, t->mpls_actions, 0.98, 1.0, "mpls actions",
			"rtnl: an mpls action carries no options tcf_mpls_init() takes");
	expect_fraction(t->mpls_pushes, t->mpls_parms, 0.30, 0.50, "mpls actions",
			"rtnl: an mpls action does not push two times in five");
	expect_fraction(t->ctinfo_parms, t->ctinfos, 0.98, 1.0, "ctinfo actions",
			"rtnl: a ctinfo action carries no options tcf_ctinfo_init() takes");
	expect_fraction(t->ctinfo_dscp, t->ctinfo_parms, 0.40, 0.60, "ctinfo actions",
			"rtnl: a ctinfo action does not restore DSCP half the time");
	expect_fraction(t->sample_parms, t->samples, 0.98, 1.0, "sample actions",
			"rtnl: a sample action carries no options tcf_sample_init() takes");
	expect_fraction(t->sample_trunc, t->sample_parms, 0.40, 0.60, "sample actions",
			"rtnl: a sample action does not truncate half the time");
	expect_fraction(t->police_parms, t->polices, 0.98, 1.0, "police actions",
			"rtnl: a police action carries no options tcf_police_init() takes");
	expect_fraction(t->police_pps, t->police_parms, 0.40, 0.60, "police actions",
			"rtnl: a police action does not police packets per second half the time");
	expect_fraction(t->bpf_parms, t->bpf_actions, 0.98, 1.0, "bpf actions",
			"rtnl: a bpf action carries no options tcf_bpf_init() takes");
	expect_fraction(t->bpf_ebpf, t->bpf_parms, 0.40, 0.60, "bpf actions",
			"rtnl: a bpf action does not run a loaded eBPF program half the time");
	expect_fraction(t->ct_parms, t->cts, 0.98, 1.0, "ct actions",
			"rtnl: a ct action carries no options tcf_ct_init() takes");
	expect_fraction(t->ct_commits, t->ct_parms, 0.35, 0.55, "ct actions",
			"rtnl: a ct action does not commit seven times in sixteen");
}

/* ---------- A filter add's classifier and its actions -------------------- */

enum {
	CLS_MATCHALL, CLS_BASIC, CLS_FW, CLS_ROUTE, CLS_CGROUP, CLS_FLOW,
	CLS_BPF, CLS_U32, CLS_FLOWER, CLS_NR
};

/* The attributes of a classifier's TCA_OPTIONS that hold its actions, the
 * legacy police tcf_exts_validate_ex() takes in their place, its classid
 * and its ematch tree, which every classifier parses alike. */
static const struct {
	const char *kind;
	unsigned short act, police, classid, ematches;
} cls_attrs[CLS_NR] = {
	[CLS_MATCHALL] = { "matchall", TCA_MATCHALL_ACT, 0, TCA_MATCHALL_CLASSID, 0 },
	[CLS_BASIC] = { "basic", TCA_BASIC_ACT, TCA_BASIC_POLICE, TCA_BASIC_CLASSID,
			TCA_BASIC_EMATCHES },
	[CLS_FW] = { "fw", TCA_FW_ACT, TCA_FW_POLICE, TCA_FW_CLASSID, 0 },
	[CLS_ROUTE] = { "route", TCA_ROUTE4_ACT, TCA_ROUTE4_POLICE,
			TCA_ROUTE4_CLASSID, 0 },
	[CLS_CGROUP] = { "cgroup", TCA_CGROUP_ACT, TCA_CGROUP_POLICE, 0,
			 TCA_CGROUP_EMATCHES },
	[CLS_FLOW] = { "flow", TCA_FLOW_ACT, TCA_FLOW_POLICE, 0, TCA_FLOW_EMATCHES },
	[CLS_BPF] = { "bpf", TCA_BPF_ACT, TCA_BPF_POLICE, TCA_BPF_CLASSID, 0 },
	[CLS_U32] = { "u32", TCA_U32_ACT, TCA_U32_POLICE, TCA_U32_CLASSID, 0 },
	[CLS_FLOWER] = { "flower", TCA_FLOWER_ACT, 0, TCA_FLOWER_CLASSID, 0 },
};

struct tfilter_shape {
	unsigned int adds;
	unsigned int typed;		/* a KIND above, OPTIONS its change() takes */
	unsigned int named[CLS_NR];	/* a KIND above with OPTIONS, by kind */
	unsigned int kind[CLS_NR];	/* ... which its change() takes */
	unsigned int acts[CLS_NR];	/* ... holding an action array */
	unsigned int police[CLS_NR];	/* ... or police in its place */
	unsigned int classid[CLS_NR];	/* ... and a classid */
	unsigned int ematches[CLS_NR];	/* ... and an ematch tree */
	unsigned int em_matches;	/* the matches of those trees */
	unsigned int em_kind[TCF_EM_MAX + 1];	/* ... by kind */
	unsigned int mall_flagged;	/* matchall's carrying TCA_MATCHALL_FLAGS */
	unsigned int fw_mask, fw_indev;	/* fw's carrying TCA_FW_MASK, _INDEV */
	unsigned int route_to, route_from, route_iif;	/* route's ... */
	unsigned int flow_hash, flow_perturb, flow_baseclass;	/* flow's ... */
	unsigned int flow_low;		/* ... keying on SRC to PROTO_SRC */
	unsigned int bpf_ebpf, bpf_direct;	/* bpf's on a pooled program, ... */
	unsigned int u32_tables;	/* u32's making a hash table */
	unsigned int flower_l4;		/* flower's matching an IP protocol */
	unsigned int flower_ct, flower_enc;	/* ... conntrack, tunnel keys */
	unsigned int flower_flags, flower_hash;	/* ... KEY_FLAGS, KEY_HASH */
	unsigned int flower_mpls, flower_pppoe, flower_cfm;	/* ... frames */
	unsigned int flower_range;	/* ... matching a port range */
	unsigned int flower_qinq, flower_lse;	/* ... CVLAN, a label stack */
	unsigned int flower_enc_opts;	/* ... tunnel options */
	unsigned int flower_proto[256];	/* ... by IP protocol */
};

/* tc_flags_valid(): known bits only, and not both skip bits. */
static bool tc_flags_take(__u32 flags)
{
	if (flags & ~(TCA_CLS_FLAGS_SKIP_HW | TCA_CLS_FLAGS_SKIP_SW |
		      TCA_CLS_FLAGS_VERBOSE))
		return false;
	flags &= TCA_CLS_FLAGS_SKIP_HW | TCA_CLS_FLAGS_SKIP_SW;
	return flags != (TCA_CLS_FLAGS_SKIP_HW | TCA_CLS_FLAGS_SKIP_SW);
}

/* An action array as tcf_action_init() walks it: entries typed 1, 2, ...
 * from the first, each led by a TCA_ACT_KIND string, and no more than
 * TCA_ACT_MAX_PRIO. */
static bool action_array(const unsigned char *p, size_t len)
{
	const struct nlattr *act;
	unsigned int n = 0;

	while ((act = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(act->nla_len);
		const struct nlattr *kind = fit_attr(p + NLA_HDRLEN,
						     act->nla_len - NLA_HDRLEN);

		if ((act->nla_type & NLA_TYPE_MASK) != ++n ||
		    n > TCA_ACT_MAX_PRIO || kind == NULL ||
		    (kind->nla_type & NLA_TYPE_MASK) != TCA_ACT_KIND ||
		    kind->nla_len <= NLA_HDRLEN + 1)
			return false;
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	return n != 0;
}

/* A meta side meta_is_supported() takes: a VALUE, or an id with a
 * collector, which for an int is any but the unimplemented SK_ROUTE_CAPS
 * and for a var a device or bound-interface name. */
static bool meta_side_ok(__u16 kind)
{
	unsigned int id = TCF_META_ID(kind);

	if (id > TCF_META_ID_MAX)
		return false;
	if (TCF_META_TYPE(kind) == TCF_META_TYPE_INT)
		return id != __TCF_META_ID_SK_ROUTE_CAPS;
	return id == TCF_META_ID_VALUE || id == TCF_META_ID_DEV ||
	       id == TCF_META_ID_SK_BOUND_IF;
}

/* An ipt match's data, as em_ipt_change() and the xt match's checks take
 * it: a hook, a match name, its data and an IPv4 or IPv6 nfproto, all
 * required; "policy" at revision 0 on PRE_ROUTING alone, an incoming
 * policy (outgoing is refused there) of 4 elements at most; "addrtype"
 * at revision 1, limited to one interface direction, not the output one
 * on PRE_ROUTING or LOCAL_IN nor the input one on POST_ROUTING or
 * LOCAL_OUT, and for IPv6 no BLACKHOLE, BROADCAST or type from PROHIBIT
 * up; and the data the match's size, as xt_check_match() wants. */
static bool ipt_data_ok(const unsigned char *p, size_t len)
{
	struct xt_addrtype_info_v1 at;
	struct xt_policy_info pol;
	const unsigned char *name = NULL, *data = NULL;
	size_t name_len = 0, data_len = 0;
	const struct nlattr *nla;
	__u32 hook = NF_INET_NUMHOOKS;
	__u8 rev = 0, nfproto = 0;
	bool have_proto = false;

	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);
		size_t plen = nla->nla_len - NLA_HDRLEN;

		switch (nla->nla_type & NLA_TYPE_MASK) {
		case TCA_EM_IPT_HOOK:
			if (plen < sizeof(hook))
				return false;
			memcpy(&hook, p + NLA_HDRLEN, sizeof(hook));
			break;
		case TCA_EM_IPT_MATCH_NAME:
			name = p + NLA_HDRLEN;
			name_len = plen;
			break;
		case TCA_EM_IPT_MATCH_REVISION:
			if (plen < 1)
				return false;
			rev = p[NLA_HDRLEN];
			break;
		case TCA_EM_IPT_NFPROTO:
			if (plen < 1)
				return false;
			nfproto = p[NLA_HDRLEN];
			have_proto = true;
			break;
		case TCA_EM_IPT_MATCH_DATA:
			data = p + NLA_HDRLEN;
			data_len = plen;
			break;
		}
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	if (name == NULL || data == NULL || !have_proto ||
	    hook >= NF_INET_NUMHOOKS ||
	    (nfproto != NFPROTO_IPV4 && nfproto != NFPROTO_IPV6))
		return false;
	if (name_len == sizeof("policy") && !memcmp(name, "policy", name_len)) {
		if (rev != 0 || hook != NF_INET_PRE_ROUTING ||
		    XT_ALIGN(data_len) != XT_ALIGN(sizeof(pol)))
			return false;
		memcpy(&pol, data, sizeof(pol));
		return (pol.flags & XT_POLICY_MATCH_IN) &&
		       !(pol.flags & XT_POLICY_MATCH_OUT) &&
		       pol.len <= XT_POLICY_MAX_ELEM;
	}
	if (name_len != sizeof("addrtype") || memcmp(name, "addrtype", name_len) ||
	    rev != 1 || XT_ALIGN(data_len) != XT_ALIGN(sizeof(at)))
		return false;
	memcpy(&at, data, sizeof(at));
	if ((at.flags & XT_ADDRTYPE_LIMIT_IFACE_IN) &&
	    (at.flags & XT_ADDRTYPE_LIMIT_IFACE_OUT))
		return false;
	if ((hook == NF_INET_PRE_ROUTING || hook == NF_INET_LOCAL_IN) &&
	    (at.flags & XT_ADDRTYPE_LIMIT_IFACE_OUT))
		return false;
	if ((hook == NF_INET_POST_ROUTING || hook == NF_INET_LOCAL_OUT) &&
	    (at.flags & XT_ADDRTYPE_LIMIT_IFACE_IN))
		return false;
	return nfproto != NFPROTO_IPV6 ||
	       (!((at.source | at.dest) &
		  (XT_ADDRTYPE_BLACKHOLE | XT_ADDRTYPE_BROADCAST)) &&
		(at.source | at.dest) < XT_ADDRTYPE_PROHIBIT);
}

/* A meta match's data, as em_meta_change() takes it: a TCA_EM_META_HDR
 * whose sides share a type and each pass meta_side_ok(), and values
 * meta_change_data() takes, not empty, and for an int a u32 or wider. */
static bool meta_data_ok(const unsigned char *p, size_t len)
{
	const struct nlattr *nla;
	struct tcf_meta_hdr hdr;
	bool have_hdr = false, have_val[2] = { false, false };
	size_t vlen[2] = { 0, 0 };
	unsigned int i;

	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);
		size_t plen = nla->nla_len - NLA_HDRLEN;
		unsigned short type = nla->nla_type & NLA_TYPE_MASK;

		if (type == TCA_EM_META_HDR) {
			if (plen < sizeof(hdr))
				return false;
			memcpy(&hdr, p + NLA_HDRLEN, sizeof(hdr));
			have_hdr = true;
		} else if (type == TCA_EM_META_LVALUE ||
			   type == TCA_EM_META_RVALUE) {
			i = type == TCA_EM_META_RVALUE;
			have_val[i] = true;
			vlen[i] = plen;
		}
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	if (!have_hdr ||
	    TCF_META_TYPE(hdr.left.kind) != TCF_META_TYPE(hdr.right.kind) ||
	    TCF_META_TYPE(hdr.left.kind) > TCF_META_TYPE_MAX ||
	    !meta_side_ok(hdr.left.kind) || !meta_side_ok(hdr.right.kind))
		return false;
	for (i = 0; i < 2; i++)
		if (have_val[i] &&
		    (vlen[i] == 0 ||
		     (TCF_META_TYPE(hdr.left.kind) == TCF_META_TYPE_INT &&
		      vlen[i] != sizeof(__u32) &&
		      vlen[i] < sizeof(unsigned long))))
			return false;
	return true;
}

/* One match's data, as tcf_em_validate() and its kind's change() take
 * it: a container's reference to a later match, a cmp or u32 key at its
 * ops' datalen, an nbyte needle as long as its header says, a text
 * search for kmp or bm whose pattern fits and whose start does not come
 * after its end, a whole number of canid rules, 500 at most, a meta
 * comparison meta_data_ok() takes, an xt_set_info exactly, for ipset,
 * and an xt match ipt_data_ok() takes. */
static bool ematch_data_ok(__u16 kind, const unsigned char *data,
			   size_t dlen, unsigned int idx, unsigned int nmatches)
{
	struct tcf_em_nbyte nbyte;
	struct tcf_em_text text;
	__u32 ref;

	switch (kind) {
	case TCF_EM_CONTAINER:
		if (dlen < sizeof(ref))
			return false;
		memcpy(&ref, data, sizeof(ref));
		return ref > idx && ref < nmatches;
	case TCF_EM_CMP:
		return dlen >= sizeof(struct tcf_em_cmp);
	case TCF_EM_U32:
		return dlen >= sizeof(struct tc_u32_key);
	case TCF_EM_NBYTE:
		if (dlen < sizeof(nbyte))
			return false;
		memcpy(&nbyte, data, sizeof(nbyte));
		return dlen >= sizeof(nbyte) + nbyte.len;
	case TCF_EM_TEXT:
		if (dlen < sizeof(text))
			return false;
		memcpy(&text, data, sizeof(text));
		return dlen >= sizeof(text) + text.pattern_len &&
		       memchr(text.algo, '\0', sizeof(text.algo)) != NULL &&
		       (!strcmp(text.algo, "kmp") || !strcmp(text.algo, "bm")) &&
		       text.from_layer <= text.to_layer &&
		       (text.from_layer != text.to_layer ||
			text.from_offset <= text.to_offset);
	case TCF_EM_CANID:
		return dlen != 0 && dlen % sizeof(struct can_filter) == 0 &&
		       dlen <= 500 * sizeof(struct can_filter);
	case TCF_EM_META:
		return meta_data_ok(data, dlen);
	case TCF_EM_IPSET:
		return dlen == 4;	/* struct xt_set_info */
	case TCF_EM_IPT:
		return ipt_data_ok(data, dlen);
	}
	return false;
}

/* An ematch tree, as tcf_em_tree_validate() takes it: a header and a
 * list whose matches are typed 1 to the header's nmatches in order, each
 * a tcf_ematch_hdr with a valid relation, SIMPLE on a container alone,
 * then its kind's data.  kinds counts the matches by kind. */
static bool ematch_tree_ok(const unsigned char *p, size_t len,
			   unsigned int *kinds)
{
	const unsigned char *list = NULL;
	size_t list_len = 0;
	const struct nlattr *nla;
	struct tcf_ematch_tree_hdr thdr;
	struct tcf_ematch_hdr ehdr;
	bool hdr = false;
	unsigned int idx = 0;

	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);
		size_t plen = nla->nla_len - NLA_HDRLEN;

		switch (nla->nla_type & NLA_TYPE_MASK) {
		case TCA_EMATCH_TREE_HDR:
			if (plen < sizeof(thdr))
				return false;
			memcpy(&thdr, p + NLA_HDRLEN, sizeof(thdr));
			hdr = true;
			break;
		case TCA_EMATCH_TREE_LIST:
			list = p + NLA_HDRLEN;
			list_len = plen;
			break;
		}
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	if (!hdr || list == NULL)
		return false;
	while ((nla = fit_attr(list, list_len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);
		size_t plen = nla->nla_len - NLA_HDRLEN;

		if (nla->nla_type != idx + 1 || idx >= thdr.nmatches ||
		    plen < sizeof(ehdr))
			return false;
		memcpy(&ehdr, list + NLA_HDRLEN, sizeof(ehdr));
		if (!TCF_EM_REL_VALID(ehdr.flags) ||
		    ((ehdr.flags & TCF_EM_SIMPLE) &&
		     ehdr.kind != TCF_EM_CONTAINER) ||
		    !ematch_data_ok(ehdr.kind,
				    list + NLA_HDRLEN + sizeof(ehdr),
				    plen - sizeof(ehdr), idx, thdr.nmatches))
			return false;
		kinds[ehdr.kind]++;
		idx++;
		if (total >= list_len)
			break;
		list += total;
		list_len -= total;
	}
	return idx == thdr.nmatches;
}

/* "Either IPv4 or IPv6", "either MPLS unicast or multicast" and "a VLAN
 * tag, 802.1Q or 802.1AD" in flower_keys[]'s eth column. */
#define FLOWER_ETH_IP	1
#define FLOWER_ETH_MPLS	2
#define FLOWER_ETH_VLAN	3

/* What a flower filter matches beside its protocol keys, for the tally. */
enum {
	FLOWER_CT = 1 << 0,	/* a conntrack key */
	FLOWER_ENC = 1 << 1,	/* a tunnel key */
	FLOWER_FLAGS = 1 << 2,	/* KEY_FLAGS */
	FLOWER_HASH = 1 << 3,	/* KEY_HASH */
	FLOWER_MPLS = 1 << 4,	/* an MPLS frame */
	FLOWER_PPPOE = 1 << 5,	/* a PPPoE session frame */
	FLOWER_CFM = 1 << 6,	/* a CFM frame */
	FLOWER_RANGE = 1 << 7,	/* a port range */
	FLOWER_QINQ = 1 << 8,	/* a VLAN tag inside a VLAN tag */
	FLOWER_LSE = 1 << 9,	/* an MPLS label stack */
	FLOWER_ENC_OPTS = 1 << 10,	/* tunnel options */
};

/* The flower keys the builder sends: each one's policy width, the
 * ETH_TYPE and IP_PROTO it belongs under (0: any), which fl_set_key()
 * selects it by (the addresses only by family, but a key of the other
 * family would be the builder's mistake), and the FLOWER_* match it
 * makes beside the protocol keys. */
static const struct {
	unsigned short type;
	unsigned char width;
	__u16 eth;
	__u8 proto;
	unsigned short extra;
} flower_keys[] = {
	{ TCA_FLOWER_KEY_ETH_DST, 6, 0, 0 },
	{ TCA_FLOWER_KEY_ETH_DST_MASK, 6, 0, 0 },
	{ TCA_FLOWER_KEY_ETH_SRC, 6, 0, 0 },
	{ TCA_FLOWER_KEY_ETH_SRC_MASK, 6, 0, 0 },
	{ TCA_FLOWER_KEY_ETH_TYPE, 2, 0, 0 },
	{ TCA_FLOWER_KEY_IP_PROTO, 1, FLOWER_ETH_IP, 0 },
	{ TCA_FLOWER_KEY_IP_TOS, 1, FLOWER_ETH_IP, 0 },
	{ TCA_FLOWER_KEY_IP_TOS_MASK, 1, FLOWER_ETH_IP, 0 },
	{ TCA_FLOWER_KEY_IP_TTL, 1, FLOWER_ETH_IP, 0 },
	{ TCA_FLOWER_KEY_IP_TTL_MASK, 1, FLOWER_ETH_IP, 0 },
	{ TCA_FLOWER_KEY_IPV4_SRC, 4, ETH_P_IP, 0 },
	{ TCA_FLOWER_KEY_IPV4_SRC_MASK, 4, ETH_P_IP, 0 },
	{ TCA_FLOWER_KEY_IPV4_DST, 4, ETH_P_IP, 0 },
	{ TCA_FLOWER_KEY_IPV4_DST_MASK, 4, ETH_P_IP, 0 },
	{ TCA_FLOWER_KEY_IPV6_SRC, 16, ETH_P_IPV6, 0 },
	{ TCA_FLOWER_KEY_IPV6_SRC_MASK, 16, ETH_P_IPV6, 0 },
	{ TCA_FLOWER_KEY_IPV6_DST, 16, ETH_P_IPV6, 0 },
	{ TCA_FLOWER_KEY_IPV6_DST_MASK, 16, ETH_P_IPV6, 0 },
	{ TCA_FLOWER_KEY_TCP_SRC, 2, FLOWER_ETH_IP, IPPROTO_TCP },
	{ TCA_FLOWER_KEY_TCP_SRC_MASK, 2, FLOWER_ETH_IP, IPPROTO_TCP },
	{ TCA_FLOWER_KEY_TCP_DST, 2, FLOWER_ETH_IP, IPPROTO_TCP },
	{ TCA_FLOWER_KEY_TCP_DST_MASK, 2, FLOWER_ETH_IP, IPPROTO_TCP },
	{ TCA_FLOWER_KEY_TCP_FLAGS, 2, FLOWER_ETH_IP, IPPROTO_TCP },
	{ TCA_FLOWER_KEY_TCP_FLAGS_MASK, 2, FLOWER_ETH_IP, IPPROTO_TCP },
	{ TCA_FLOWER_KEY_UDP_SRC, 2, FLOWER_ETH_IP, IPPROTO_UDP },
	{ TCA_FLOWER_KEY_UDP_SRC_MASK, 2, FLOWER_ETH_IP, IPPROTO_UDP },
	{ TCA_FLOWER_KEY_UDP_DST, 2, FLOWER_ETH_IP, IPPROTO_UDP },
	{ TCA_FLOWER_KEY_UDP_DST_MASK, 2, FLOWER_ETH_IP, IPPROTO_UDP },
	{ TCA_FLOWER_KEY_SCTP_SRC, 2, FLOWER_ETH_IP, IPPROTO_SCTP },
	{ TCA_FLOWER_KEY_SCTP_SRC_MASK, 2, FLOWER_ETH_IP, IPPROTO_SCTP },
	{ TCA_FLOWER_KEY_SCTP_DST, 2, FLOWER_ETH_IP, IPPROTO_SCTP },
	{ TCA_FLOWER_KEY_SCTP_DST_MASK, 2, FLOWER_ETH_IP, IPPROTO_SCTP },
	{ TCA_FLOWER_KEY_ICMPV4_TYPE, 1, ETH_P_IP, IPPROTO_ICMP },
	{ TCA_FLOWER_KEY_ICMPV4_TYPE_MASK, 1, ETH_P_IP, IPPROTO_ICMP },
	{ TCA_FLOWER_KEY_ICMPV4_CODE, 1, ETH_P_IP, IPPROTO_ICMP },
	{ TCA_FLOWER_KEY_ICMPV4_CODE_MASK, 1, ETH_P_IP, IPPROTO_ICMP },
	{ TCA_FLOWER_KEY_ICMPV6_TYPE, 1, ETH_P_IPV6, IPPROTO_ICMPV6 },
	{ TCA_FLOWER_KEY_ICMPV6_TYPE_MASK, 1, ETH_P_IPV6, IPPROTO_ICMPV6 },
	{ TCA_FLOWER_KEY_ICMPV6_CODE, 1, ETH_P_IPV6, IPPROTO_ICMPV6 },
	{ TCA_FLOWER_KEY_ICMPV6_CODE_MASK, 1, ETH_P_IPV6, IPPROTO_ICMPV6 },
	{ TCA_FLOWER_KEY_VLAN_ID, 2, FLOWER_ETH_VLAN, 0 },
	{ TCA_FLOWER_KEY_VLAN_PRIO, 1, FLOWER_ETH_VLAN, 0 },
	{ TCA_FLOWER_KEY_VLAN_ETH_TYPE, 2, FLOWER_ETH_VLAN, 0 },
	/* under a VLAN_ETH_TYPE that names a tag, which flower_keys_ok()
	 * checks */
	{ TCA_FLOWER_KEY_CVLAN_ID, 2, FLOWER_ETH_VLAN, 0, FLOWER_QINQ },
	{ TCA_FLOWER_KEY_CVLAN_PRIO, 1, FLOWER_ETH_VLAN, 0, FLOWER_QINQ },
	{ TCA_FLOWER_KEY_CVLAN_ETH_TYPE, 2, FLOWER_ETH_VLAN, 0, FLOWER_QINQ },
	{ TCA_FLOWER_KEY_ARP_SIP, 4, ETH_P_ARP, 0 },
	{ TCA_FLOWER_KEY_ARP_SIP_MASK, 4, ETH_P_ARP, 0 },
	{ TCA_FLOWER_KEY_ARP_TIP, 4, ETH_P_ARP, 0 },
	{ TCA_FLOWER_KEY_ARP_TIP_MASK, 4, ETH_P_ARP, 0 },
	{ TCA_FLOWER_KEY_ARP_OP, 1, ETH_P_ARP, 0 },
	{ TCA_FLOWER_KEY_ARP_OP_MASK, 1, ETH_P_ARP, 0 },
	{ TCA_FLOWER_KEY_ARP_SHA, 6, ETH_P_ARP, 0 },
	{ TCA_FLOWER_KEY_ARP_SHA_MASK, 6, ETH_P_ARP, 0 },
	{ TCA_FLOWER_KEY_ARP_THA, 6, ETH_P_ARP, 0 },
	{ TCA_FLOWER_KEY_ARP_THA_MASK, 6, ETH_P_ARP, 0 },
	{ TCA_FLOWER_KEY_CT_STATE, 2, 0, 0, FLOWER_CT },
	{ TCA_FLOWER_KEY_CT_STATE_MASK, 2, 0, 0, FLOWER_CT },
	{ TCA_FLOWER_KEY_CT_ZONE, 2, 0, 0, FLOWER_CT },
	{ TCA_FLOWER_KEY_CT_ZONE_MASK, 2, 0, 0, FLOWER_CT },
	{ TCA_FLOWER_KEY_CT_MARK, 4, 0, 0, FLOWER_CT },
	{ TCA_FLOWER_KEY_CT_MARK_MASK, 4, 0, 0, FLOWER_CT },
	{ TCA_FLOWER_KEY_CT_LABELS, 16, 0, 0, FLOWER_CT },
	{ TCA_FLOWER_KEY_CT_LABELS_MASK, 16, 0, 0, FLOWER_CT },
	{ TCA_FLOWER_KEY_ENC_KEY_ID, 4, 0, 0, FLOWER_ENC },
	{ TCA_FLOWER_KEY_ENC_IPV4_SRC, 4, 0, 0, FLOWER_ENC },
	{ TCA_FLOWER_KEY_ENC_IPV4_SRC_MASK, 4, 0, 0, FLOWER_ENC },
	{ TCA_FLOWER_KEY_ENC_IPV4_DST, 4, 0, 0, FLOWER_ENC },
	{ TCA_FLOWER_KEY_ENC_IPV4_DST_MASK, 4, 0, 0, FLOWER_ENC },
	{ TCA_FLOWER_KEY_ENC_IPV6_SRC, 16, 0, 0, FLOWER_ENC },
	{ TCA_FLOWER_KEY_ENC_IPV6_SRC_MASK, 16, 0, 0, FLOWER_ENC },
	{ TCA_FLOWER_KEY_ENC_IPV6_DST, 16, 0, 0, FLOWER_ENC },
	{ TCA_FLOWER_KEY_ENC_IPV6_DST_MASK, 16, 0, 0, FLOWER_ENC },
	{ TCA_FLOWER_KEY_ENC_UDP_SRC_PORT, 2, 0, 0, FLOWER_ENC },
	{ TCA_FLOWER_KEY_ENC_UDP_SRC_PORT_MASK, 2, 0, 0, FLOWER_ENC },
	{ TCA_FLOWER_KEY_ENC_UDP_DST_PORT, 2, 0, 0, FLOWER_ENC },
	{ TCA_FLOWER_KEY_ENC_UDP_DST_PORT_MASK, 2, 0, 0, FLOWER_ENC },
	{ TCA_FLOWER_KEY_ENC_IP_TOS, 1, 0, 0, FLOWER_ENC },
	{ TCA_FLOWER_KEY_ENC_IP_TOS_MASK, 1, 0, 0, FLOWER_ENC },
	{ TCA_FLOWER_KEY_ENC_IP_TTL, 1, 0, 0, FLOWER_ENC },
	{ TCA_FLOWER_KEY_ENC_IP_TTL_MASK, 1, 0, 0, FLOWER_ENC },
	{ TCA_FLOWER_KEY_ENC_FLAGS, 4, 0, 0, FLOWER_ENC },
	{ TCA_FLOWER_KEY_ENC_FLAGS_MASK, 4, 0, 0, FLOWER_ENC },
	{ TCA_FLOWER_KEY_FLAGS, 4, 0, 0, FLOWER_FLAGS },
	{ TCA_FLOWER_KEY_FLAGS_MASK, 4, 0, 0, FLOWER_FLAGS },
	{ TCA_FLOWER_KEY_HASH, 4, 0, 0, FLOWER_HASH },
	{ TCA_FLOWER_KEY_HASH_MASK, 4, 0, 0, FLOWER_HASH },
	{ TCA_FLOWER_KEY_MPLS_TTL, 1, FLOWER_ETH_MPLS, 0, 0 },
	{ TCA_FLOWER_KEY_MPLS_BOS, 1, FLOWER_ETH_MPLS, 0, 0 },
	{ TCA_FLOWER_KEY_MPLS_TC, 1, FLOWER_ETH_MPLS, 0, 0 },
	{ TCA_FLOWER_KEY_MPLS_LABEL, 4, FLOWER_ETH_MPLS, 0, 0 },
	{ TCA_FLOWER_KEY_PPPOE_SID, 2, ETH_P_PPP_SES, 0, 0 },
	{ TCA_FLOWER_KEY_PPP_PROTO, 2, ETH_P_PPP_SES, 0, 0 },
	{ TCA_FLOWER_KEY_L2TPV3_SID, 4, FLOWER_ETH_IP, IPPROTO_L2TP, 0 },
	/* ESP or AH, which flower_keys_ok() checks */
	{ TCA_FLOWER_KEY_SPI, 4, FLOWER_ETH_IP, 0, 0 },
	{ TCA_FLOWER_KEY_SPI_MASK, 4, FLOWER_ETH_IP, 0, 0 },
	/* TCP, UDP or SCTP, which flower_keys_ok() checks */
	{ TCA_FLOWER_KEY_PORT_SRC_MIN, 2, FLOWER_ETH_IP, 0, FLOWER_RANGE },
	{ TCA_FLOWER_KEY_PORT_SRC_MAX, 2, FLOWER_ETH_IP, 0, FLOWER_RANGE },
	{ TCA_FLOWER_KEY_PORT_DST_MIN, 2, FLOWER_ETH_IP, 0, FLOWER_RANGE },
	{ TCA_FLOWER_KEY_PORT_DST_MAX, 2, FLOWER_ETH_IP, 0, FLOWER_RANGE },
};

/* The IP protocols the builder draws evenly, ICMP by its family. */
static const __u8 flower_protos[][2] = {
	{ IPPROTO_TCP, 0 }, { IPPROTO_UDP, 0 }, { IPPROTO_SCTP, 0 },
	{ IPPROTO_ICMP, IPPROTO_ICMPV6 }, { IPPROTO_L2TP, 0 },
	{ IPPROTO_ESP, 0 }, { IPPROTO_AH, 0 },
};

/* The port-range keys, as fl_set_key_port_range() pairs them. */
static const unsigned short flower_ranges[2][2] = {
	{ TCA_FLOWER_KEY_PORT_SRC_MIN, TCA_FLOWER_KEY_PORT_SRC_MAX },
	{ TCA_FLOWER_KEY_PORT_DST_MIN, TCA_FLOWER_KEY_PORT_DST_MAX },
};

/* A key whose eth column says @want belongs under ETH_TYPE @eth. */
static bool flower_eth_takes(__u16 want, __u16 eth)
{
	if (want == FLOWER_ETH_IP)
		return eth == ETH_P_IP || eth == ETH_P_IPV6;
	if (want == FLOWER_ETH_MPLS)
		return eth == ETH_P_MPLS_UC || eth == ETH_P_MPLS_MC;
	if (want == FLOWER_ETH_VLAN)
		return eth == ETH_P_8021Q || eth == ETH_P_8021AD;
	return want == 0 || want == eth;
}

/* One label stack entry, as fl_set_key_mpls_lse() parses it strictly:
 * an NLA_F_NESTED attribute whose depth, required, is 1 to
 * FLOW_DIS_MPLS_MAX (7), beside a TTL and the ranges fl_set_key_mpls()
 * holds the single-label keys to. */
static bool flower_lse_ok(const struct nlattr *lse)
{
	const unsigned char *p = (const unsigned char *) lse + NLA_HDRLEN;
	size_t len = lse->nla_len - NLA_HDRLEN;
	const struct nlattr *nla;
	bool depth = false;
	__u32 label;

	if (!(lse->nla_type & NLA_F_NESTED))
		return false;
	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);
		size_t plen = nla->nla_len - NLA_HDRLEN;
		__u8 v = plen != 0 ? p[NLA_HDRLEN] : 0;

		switch (nla->nla_type) {
		case TCA_FLOWER_KEY_MPLS_OPT_LSE_DEPTH:
			if (plen != 1 || v < 1 || v > 7)
				return false;
			depth = true;
			break;
		case TCA_FLOWER_KEY_MPLS_OPT_LSE_TTL:
			if (plen != 1)
				return false;
			break;
		case TCA_FLOWER_KEY_MPLS_OPT_LSE_BOS:
			if (plen != 1 || v > 1)
				return false;
			break;
		case TCA_FLOWER_KEY_MPLS_OPT_LSE_TC:
			if (plen != 1 || v > 7)
				return false;
			break;
		case TCA_FLOWER_KEY_MPLS_OPT_LSE_LABEL:
			if (plen != sizeof(label))
				return false;
			memcpy(&label, p + NLA_HDRLEN, sizeof(label));
			if (label > 0xfffff)
				return false;
			break;
		default:
			return false;
		}
		if (total >= len) {
			len = 0;
			break;
		}
		p += total;
		len -= total;
	}
	return depth && len == 0;
}

/* The exact widths of a tunnel option's fields, by option kind and field
 * type; 0xff is geneve's DATA, 4 to 124 bytes in fours. */
static const unsigned char enc_opt_widths[TCA_FLOWER_KEY_ENC_OPTS_MAX + 1][5] = {
	[TCA_FLOWER_KEY_ENC_OPTS_GENEVE] = {
		[TCA_FLOWER_KEY_ENC_OPT_GENEVE_CLASS] = 2,
		[TCA_FLOWER_KEY_ENC_OPT_GENEVE_TYPE] = 1,
		[TCA_FLOWER_KEY_ENC_OPT_GENEVE_DATA] = 0xff,
	},
	[TCA_FLOWER_KEY_ENC_OPTS_VXLAN] = {
		[TCA_FLOWER_KEY_ENC_OPT_VXLAN_GBP] = 4,
	},
	[TCA_FLOWER_KEY_ENC_OPTS_ERSPAN] = {
		[TCA_FLOWER_KEY_ENC_OPT_ERSPAN_VER] = 1,
		[TCA_FLOWER_KEY_ENC_OPT_ERSPAN_INDEX] = 4,
		[TCA_FLOWER_KEY_ENC_OPT_ERSPAN_DIR] = 1,
		[TCA_FLOWER_KEY_ENC_OPT_ERSPAN_HWID] = 1,
	},
	[TCA_FLOWER_KEY_ENC_OPTS_GTP] = {
		[TCA_FLOWER_KEY_ENC_OPT_GTP_PDU_TYPE] = 1,
		[TCA_FLOWER_KEY_ENC_OPT_GTP_QFI] = 1,
	},
	[TCA_FLOWER_KEY_ENC_OPTS_PFCP] = {
		[TCA_FLOWER_KEY_ENC_OPT_PFCP_TYPE] = 1,
		[TCA_FLOWER_KEY_ENC_OPT_PFCP_SEID] = 8,
	},
};

/* One tunnel option of @kind, key or mask, as fl_set_<kind>_opt() parses
 * it (geneve's nest liberally and the rest strictly; the model holds all
 * to exact widths and known fields).  A key carries every field its kind
 * wants; geneve's DATA is 4 to 124 bytes in fours, and a mask's as long
 * as its key's (*data); erspan's version is 1 or 2, a mask's (1 when it
 * leaves it out) its key's (*ver). */
static bool enc_opt_ok(const struct nlattr *e, unsigned int kind, bool mask,
		       size_t *data, __u8 *ver)
{
	const unsigned char *p = (const unsigned char *) e + NLA_HDRLEN;
	size_t len = e->nla_len - NLA_HDRLEN, dlen = 0;
	const struct nlattr *nla;
	unsigned int seen = 0;
	__u8 version = 1;

	if (kind != TCA_FLOWER_KEY_ENC_OPTS_GENEVE &&
	    !(e->nla_type & NLA_F_NESTED))
		return false;
	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);
		size_t plen = nla->nla_len - NLA_HDRLEN;
		unsigned int type = nla->nla_type;
		unsigned char want = type < 5 ? enc_opt_widths[kind][type] : 0;

		if (want == 0 ||
		    (want == 0xff ? plen < 4 || plen > 124 || plen % 4 :
				    plen != want))
			return false;
		if (want == 0xff)
			dlen = plen;
		if (kind == TCA_FLOWER_KEY_ENC_OPTS_ERSPAN &&
		    type == TCA_FLOWER_KEY_ENC_OPT_ERSPAN_VER)
			version = p[NLA_HDRLEN];
		seen |= 1U << type;
		if (total >= len) {
			len = 0;
			break;
		}
		p += total;
		len -= total;
	}
	if (len != 0)
		return false;
	switch (kind) {
	case TCA_FLOWER_KEY_ENC_OPTS_GENEVE:
		if (!mask) {
			*data = dlen;
			return seen == (1U << TCA_FLOWER_KEY_ENC_OPT_GENEVE_CLASS |
					1U << TCA_FLOWER_KEY_ENC_OPT_GENEVE_TYPE |
					1U << TCA_FLOWER_KEY_ENC_OPT_GENEVE_DATA);
		}
		return dlen == 0 || dlen == *data;
	case TCA_FLOWER_KEY_ENC_OPTS_VXLAN:
		return mask || seen;
	case TCA_FLOWER_KEY_ENC_OPTS_ERSPAN:
		if (mask)
			return version == *ver;
		*ver = version;
		if (!(seen & 1U << TCA_FLOWER_KEY_ENC_OPT_ERSPAN_VER))
			return false;
		if (version == 1)
			return seen & 1U << TCA_FLOWER_KEY_ENC_OPT_ERSPAN_INDEX;
		return version == 2 &&
		       (seen & 1U << TCA_FLOWER_KEY_ENC_OPT_ERSPAN_DIR) &&
		       (seen & 1U << TCA_FLOWER_KEY_ENC_OPT_ERSPAN_HWID);
	case TCA_FLOWER_KEY_ENC_OPTS_GTP:
		return mask ||
		       seen == (1U << TCA_FLOWER_KEY_ENC_OPT_GTP_PDU_TYPE |
				1U << TCA_FLOWER_KEY_ENC_OPT_GTP_QFI);
	}
	return mask || (seen & 1U << TCA_FLOWER_KEY_ENC_OPT_PFCP_TYPE);
}

/* fl_set_enc_opt(): a list of geneve options or one option of another
 * kind, geneve's adding up to 255 bytes at most, each enc_opt_ok(),
 * kinds from 2 on flagged NLA_F_NESTED (enc_opts_policy's strict start),
 * and a mask list, which must not be empty, walked beside it entry for
 * entry, each of its key's kind. */
static bool flower_enc_opts_ok(const struct nlattr *keys,
			       const struct nlattr *masks)
{
	const unsigned char *kp = (const unsigned char *) keys + NLA_HDRLEN;
	const unsigned char *mp = NULL;
	size_t klen = keys->nla_len - NLA_HDRLEN, mlen = 0, data = 0, mtotal;
	unsigned int kind = 0, n = 0, total_len = 0;
	const struct nlattr *k, *m;
	__u8 ver = 1;

	if (masks != NULL) {
		mp = (const unsigned char *) masks + NLA_HDRLEN;
		mlen = masks->nla_len - NLA_HDRLEN;
		if (fit_attr(mp, mlen) == NULL)
			return false;
	}
	while ((k = fit_attr(kp, klen)) != NULL) {
		size_t total = NLA_ALIGN(k->nla_len);
		unsigned int type = k->nla_type & NLA_TYPE_MASK;

		if (type < TCA_FLOWER_KEY_ENC_OPTS_GENEVE ||
		    type > TCA_FLOWER_KEY_ENC_OPTS_PFCP ||
		    (kind != 0 &&
		     (kind != type || type != TCA_FLOWER_KEY_ENC_OPTS_GENEVE)) ||
		    !enc_opt_ok(k, type, false, &data, &ver))
			return false;
		kind = type;
		n++;
		if (type == TCA_FLOWER_KEY_ENC_OPTS_GENEVE) {
			total_len += 4 + data;
			if (total_len > 255)
				return false;
		}
		if (mlen != 0) {
			m = fit_attr(mp, mlen);
			if (m == NULL || (m->nla_type & NLA_TYPE_MASK) != type ||
			    !enc_opt_ok(m, type, true, &data, &ver))
				return false;
			mtotal = NLA_ALIGN(m->nla_len);
			if (mtotal >= mlen) {
				mlen = 0;
			} else {
				mp += mtotal;
				mlen -= mtotal;
				if (fit_attr(mp, mlen) == NULL)
					return false;
			}
		}
		if (total >= klen)
			break;
		kp += total;
		klen -= total;
	}
	return n != 0;
}

/* fl_set_key_mpls_opts(): an NLA_F_NESTED list of label stack entries,
 * each flower_lse_ok(), with no bytes left over. */
static bool flower_mpls_opts_ok(const struct nlattr *opts)
{
	const unsigned char *p = (const unsigned char *) opts + NLA_HDRLEN;
	size_t len = opts->nla_len - NLA_HDRLEN;
	const struct nlattr *nla;

	if (!(opts->nla_type & NLA_F_NESTED))
		return false;
	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);

		if ((nla->nla_type & NLA_TYPE_MASK) !=
		    TCA_FLOWER_KEY_MPLS_OPTS_LSE || !flower_lse_ok(nla))
			return false;
		if (total > len)
			return false;
		p += total;
		len -= total;
	}
	return len == 0;
}

/* fl_set_key_cfm(): a strict nla_parse_nested() of an NLA_F_NESTED
 * attribute against cfm_opt_policy, an MD level of 7 at most and an
 * opcode, each a u8. */
static bool flower_cfm_ok(const struct nlattr *cfm)
{
	const unsigned char *p = (const unsigned char *) cfm + NLA_HDRLEN;
	size_t len = cfm->nla_len - NLA_HDRLEN;
	const struct nlattr *nla;

	if (!(cfm->nla_type & NLA_F_NESTED))
		return false;
	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);

		switch (nla->nla_type) {
		case TCA_FLOWER_KEY_CFM_MD_LEVEL:
			if (nla->nla_len != NLA_HDRLEN + 1 ||
			    p[NLA_HDRLEN] > 7)
				return false;
			break;
		case TCA_FLOWER_KEY_CFM_OPCODE:
			if (nla->nla_len != NLA_HDRLEN + 1)
				return false;
			break;
		default:
			return false;
		}
		if (total >= len)
			return true;
		p += total;
		len -= total;
	}
	return len == 0;
}

/* fl_policy's masks for the flags keys, and the CT state bits. */
#define FLOWER_FLAGS_BITS	(TCA_FLOWER_KEY_FLAGS_IS_FRAGMENT | \
				 TCA_FLOWER_KEY_FLAGS_FRAG_IS_FIRST)
#define FLOWER_ENC_FLAGS_BITS	(TCA_FLOWER_KEY_FLAGS_TUNNEL_CSUM | \
				 TCA_FLOWER_KEY_FLAGS_TUNNEL_DONT_FRAGMENT | \
				 TCA_FLOWER_KEY_FLAGS_TUNNEL_OAM | \
				 TCA_FLOWER_KEY_FLAGS_TUNNEL_CRIT_OPT)
#define FLOWER_CT_BITS		((TCA_FLOWER_KEY_CT_FLAGS_REPLY << 1) - 1)

/* fl_validate_ct_state(): the state the key and mask leave. */
static bool ct_state_takes(__u16 state)
{
	if (state && !(state & TCA_FLOWER_KEY_CT_FLAGS_TRACKED))
		return false;
	if ((state & TCA_FLOWER_KEY_CT_FLAGS_NEW) &&
	    (state & (TCA_FLOWER_KEY_CT_FLAGS_ESTABLISHED |
		      TCA_FLOWER_KEY_CT_FLAGS_REPLY)))
		return false;
	return !(state & TCA_FLOWER_KEY_CT_FLAGS_INVALID) ||
	       !(state & ~(TCA_FLOWER_KEY_CT_FLAGS_TRACKED |
			   TCA_FLOWER_KEY_CT_FLAGS_INVALID));
}

/* A flower filter's keys, each at its width and under the ETH_TYPE and
 * IP_PROTO it belongs to; fl_policy's masks on the flags and CT state,
 * a mask beside each flags key, a CT state fl_validate_ct_state()
 * takes, an MPLS label, traffic class and bottom of stack
 * fl_set_key_mpls() takes, CFM options under a CFM ETH_TYPE, an SPI
 * under ESP or AH, port ranges under TCP, UDP or SCTP whose bounds come
 * in pairs, the minimum strictly below the maximum, CVLAN keys under a
 * VLAN_ETH_TYPE that names a tag, an MPLS label stack, without the
 * single-label keys, that flower_mpls_opts_ok() takes, and tunnel options
 * flower_enc_opts_ok() takes, with or without a mask.  l4 is the IP
 * protocol it matched (0: none), extras the FLOWER_* matches it made
 * beside. */
static bool flower_keys_ok(const unsigned char *p, size_t len, __u8 *l4,
			   unsigned int *extras)
{
	const unsigned char *start = p;
	size_t start_len = len;
	const struct nlattr *nla;
	__u16 eth = 0;
	__u8 proto = 0;
	__u16 ct_state = 0, ct_mask = 0xffff;
	const struct nlattr *cfm = NULL, *mpls_opts = NULL;
	const struct nlattr *enc_opts = NULL, *enc_opts_mask = NULL;
	bool cvlan = false, mpls_label = false;
	__u16 inner_eth = 0;
	bool spi = false, bound[2][2] = { { false } };
	__u16 bounds[2][2] = { { 0 } };
	unsigned int r, b;
	__u32 label;
	bool have_flags = false, have_flags_mask = false;
	bool have_enc_flags = false, have_enc_flags_mask = false;
	bool ok = true;
	__be32 be32;
	__u16 u16;
	unsigned int i;
	__be16 be;

	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);
		unsigned short type = nla->nla_type & NLA_TYPE_MASK;

		mpls_label |= type == TCA_FLOWER_KEY_MPLS_TTL ||
			      type == TCA_FLOWER_KEY_MPLS_BOS ||
			      type == TCA_FLOWER_KEY_MPLS_TC ||
			      type == TCA_FLOWER_KEY_MPLS_LABEL;
		if (type == TCA_FLOWER_KEY_ETH_TYPE &&
		    nla->nla_len == NLA_HDRLEN + sizeof(be)) {
			memcpy(&be, p + NLA_HDRLEN, sizeof(be));
			eth = ntohs(be);
		} else if (type == TCA_FLOWER_KEY_IP_PROTO &&
			   nla->nla_len == NLA_HDRLEN + 1) {
			proto = p[NLA_HDRLEN];
		} else if (type == TCA_FLOWER_KEY_VLAN_ETH_TYPE &&
			   nla->nla_len == NLA_HDRLEN + sizeof(be)) {
			memcpy(&be, p + NLA_HDRLEN, sizeof(be));
			inner_eth = ntohs(be);
		} else if (type == TCA_FLOWER_KEY_CVLAN_ID ||
			   type == TCA_FLOWER_KEY_CVLAN_PRIO ||
			   type == TCA_FLOWER_KEY_CVLAN_ETH_TYPE) {
			cvlan = true;
		} else if (type == TCA_FLOWER_KEY_MPLS_OPTS) {
			mpls_opts = nla;
		} else if (type == TCA_FLOWER_KEY_ENC_OPTS) {
			enc_opts = nla;
		} else if (type == TCA_FLOWER_KEY_ENC_OPTS_MASK) {
			enc_opts_mask = nla;
		} else if (type == TCA_FLOWER_KEY_MPLS_BOS &&
			   nla->nla_len == NLA_HDRLEN + 1) {
			ok &= p[NLA_HDRLEN] <= 1;
		} else if (type == TCA_FLOWER_KEY_MPLS_TC &&
			   nla->nla_len == NLA_HDRLEN + 1) {
			ok &= p[NLA_HDRLEN] <= 7;
		} else if (type == TCA_FLOWER_KEY_MPLS_LABEL &&
			   nla->nla_len == NLA_HDRLEN + sizeof(label)) {
			memcpy(&label, p + NLA_HDRLEN, sizeof(label));
			ok &= label <= 0xfffff;
		} else if (type == TCA_FLOWER_KEY_CFM) {
			cfm = nla;
		} else if (type == TCA_FLOWER_KEY_SPI ||
			   type == TCA_FLOWER_KEY_SPI_MASK) {
			spi = true;
		} else if ((type == TCA_FLOWER_KEY_CT_STATE ||
			    type == TCA_FLOWER_KEY_CT_STATE_MASK) &&
			   nla->nla_len == NLA_HDRLEN + sizeof(u16)) {
			memcpy(&u16, p + NLA_HDRLEN, sizeof(u16));
			ok &= !(u16 & ~FLOWER_CT_BITS);
			if (type == TCA_FLOWER_KEY_CT_STATE)
				ct_state = u16;
			else
				ct_mask = u16;
		} else if ((type == TCA_FLOWER_KEY_FLAGS ||
			    type == TCA_FLOWER_KEY_FLAGS_MASK) &&
			   nla->nla_len == NLA_HDRLEN + sizeof(be32)) {
			memcpy(&be32, p + NLA_HDRLEN, sizeof(be32));
			ok &= !(ntohl(be32) & ~FLOWER_FLAGS_BITS);
			if (type == TCA_FLOWER_KEY_FLAGS)
				have_flags = true;
			else
				have_flags_mask = true;
		} else if ((type == TCA_FLOWER_KEY_ENC_FLAGS ||
			    type == TCA_FLOWER_KEY_ENC_FLAGS_MASK) &&
			   nla->nla_len == NLA_HDRLEN + sizeof(be32)) {
			memcpy(&be32, p + NLA_HDRLEN, sizeof(be32));
			ok &= !(ntohl(be32) & ~FLOWER_ENC_FLAGS_BITS);
			if (type == TCA_FLOWER_KEY_ENC_FLAGS)
				have_enc_flags = true;
			else
				have_enc_flags_mask = true;
		}
		for (r = 0; r < 2; r++)
			for (b = 0; b < 2; b++)
				if (type == flower_ranges[r][b] &&
				    nla->nla_len == NLA_HDRLEN + sizeof(be)) {
					memcpy(&be, p + NLA_HDRLEN, sizeof(be));
					bounds[r][b] = ntohs(be);
					bound[r][b] = true;
				}
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	if (spi && proto != IPPROTO_ESP && proto != IPPROTO_AH)
		return false;
	if (cvlan && !flower_eth_takes(FLOWER_ETH_VLAN, inner_eth))
		return false;
	if (enc_opts_mask != NULL && enc_opts == NULL)
		return false;
	if (enc_opts != NULL && !flower_enc_opts_ok(enc_opts, enc_opts_mask))
		return false;
	/* fl_set_key_mpls(): a label stack or the single-label keys. */
	if (mpls_opts != NULL &&
	    (!flower_eth_takes(FLOWER_ETH_MPLS, eth) || mpls_label ||
	     !flower_mpls_opts_ok(mpls_opts)))
		return false;
	for (r = 0; r < 2; r++) {
		if (!bound[r][0] && !bound[r][1])
			continue;
		if (bound[r][0] != bound[r][1] || bounds[r][0] >= bounds[r][1] ||
		    (proto != IPPROTO_TCP && proto != IPPROTO_UDP &&
		     proto != IPPROTO_SCTP))
			return false;
	}
	/* fl_set_key_flags() wants each flags key's mask beside it. */
	if (!ok || (have_flags && !have_flags_mask) ||
	    (have_enc_flags && !have_enc_flags_mask) ||
	    !ct_state_takes(ct_state & ct_mask) ||
	    (cfm != NULL && (eth != ETH_P_CFM || !flower_cfm_ok(cfm))))
		return false;
	*l4 = proto;
	*extras = mpls_opts != NULL ? FLOWER_LSE : 0;
	if (enc_opts != NULL)
		*extras |= FLOWER_ENC | FLOWER_ENC_OPTS;
	if (flower_eth_takes(FLOWER_ETH_MPLS, eth))
		*extras |= FLOWER_MPLS;
	else if (eth == ETH_P_PPP_SES)
		*extras |= FLOWER_PPPOE;
	else if (eth == ETH_P_CFM)
		*extras |= FLOWER_CFM;
	for (p = start, len = start_len; (nla = fit_attr(p, len)) != NULL;) {
		size_t total = NLA_ALIGN(nla->nla_len);
		unsigned short type = nla->nla_type & NLA_TYPE_MASK;

		for (i = 0; i < ARRAY_SIZE(flower_keys); i++) {
			if (flower_keys[i].type != type)
				continue;
			if (nla->nla_len != NLA_HDRLEN + flower_keys[i].width)
				return false;
			if (!flower_eth_takes(flower_keys[i].eth, eth))
				return false;
			if (flower_keys[i].proto != 0 &&
			    flower_keys[i].proto != proto)
				return false;
			*extras |= flower_keys[i].extra;
		}
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	return true;
}

/* TCA_OPTIONS of a classifier, as its change() parses them; the actions
 * also go to the action tally. */
static void tally_cls_options(struct tfilter_shape *t,
			      struct action_attrs *actions, unsigned int cls,
			      __u32 handle, const unsigned char *p, size_t len)
{
	const unsigned char *options = p;
	size_t options_len = len;
	const struct nlattr *nla;
	bool ok = true, acts = false, classid = false, flagged = false;
	bool ematches = false, police = false;
	unsigned int police_parms;
	unsigned int em_kind[TCF_EM_MAX + 1] = { 0 }, k;
	bool mask = false, indev = false;
	bool to = false, from = false, iif = false;
	__u32 to_realm = 0, from_id = 0, nhandle;
	__u32 keys = 0, mode = FLOW_MODE_MAP;
	bool perturb = false, baseclass = false;
	const struct sock_filter *ops = NULL;
	bool fd = false, nops_seen = false, direct = false;
	size_t ops_len = 0;
	__u16 nops = 0;
	bool divisor = false, sel_ok = false;
	__u32 htid = TC_U32_ROOT;
	__u8 l4 = 0;
	unsigned int flower_extras = 0;

	/* fw_change(): a new filter's handle is the mark it matches;
	 * cls_cgroup_change() and flow_change(): a new filter has one. */
	if ((cls == CLS_FW || cls == CLS_CGROUP || cls == CLS_FLOW) &&
	    handle == 0)
		return;

	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);
		size_t plen = nla->nla_len - NLA_HDRLEN;
		unsigned short type = nla->nla_type & NLA_TYPE_MASK;
		__u32 val = 0;

		if (plen == sizeof(val))
			memcpy(&val, p + NLA_HDRLEN, sizeof(val));
		if (type == cls_attrs[cls].act) {
			acts = action_array(p + NLA_HDRLEN, plen);
			if (acts)
				tally_tab(actions, p + NLA_HDRLEN, plen);
		} else if (type == cls_attrs[cls].police && type != 0) {
			/* tcf_action_init_1() hands the nest to
			 * tcf_police_init() as its options. */
			police = true;
			police_parms = actions->police_parms;
			tally_police_options(actions, p + NLA_HDRLEN, plen);
			ok &= actions->police_parms != police_parms;
		} else if (type == cls_attrs[cls].classid && type != 0) {
			classid = true;
			ok &= plen == sizeof(val);
		} else if (type == cls_attrs[cls].ematches && type != 0) {
			ematches = true;
			ok &= ematch_tree_ok(p + NLA_HDRLEN, plen, em_kind);
		} else if (cls == CLS_MATCHALL && type == TCA_MATCHALL_FLAGS) {
			flagged = true;
			ok &= plen == sizeof(val) && tc_flags_take(val);
		} else if (cls == CLS_FW && type == TCA_FW_MASK) {
			mask = true;
			ok &= plen == sizeof(val);
		} else if (cls == CLS_FW && type == TCA_FW_INDEV) {
			/* tcf_change_indev(): lo, a lane netns's device */
			indev = true;
			ok &= plen == sizeof("lo") &&
			      !memcmp(p + NLA_HDRLEN, "lo", sizeof("lo"));
		} else if (cls == CLS_ROUTE && type == TCA_ROUTE4_TO) {
			to = true;
			ok &= plen == sizeof(val) && val <= 0xff;
			to_realm = val;
		} else if (cls == CLS_ROUTE && type == TCA_ROUTE4_FROM) {
			from = true;
			ok &= plen == sizeof(val) && val <= 0xff;
			from_id = val;
		} else if (cls == CLS_ROUTE && type == TCA_ROUTE4_IIF) {
			iif = true;
			ok &= plen == sizeof(val) && val <= 0x7fff;
			from_id = val | 0x8000;
		} else if (cls == CLS_FLOW) {
			ok &= plen == sizeof(val);
			if (type == TCA_FLOW_KEYS)
				keys = val;
			else if (type == TCA_FLOW_MODE)
				mode = val;
			else if (type == TCA_FLOW_PERTURB)
				perturb = true;
			else if (type == TCA_FLOW_RSHIFT)
				ok &= val <= 31;
			else if (type == TCA_FLOW_BASECLASS) {
				baseclass = true;
				ok &= TC_H_MIN(val) != 0;
			}
		} else if (cls == CLS_BPF && type == TCA_BPF_OPS_LEN) {
			nops_seen = true;
			ok &= plen == sizeof(nops);
			if (plen == sizeof(nops))
				memcpy(&nops, p + NLA_HDRLEN, sizeof(nops));
		} else if (cls == CLS_BPF && type == TCA_BPF_OPS) {
			ops = (const struct sock_filter *) (p + NLA_HDRLEN);
			ops_len = plen;
		} else if (cls == CLS_BPF && type == TCA_BPF_FD) {
			fd = true;
			ok &= plen == sizeof(val) &&
			      val == (__u32) typed_prog_fd(BPF_PROG_TYPE_SCHED_CLS);
		} else if (cls == CLS_BPF && type == TCA_BPF_NAME) {
			ok &= plen >= 1 &&
			      memchr(p + NLA_HDRLEN, '\0',
				     plen < 257 ? plen : 257) != NULL;
		} else if (cls == CLS_BPF && type == TCA_BPF_FLAGS) {
			direct = true;
			ok &= plen == sizeof(val) &&
			      val == TCA_BPF_FLAG_ACT_DIRECT;
		} else if (cls == CLS_BPF && type == TCA_BPF_FLAGS_GEN) {
			ok &= plen == sizeof(val) && tc_flags_take(val) &&
			      !(val & ~(TCA_CLS_FLAGS_SKIP_HW |
					TCA_CLS_FLAGS_SKIP_SW));
		} else if (cls == CLS_U32 && type == TCA_U32_SEL) {
			struct tc_u32_sel sel;

			if (plen >= sizeof(sel)) {
				memcpy(&sel, p + NLA_HDRLEN, sizeof(sel));
				sel_ok = plen >= sizeof(sel) + sel.nkeys *
					 sizeof(struct tc_u32_key) &&
					 sel.offshift < 16;
			}
		} else if (cls == CLS_U32 && type == TCA_U32_DIVISOR) {
			/* a power of two up to 256 */
			divisor = true;
			ok &= plen == sizeof(val) && val != 0 &&
			      !(val & (val - 1)) && val <= 0x100;
		} else if (cls == CLS_U32 && type == TCA_U32_HASH) {
			ok &= plen == sizeof(val);
			htid = TC_U32_HTID(val);
		} else if (cls == CLS_U32 && type == TCA_U32_LINK) {
			/* a table below, never a node */
			ok &= plen == sizeof(val) && TC_U32_KEY(val) == 0 &&
			      TC_U32_HTID(val) != TC_U32_ROOT;
		} else if (cls == CLS_U32 && type == TCA_U32_INDEV) {
			ok &= plen == sizeof("lo") &&
			      !memcmp(p + NLA_HDRLEN, "lo", sizeof("lo"));
		} else if (cls == CLS_U32 && type == TCA_U32_MARK) {
			ok &= plen == sizeof(struct tc_u32_mark);
		} else if (cls == CLS_U32 && type == TCA_U32_FLAGS) {
			ok &= plen == sizeof(val) && tc_flags_take(val);
		} else if (cls == CLS_FLOWER && type == TCA_FLOWER_FLAGS) {
			ok &= plen == sizeof(val) && tc_flags_take(val) &&
			      !(val & TCA_CLS_FLAGS_SKIP_SW);
		} else if (cls == CLS_FLOWER && type == TCA_FLOWER_INDEV) {
			ok &= plen == sizeof("lo") &&
			      !memcmp(p + NLA_HDRLEN, "lo", sizeof("lo"));
		}
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	/* route4_set_parms(): the handle a new filter must carry, derived
	 * from its options but for bits 0x7f00, and never 0. */
	if (cls == CLS_ROUTE) {
		nhandle = (to ? to_realm : 0x8000) |
			  (from || iif ? from_id : 0xffffU) << 16;
		ok &= !(from && iif) && handle != 0 &&
		      !(to && (handle & 0x8000)) &&
		      (nhandle | (handle & 0x7f00)) == handle;
	}
	/* flow_change(): KEYS a nonzero mask of FLOW_KEY_* bits, one key
	 * but in HASH mode, and PERTURB only in HASH mode. */
	if (cls == CLS_FLOW)
		ok &= keys != 0 && keys < 1U << (FLOW_KEY_MAX + 1) &&
		      (mode == FLOW_MODE_HASH || !(keys & (keys - 1))) &&
		      (mode == FLOW_MODE_HASH || !perturb);
	/* u32_change(): a table's handle names a table alone; a key node
	 * has a selector its keys fit, and a handle naming no table or the
	 * one it goes in (the root's id is the kernel's to pick). */
	if (cls == CLS_U32)
		ok &= divisor ? TC_U32_KEY(handle) == 0 :
		      sel_ok && (TC_U32_HTID(handle) == 0 ||
				 (htid != TC_U32_ROOT &&
				  TC_U32_HTID(handle) == htid));
	/* fl_change(): keys fl_set_key() parses, as it selects them. */
	if (cls == CLS_FLOWER)
		ok &= flower_keys_ok(options, options_len, &l4,
				     &flower_extras);
	/* cls_bpf_change(): one program, a classic one or a sched_cls fd. */
	if (cls == CLS_BPF)
		ok &= fd != (nops_seen && ops != NULL) &&
		      (fd || classic_prog_ok(ops, ops_len, nops));
	if (!ok)
		return;
	t->typed++;
	t->kind[cls]++;
	t->acts[cls] += acts;
	t->police[cls] += police;
	t->classid[cls] += classid;
	t->ematches[cls] += ematches;
	for (k = 0; k <= TCF_EM_MAX; k++) {
		t->em_kind[k] += em_kind[k];
		t->em_matches += em_kind[k];
	}
	t->mall_flagged += flagged;
	t->fw_mask += mask;
	t->fw_indev += indev;
	t->route_to += to;
	t->route_from += from;
	t->route_iif += iif;
	t->flow_hash += cls == CLS_FLOW && mode == FLOW_MODE_HASH;
	t->flow_perturb += perturb;
	t->flow_baseclass += baseclass;
	t->flow_low += cls == CLS_FLOW && (keys & 0xf);
	t->bpf_ebpf += fd;
	t->bpf_direct += direct;
	t->u32_tables += divisor;
	t->flower_l4 += l4 != 0;
	t->flower_proto[l4] += l4 != 0;
	t->flower_ct += !!(flower_extras & FLOWER_CT);
	t->flower_enc += !!(flower_extras & FLOWER_ENC);
	t->flower_flags += !!(flower_extras & FLOWER_FLAGS);
	t->flower_hash += !!(flower_extras & FLOWER_HASH);
	t->flower_mpls += !!(flower_extras & FLOWER_MPLS);
	t->flower_range += !!(flower_extras & FLOWER_RANGE);
	t->flower_qinq += !!(flower_extras & FLOWER_QINQ);
	t->flower_enc_opts += !!(flower_extras & FLOWER_ENC_OPTS);
	t->flower_lse += !!(flower_extras & FLOWER_LSE);
	t->flower_pppoe += !!(flower_extras & FLOWER_PPPOE);
	t->flower_cfm += !!(flower_extras & FLOWER_CFM);
}

static void tally_tfilter_shape(struct tfilter_shape *t,
				struct action_attrs *actions,
				const struct nlmsghdr *nlh)
{
	const unsigned char *p, *options = NULL;
	const struct nlattr *nla;
	size_t len, options_len = 0;
	unsigned int cls = CLS_NR, i;
	struct tcmsg tcm;

	if (nlh->nlmsg_len < NLMSG_SPACE(sizeof(struct tcmsg)))
		return;
	t->adds++;
	memcpy(&tcm, NLMSG_DATA(nlh), sizeof(tcm));
	p = (const unsigned char *) nlh + NLMSG_SPACE(sizeof(struct tcmsg));
	len = nlh->nlmsg_len - NLMSG_SPACE(sizeof(struct tcmsg));
	while ((nla = fit_attr(p, len)) != NULL) {
		size_t total = NLA_ALIGN(nla->nla_len);
		size_t plen = nla->nla_len - NLA_HDRLEN;

		switch (nla->nla_type & NLA_TYPE_MASK) {
		case TCA_KIND:
			for (i = 0; i < CLS_NR; i++)
				if (plen == strlen(cls_attrs[i].kind) + 1 &&
				    !memcmp(p + NLA_HDRLEN, cls_attrs[i].kind,
					    plen))
					cls = i;
			break;
		case TCA_OPTIONS:
			options = p + NLA_HDRLEN;
			options_len = plen;
			break;
		}
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	if (cls < CLS_NR && options != NULL) {
		t->named[cls]++;
		tally_cls_options(t, actions, cls, tcm.tcm_handle, options,
				  options_len);
	}
}

/*
 * Every classifier parses its own TCA_OPTIONS namespace, which the outer
 * TCA_* types the attribute draws give it never are, and an action
 * reaches a lane child only inside a filter: tc_ctl_action() tests
 * CAP_NET_ADMIN in the initial user namespace.  So seven filter adds in
 * eight go out as one of the classifiers above, drawn evenly: the KIND,
 * then OPTIONS its change() takes, holding one to three actions in the
 * array tcf_exts_validate_ex() hands tcf_action_init(), or, one time in
 * eight for a classifier that has it, the legacy police it hands
 * tcf_police_init() in their place.  A matchall
 * filter carries flags tc_flags_valid() takes half the time and a
 * classid one time in four, a basic filter a classid half the time.  A
 * basic, cgroup or flow filter carries an ematch tree half the time,
 * which tcf_em_tree_validate() takes: a tenth of its matches are
 * containers, and cmp, nbyte, u32, text, canid, meta, ipset and ipt
 * share the rest.  A
 * fw filter has a handle, the mark it matches, and carries a mask one
 * time in four, lo for its device one time in four and a classid half
 * the time.  A route filter has the handle its options make, a TO realm
 * three times in four, a FROM realm or an IIF one time in three each,
 * and a classid half the time.  A cgroup filter has a handle and its
 * actions alone.  A flow filter has a handle and keys, hashes them half
 * the time and re-seeds the hash in a quarter of those, and carries a
 * baseclass three times in four.  A bpf filter runs one program, a
 * pooled sched_cls one half the time, takes its return for the verdict
 * half the time, and carries a classid one time in four.  A u32 filter
 * makes a hash table one time in four, and is otherwise a key node with
 * a selector its keys fit, a classid half the time.  A flower filter
 * sends each key at its width under the ETH_TYPE and IP_PROTO it
 * belongs to, matches an IP protocol nine times in sixteen, TCP, UDP,
 * SCTP, ICMP, L2TP, ESP or AH evenly, a port range in place of TCP, UDP
 * or SCTP ports one time in four, a VLAN tag inside another one time in
 * sixteen, MPLS, PPPoE or CFM one time in sixteen each, half the MPLS
 * ones with a label stack in place of the single-label keys, conntrack
 * and tunnel keys one time in four each, a quarter of the latter with
 * tunnel options, KEY_FLAGS with its mask and KEY_HASH one time in
 * eight each, and carries a classid half the time.  The random draws
 * give one of these kinds nine times in 32 at most, and OPTIONS it
 * takes rarely, so of the filters naming a kind, all but a few percent
 * must carry OPTIONS its change() takes.
 */
static void expect_tfilter_shape(const struct tfilter_shape *t)
{
	unsigned int cls, k;

	expect_fraction(t->typed, t->adds, 0.84, 0.91, "RTM_NEWTFILTER",
			"rtnl: a filter add is not a classifier with options its change() takes seven times in eight");
	for (cls = 0; cls < CLS_NR; cls++) {
		expect_fraction(t->kind[cls], t->typed,
				1.0 / CLS_NR - 0.04, 1.0 / CLS_NR + 0.04,
				cls_attrs[cls].kind,
				"rtnl: the classifiers are not drawn evenly");
		expect_fraction(t->kind[cls], t->named[cls], 0.97, 1.0,
				cls_attrs[cls].kind,
				"rtnl: a filter of this kind carries options its change() refuses");
		expect_fraction(t->acts[cls] + t->police[cls], t->kind[cls],
				0.99, 1.0, cls_attrs[cls].kind,
				"rtnl: a filter carries no action array tcf_action_init() walks, nor police");
		if (cls_attrs[cls].police != 0)
			expect_fraction(t->police[cls], t->kind[cls],
					0.07, 0.18, cls_attrs[cls].kind,
					"rtnl: a filter does not carry police one time in eight");
	}
	expect_fraction(t->mall_flagged, t->kind[CLS_MATCHALL], 0.42, 0.58,
			"matchall filters",
			"rtnl: a matchall filter does not carry flags half the time");
	expect_fraction(t->classid[CLS_MATCHALL], t->kind[CLS_MATCHALL],
			0.19, 0.31, "matchall filters",
			"rtnl: a matchall filter does not carry a classid one time in four");
	expect_fraction(t->classid[CLS_BASIC], t->kind[CLS_BASIC], 0.42, 0.58,
			"basic filters",
			"rtnl: a basic filter does not carry a classid half the time");
	for (cls = 0; cls < CLS_NR; cls++)
		if (cls_attrs[cls].ematches != 0)
			expect_fraction(t->ematches[cls], t->kind[cls],
					0.42, 0.58, cls_attrs[cls].kind,
					"rtnl: a basic, cgroup or flow filter does not carry an ematch tree half the time");
	expect_fraction(t->em_kind[TCF_EM_CONTAINER], t->em_matches, 0.06, 0.14,
			"container ematches",
			"rtnl: a tenth of the ematches are not containers");
	for (k = TCF_EM_CMP; k <= TCF_EM_IPT; k++)
		if (k != TCF_EM_VLAN)
			expect_fraction(t->em_kind[k], t->em_matches,
					0.08, 0.15, "ematches of a kind",
					"rtnl: the ematch kinds are not drawn evenly");
	expect_fraction(t->fw_mask, t->kind[CLS_FW], 0.17, 0.33, "fw filters",
			"rtnl: a fw filter does not carry a mask one time in four");
	expect_fraction(t->fw_indev, t->kind[CLS_FW], 0.17, 0.33, "fw filters",
			"rtnl: a fw filter does not name lo one time in four");
	expect_fraction(t->classid[CLS_FW], t->kind[CLS_FW], 0.42, 0.58,
			"fw filters",
			"rtnl: a fw filter does not carry a classid half the time");
	expect_fraction(t->route_to, t->kind[CLS_ROUTE], 0.67, 0.83,
			"route filters",
			"rtnl: a route filter does not carry a TO realm three times in four");
	expect_fraction(t->route_from, t->kind[CLS_ROUTE], 0.25, 0.42,
			"route filters",
			"rtnl: a route filter does not carry a FROM realm one time in three");
	expect_fraction(t->route_iif, t->kind[CLS_ROUTE], 0.25, 0.42,
			"route filters",
			"rtnl: a route filter does not carry an IIF one time in three");
	expect_fraction(t->classid[CLS_ROUTE], t->kind[CLS_ROUTE], 0.42, 0.58,
			"route filters",
			"rtnl: a route filter does not carry a classid half the time");
	expect_fraction(t->flow_hash, t->kind[CLS_FLOW], 0.42, 0.58,
			"flow filters",
			"rtnl: a flow filter does not hash its keys half the time");
	expect_fraction(t->flow_perturb, t->kind[CLS_FLOW], 0.07, 0.18,
			"flow filters",
			"rtnl: a flow filter does not re-seed its hash one time in eight");
	expect_fraction(t->flow_baseclass, t->kind[CLS_FLOW], 0.67, 0.83,
			"flow filters",
			"rtnl: a flow filter does not carry a baseclass three times in four");
	/* flow_change() tests FLOW_KEY_SKUID | FLOW_KEY_SKGID, 0xf, against
	 * the key bits, refusing keys 0 to 3 to a lane child; the builder
	 * draws from all the keys one time in eight, and about half of those
	 * draws hold one of the four. */
	expect_fraction(t->flow_low, t->kind[CLS_FLOW], 0.005, 0.10,
			"flow filters",
			"rtnl: a flow filter's keys keep off FLOW_KEY_SRC to FLOW_KEY_PROTO_SRC, which flow_change() refuses a lane child, other than one time in eight");
	expect_fraction(t->bpf_ebpf, t->kind[CLS_BPF], 0.42, 0.58,
			"bpf filters",
			"rtnl: a bpf filter does not run a pooled sched_cls program half the time");
	expect_fraction(t->bpf_direct, t->kind[CLS_BPF], 0.42, 0.58,
			"bpf filters",
			"rtnl: a bpf filter does not act directly half the time");
	expect_fraction(t->classid[CLS_BPF], t->kind[CLS_BPF], 0.17, 0.33,
			"bpf filters",
			"rtnl: a bpf filter does not carry a classid one time in four");
	expect_fraction(t->u32_tables, t->kind[CLS_U32], 0.17, 0.33,
			"u32 filters",
			"rtnl: a u32 filter does not make a hash table one time in four");
	expect_fraction(t->classid[CLS_U32], t->kind[CLS_U32], 0.29, 0.46,
			"u32 filters",
			"rtnl: a u32 key node does not carry a classid half the time");
	expect_fraction(t->flower_l4, t->kind[CLS_FLOWER], 0.48, 0.64,
			"flower filters",
			"rtnl: a flower filter does not match an IP protocol nine times in sixteen");
	/* Each protocol is 9/16 * 1/7 of the filters, and a port range
	 * 9/16 * 3/7 * 1/4 of them. */
	for (k = 0; k < ARRAY_SIZE(flower_protos); k++)
		expect_fraction(t->flower_proto[flower_protos[k][0]] +
				t->flower_proto[flower_protos[k][1]],
				t->kind[CLS_FLOWER], 0.05, 0.12, "flower filters",
				"rtnl: a flower filter's IP protocols are not drawn evenly");
	expect_fraction(t->flower_range, t->kind[CLS_FLOWER], 0.03, 0.10,
			"flower filters",
			"rtnl: a flower filter with ports does not match a port range one time in four");
	expect_fraction(t->flower_qinq, t->kind[CLS_FLOWER], 0.03, 0.10,
			"flower filters",
			"rtnl: a flower filter does not match a VLAN tag inside another one time in sixteen");
	expect_fraction(t->flower_lse, t->kind[CLS_FLOWER], 0.01, 0.06,
			"flower filters",
			"rtnl: a flower filter does not match an MPLS label stack one time in 32");
	expect_fraction(t->flower_mpls, t->kind[CLS_FLOWER], 0.03, 0.10,
			"flower filters",
			"rtnl: a flower filter does not match MPLS one time in sixteen");
	expect_fraction(t->flower_pppoe, t->kind[CLS_FLOWER], 0.03, 0.10,
			"flower filters",
			"rtnl: a flower filter does not match PPPoE one time in sixteen");
	expect_fraction(t->flower_cfm, t->kind[CLS_FLOWER], 0.03, 0.10,
			"flower filters",
			"rtnl: a flower filter does not match CFM one time in sixteen");
	expect_fraction(t->flower_ct, t->kind[CLS_FLOWER], 0.17, 0.33,
			"flower filters",
			"rtnl: a flower filter does not match conntrack keys one time in four");
	expect_fraction(t->flower_enc, t->kind[CLS_FLOWER], 0.17, 0.33,
			"flower filters",
			"rtnl: a flower filter does not match tunnel keys one time in four");
	expect_fraction(t->flower_flags, t->kind[CLS_FLOWER], 0.07, 0.18,
			"flower filters",
			"rtnl: a flower filter does not match KEY_FLAGS one time in eight");
	expect_fraction(t->flower_enc_opts, t->kind[CLS_FLOWER], 0.03, 0.10,
			"flower filters",
			"rtnl: a flower filter does not match tunnel options one time in sixteen");
	expect_fraction(t->flower_hash, t->kind[CLS_FLOWER], 0.07, 0.18,
			"flower filters",
			"rtnl: a flower filter does not match KEY_HASH one time in eight");
	expect_fraction(t->classid[CLS_FLOWER], t->kind[CLS_FLOWER], 0.42, 0.58,
			"flower filters",
			"rtnl: a flower filter does not carry a classid half the time");
}

/* ---------- The rounds --------------------------------------------------- */

struct tallies {
	unsigned int msgs, unhandled;
	struct dump_bits dumps, dcb, both;
	struct bulk_flags bulk_flags;
	struct bulk_deletes bulk_deletes;
	struct link_header getlink, linkprop, link;
	struct tc_header qdisc, tclass, filter, chain;
	struct tca_hints tca_hints;
	struct qdisc_shape qdisc_shape;
	struct addr_header getaddr, newdeladdr;
	struct neigh_header getneigh, newdelneigh;
	struct getneigh_attrs getneigh_attrs;
	struct nda_scalars nda_scalars;
	struct nexthop_header newnexthop, nexthop;
	struct nexthop_flags nexthop_flags;
	struct nexthop_attrs nexthop_attrs[NH_OPS];
	struct nexthop_gateway nexthop_gateway;
	struct nexthop_shapes nexthop_shapes;
	struct rule_header getrule, newdelrule;
	struct addrlabel_header getaddrlabel, newdeladdrlabel;
	struct stats_header getstats, setstats;
	struct bridge_header bridgeget, bridgenewdel;
	struct family_header netconf, neightbl;
	struct tunnel_attrs tunnel;
	struct addr_dump multicast, anycast;
	struct limit limits[ARRAY_SIZE(limit_types)];
	struct probe_interval probe_interval;
	struct route_header route_header;
	struct route_dst route_dst;
	struct route_encap route_encap;
	struct lwt_encap lwt_encap;
	struct route_flowlabel route_flowlabel;
	struct action_attrs action;
	struct tfilter_shape tfilter_shape;
};

static void run_rounds(struct tallies *t)
{
	struct socket_triplet triplet = {
		.family = PF_NETLINK,
		.type = SOCK_RAW,
		.protocol = NETLINK_ROUTE,
	};
	unsigned int round;

	for (round = 0; round < ROUNDS; round++) {
		const struct nlmsghdr *nlh;
		void *buf;
		size_t len;

		netlink_gen_msg(&triplet, &buf, &len);
		nlh = buf;
		if (len < NLMSG_HDRLEN || len >= SMALLEST_BUFFER ||
		    NLMSG_ALIGN(nlh->nlmsg_len) != len)
			goto next;

		t->msgs++;
		t->unhandled += unhandled(nlh->nlmsg_type);
		if (dumpit_only(nlh->nlmsg_type))
			tally_dump_bits(&t->dumps, nlh);
		else if (nlh->nlmsg_type == RTM_GETDCB)
			tally_dump_bits(&t->dcb, nlh);
		else if (nlh->nlmsg_type >= RTM_BASE &&
			 nlh->nlmsg_type < RTM_MAX &&
			 (nlh->nlmsg_type - RTM_BASE) % 4 == 2)	/* a GET */
			tally_dump_bits(&t->both, nlh);
		tally_bulk_flags(&t->bulk_flags, nlh);
		tally_bulk_deletes(&t->bulk_deletes, nlh);

		switch (nlh->nlmsg_type) {
		case RTM_GETADDR:
			tally_addr_header(&t->getaddr, nlh);
			break;
		case RTM_NEWADDR:
		case RTM_DELADDR:
			tally_addr_header(&t->newdeladdr, nlh);
			break;
		case RTM_GETNEIGH:
			tally_neigh_header(&t->getneigh, nlh);
			tally_getneigh_attrs(&t->getneigh_attrs, nlh);
			tally_nda_scalars(&t->nda_scalars, nlh);
			break;
		case RTM_NEWNEIGH:
		case RTM_DELNEIGH:
			tally_neigh_header(&t->newdelneigh, nlh);
			tally_nda_scalars(&t->nda_scalars, nlh);
			break;
		case RTM_GETRULE:
			tally_rule_header(&t->getrule, nlh, true);
			break;
		case RTM_GETADDRLABEL:
			tally_addrlabel_header(&t->getaddrlabel, nlh);
			break;
		case RTM_GETSTATS:
			tally_stats_header(&t->getstats, nlh, false);
			break;
		case RTM_GETNETCONF:
			tally_family(&t->netconf, nlh, netconf_families,
				     ARRAY_SIZE(netconf_families));
			break;
		case RTM_GETMDB:
			tally_bridge_header(&t->bridgeget, nlh, true);
			break;
		case RTM_GETVLAN:
			tally_bridge_header(&t->bridgeget, nlh, false);
			break;
		case RTM_NEWMDB:
		case RTM_DELMDB:
			tally_bridge_header(&t->bridgenewdel, nlh, true);
			break;
		case RTM_NEWVLAN:
		case RTM_DELVLAN:
			tally_bridge_header(&t->bridgenewdel, nlh, false);
			break;
		case RTM_SETSTATS:
			tally_stats_header(&t->setstats, nlh, true);
			break;
		case RTM_NEWADDRLABEL:
		case RTM_DELADDRLABEL:
			tally_addrlabel_header(&t->newdeladdrlabel, nlh);
			break;
		case RTM_NEWRULE:
		case RTM_DELRULE:
			tally_rule_header(&t->newdelrule, nlh, false);
			break;
		case RTM_NEWNEXTHOP:
			tally_nexthop_header(&t->newnexthop, nlh, true);
			tally_nexthop_flags(&t->nexthop_flags, nlh);
			tally_nexthop_attrs(t->nexthop_attrs, nlh);
			tally_nexthop_gateway(&t->nexthop_gateway, nlh);
			tally_nexthop_shape(&t->nexthop_shapes, nlh);
			break;
		case RTM_DELNEXTHOP:
		case RTM_GETNEXTHOP:
		case RTM_GETNEXTHOPBUCKET:
			tally_nexthop_header(&t->nexthop, nlh, false);
			tally_nexthop_flags(&t->nexthop_flags, nlh);
			tally_nexthop_attrs(t->nexthop_attrs, nlh);
			break;
		case RTM_NEWTUNNEL:
		case RTM_DELTUNNEL:
		case RTM_GETTUNNEL:
			tally_tunnel_attrs(&t->tunnel, nlh);
			break;
		case RTM_GETMULTICAST:
			tally_addr_dump(&t->multicast, nlh);
			break;
		case RTM_GETANYCAST:
			tally_addr_dump(&t->anycast, nlh);
			break;
		case RTM_NEWLINK:
		case RTM_DELLINK:
		case RTM_GETLINK:
		case RTM_SETLINK:
			tally_link_header(nlh->nlmsg_type == RTM_GETLINK ?
					  &t->getlink : &t->link, nlh);
			tally_link_limits(t->limits, nlh);
			break;
		case RTM_NEWLINKPROP:
		case RTM_DELLINKPROP:
			tally_link_header(&t->linkprop, nlh);
			break;
		case RTM_NEWQDISC:
		case RTM_DELQDISC:
		case RTM_GETQDISC:
			tally_tc_header(&t->qdisc, nlh);
			tally_tca_hints(&t->tca_hints, nlh);
			if (nlh->nlmsg_type == RTM_NEWQDISC)
				tally_qdisc_shape(&t->qdisc_shape, nlh);
			break;
		case RTM_NEWTCLASS:
		case RTM_DELTCLASS:
		case RTM_GETTCLASS:
			tally_tc_header(&t->tclass, nlh);
			break;
		case RTM_NEWTFILTER:
			tally_tfilter_shape(&t->tfilter_shape, &t->action, nlh);
			tally_tc_header(&t->filter, nlh);
			break;
		case RTM_DELTFILTER:
		case RTM_GETTFILTER:
			tally_tc_header(&t->filter, nlh);
			tally_tca_hints(&t->tca_hints, nlh);
			break;
		case RTM_NEWCHAIN:
		case RTM_DELCHAIN:
		case RTM_GETCHAIN:
			tally_tc_header(&t->chain, nlh);
			break;
		case RTM_GETNEIGHTBL:
		case RTM_SETNEIGHTBL:
			tally_probe_interval(&t->probe_interval, nlh);
			tally_family(&t->neightbl, nlh, neightbl_families,
				     ARRAY_SIZE(neightbl_families));
			break;
		case RTM_NEWROUTE:
		case RTM_DELROUTE:
			tally_route_header(&t->route_header, nlh);
			tally_route_dst(&t->route_dst, nlh);
			tally_route_encap(&t->route_encap, nlh);
			tally_lwt_encap(&t->lwt_encap, nlh);
			tally_route_flowlabel(&t->route_flowlabel, nlh);
			break;
		case RTM_GETROUTE:
			tally_route_encap(&t->route_encap, nlh);
			tally_lwt_encap(&t->lwt_encap, nlh);
			break;
		case RTM_NEWACTION:
		case RTM_DELACTION:
		case RTM_GETACTION:
			tally_action_attrs(&t->action, nlh);
			break;
		}
next:
		free(buf);
	}
}

void rtnl_gen_self_check(void);
void rtnl_gen_self_check(void)
{
	static struct tallies t;

	fake_get_rand_bpf_prog_fd_of_type = typed_prog_fd;
	run_rounds(&t);
	fake_get_rand_bpf_prog_fd_of_type = NULL;
	expect_handled_types(t.unhandled, t.msgs);
	expect_dump_bits(&t.dumps, &t.dcb, &t.both);
	expect_bulk_flags(&t.bulk_flags);
	expect_bulk_deletes(&t.bulk_deletes);
	expect_link_header(&t.getlink, &t.linkprop, &t.link);
	expect_tc_headers(&t.qdisc, &t.tclass, &t.filter, &t.chain);
	expect_tca_hints(&t.tca_hints);
	expect_qdisc_shape(&t.qdisc_shape);
	expect_addr_header(&t.getaddr, &t.newdeladdr);
	expect_neigh_header(&t.getneigh, &t.newdelneigh);
	expect_getneigh_attrs(&t.getneigh_attrs);
	expect_nda_scalars(&t.nda_scalars);
	expect_nexthop_header(&t.newnexthop, &t.nexthop);
	expect_nexthop_flags(&t.nexthop_flags);
	expect_nexthop_attrs(t.nexthop_attrs);
	expect_nexthop_gateway(&t.nexthop_gateway);
	expect_nexthop_shapes(&t.nexthop_shapes);
	expect_rule_header(&t.getrule, &t.newdelrule);
	expect_addrlabel_header(&t.getaddrlabel, &t.newdeladdrlabel);
	expect_stats_header(&t.getstats, &t.setstats);
	expect_bridge_header(&t.bridgeget, &t.bridgenewdel);
	expect_family_headers(&t.netconf, &t.neightbl);
	expect_tunnel_attrs(&t.tunnel);
	builds_vni_entries_the_policy_takes();
	expect_addr_dump(&t.multicast, true, "RTM_GETMULTICAST");
	expect_addr_dump(&t.anycast, false, "RTM_GETANYCAST");
	expect_link_limits(t.limits);
	expect_probe_interval(&t.probe_interval);
	expect_route_header(&t.route_header);
	expect_route_dst(&t.route_dst);
	cuts_route_dsts_to_their_prefix();
	pairs_rule_prefixes_with_addresses();
	expect_route_encap(&t.route_encap);
	expect_lwt_encap(&t.lwt_encap);
	expect_route_flowlabel(&t.route_flowlabel);
	draws_flowlabels_inside_the_mask();
	draws_nsids_at_the_top_and_its_own_pid();
	expect_action_attrs(&t.action);
	expect_tfilter_shape(&t.tfilter_shape);
}
