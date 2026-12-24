/*
 * msg-internal.h
 *
 * Shared declarations for the netlink message generator: the
 * descriptor tables (per-protocol message-type lists, per-group
 * rtnetlink attribute lists, per-family nla_attr_spec tables and
 * xfrm family-field offsets) defined in msg-tables.c, and the entry
 * points the msg-*.c translation units call across files.  This
 * header is private to those TUs — do not include it from anywhere
 * else.
 *
 * Each table has external linkage and a `_n` size constant so the
 * emitters can index into it without needing the full array type that
 * ARRAY_SIZE() requires; the extern declarations only need the
 * element type.
 *
 * The DCB attribute fallback macros are emitted here because both
 * the table definitions (dcb_attrs, dcb_ieee_attrs) and the emitter
 * (gen_rta_dcb_payload) reference them and must observe the same
 * constant values regardless of how complete the system uapi
 * headers happen to be.
 */

#ifndef NET_NETLINK_MSG_INTERNAL_H
#define NET_NETLINK_MSG_INTERNAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <linux/dcbnl.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/xfrm.h>
#include "netlink-attrs.h"
#include "msg-rtnl-common.h"	/* struct nlattr_width */

/* DCB rtnetlink attributes — older uapi headers may not expose every
 * symbol (DCB grew incrementally), so guard each constant we touch. */
#ifndef HAVE_DCB_ATTR_IFNAME
#define DCB_ATTR_IFNAME		1
#endif
#ifndef HAVE_DCB_ATTR_IEEE
#define DCB_ATTR_IEEE		13
#endif
#ifndef HAVE_DCB_ATTR_IEEE_ETS
#define DCB_ATTR_IEEE_ETS	1
#endif
#ifndef HAVE_DCB_ATTR_IEEE_PFC
#define DCB_ATTR_IEEE_PFC	2
#endif
#ifndef HAVE_DCB_ATTR_IEEE_APP_TABLE
#define DCB_ATTR_IEEE_APP_TABLE	3
#endif

/*
 * Per-message-type family-field offsets within the xfrm body.  The row
 * type is named so the table can be declared extern and referenced from
 * xfrm_pin_family() across the TU boundary.  family_offset is the
 * SA / id family byte offset, sel_family_offset is the (optional)
 * selector family byte offset, with ~0u meaning "no selector".
 */
struct xfrm_family_offset {
	unsigned short msg_type;
	unsigned int family_offset;
	unsigned int sel_family_offset;
};

/*
 * Descriptor tables — defined in msg-tables.c, consumed by
 * the message emitters in msg-core.c.  Each table is paired with
 * a `_n` size constant so the emitters can scale a uniform pick
 * across the table without needing the full array type.
 */
extern const unsigned short rtnl_types[];
extern const size_t rtnl_types_n;

extern const unsigned short xfrm_types[];
extern const size_t xfrm_types_n;
extern const unsigned short xfrm_nodoit_types[];
extern const size_t xfrm_nodoit_types_n;

extern const unsigned short audit_types[];
extern const size_t audit_types_n;

extern const struct nlattr_width rtax_attrs[];
extern const size_t rtax_attrs_n;

extern const unsigned short dcb_attrs[];
extern const size_t dcb_attrs_n;

extern const struct nlattr_width dcb_ieee_attrs[];
extern const size_t dcb_ieee_attrs_n;

extern const char *link_kinds[];
extern const size_t link_kinds_n;

extern const unsigned short ifla_attrs[];
extern const size_t ifla_attrs_n;

extern const unsigned short ifa_attrs[];
extern const size_t ifa_attrs_n;

extern const unsigned short rta_attrs[];
extern const size_t rta_attrs_n;

extern const unsigned short nda_attrs[];
extern const size_t nda_attrs_n;

extern const unsigned short fra_attrs[];
extern const size_t fra_attrs_n;

extern const struct nlattr_width tca_attrs[];
extern const size_t tca_attrs_n;

extern const unsigned short nha_attrs[];
extern const size_t nha_attrs_n;

extern const unsigned short netconfa_attrs[];
extern const size_t netconfa_attrs_n;

extern const unsigned short ifal_attrs[];
extern const size_t ifal_attrs_n;

extern const unsigned short mdba_attrs[];
extern const size_t mdba_attrs_n;

extern const unsigned short bridge_vlandb_attrs[];
extern const size_t bridge_vlandb_attrs_n;

extern const struct xfrm_family_offset xfrm_family_offsets[];
extern const size_t xfrm_family_offsets_n;

extern const struct nla_attr_spec inet_diag_specs[];
extern const size_t inet_diag_specs_n;

/*
 * An RDMA nldev op with a handler, defined in msg-rdma.c: caps holds the
 * GENL_CMD_CAP_DO / GENL_CMD_CAP_DUMP bits of the handlers it has, and attrs
 * and dump_attrs the tables a request routed to each draws from, NULL for a
 * handler it lacks.  rdma_nldev_lookup() finds the op an nlmsg_type names,
 * or NULL for one that is no nldev op with a handler.
 */
struct rdma_nldev_op {
	unsigned short op;
	unsigned char caps;
	const struct nla_attr_spec *attrs;
	unsigned int n_attrs;
	const struct nla_attr_spec *dump_attrs;
	unsigned int n_dump_attrs;
};

extern const struct rdma_nldev_op rdma_nldev_ops[];
extern const size_t rdma_nldev_ops_n;

const struct rdma_nldev_op *rdma_nldev_lookup(unsigned short nlmsg_type);

/*
 * The attributes an xfrm request of nlmsg_type draws from, the ones its
 * doit reads, or with dump set its dump's, with their count in *nr_out; an
 * empty table for a handler that reads none, and NULL for a type with no
 * doit.  Defined in msg-xfrm.c.
 */
const struct nla_attr_spec *xfrm_type_attrs(unsigned short nlmsg_type,
					    bool dump, size_t *nr_out);

/*
 * Per-rtnetlink-group attribute payload builders.  Defined in
 * msg-rtnl-{route,link,neigh,tc,payloads}.c, dispatched from the
 * gen_rta_payload switch in msg-attr-random.c.  Each generator returns
 * the payload length it wrote into p, or 0 to signal "fall back to a
 * random blob".
 */
size_t gen_rta_route_payload(unsigned char *p, size_t avail,
			     unsigned short nla_type, unsigned char family);
size_t gen_rta_link_payload(unsigned char *p, size_t avail,
			    unsigned short nla_type);
size_t gen_rta_addr_payload(unsigned char *p, size_t avail,
			    unsigned short nla_type, unsigned char family);
size_t gen_rta_neigh_payload(unsigned char *p, size_t avail,
			     unsigned short nla_type, unsigned char family);
size_t gen_rta_rule_payload(unsigned char *p, size_t avail,
			    unsigned short nla_type, unsigned char family);
size_t gen_rta_dcb_payload(unsigned char *p, size_t avail,
			   unsigned short nla_type);
size_t gen_rta_tc_payload(unsigned char *p, size_t avail,
			  unsigned short nla_type);
size_t gen_rta_nexthop_payload(unsigned char *p, size_t avail,
			       unsigned short nla_type, unsigned char family);
size_t gen_rta_netconf_payload(unsigned char *p, size_t avail,
			       unsigned short nla_type);
size_t gen_rta_mdba_payload(unsigned char *p, size_t avail,
			    unsigned short nla_type);
size_t gen_rta_vlandb_payload(unsigned char *p, size_t avail,
			      unsigned short nla_type);

/*
 * An lwtunnel encap type, as a @type_attr attribute, and the @encap_attr
 * nest of the kind it names, appended at buf+offset; returns the new
 * offset.  Defined in msg-rtnl-route.c, called from the attribute loop in
 * msg-core.c in place of a lone RTA_ENCAP, and for a device nexthop.
 */
size_t append_lwt_encap(unsigned char *buf, size_t offset, size_t buflen,
			unsigned short type_attr, unsigned short encap_attr);

/*
 * One of the shapes rtm_to_nh_config() takes for a nexthop add, header
 * flags and attributes, the message's first len bytes holding its header
 * in a buffer of cap bytes; returns the new length, or len to leave the
 * message to the random draws.  Defined in msg-rtnl-route.c, called from
 * build_one_nlmsg() in place of them.
 */
size_t append_nexthop_shape(struct nlmsghdr *nlh, size_t len, size_t cap);

/*
 * A matchall filter carrying actions, KIND and OPTIONS, for a filter add
 * whose header is the message's first len bytes in a buffer of cap bytes;
 * returns the new length, or len to leave the message to the random
 * draws.  Defined in tc/cls.c, called from build_one_nlmsg() in place
 * of them.
 */
size_t append_tfilter_shape(struct nlmsghdr *nlh, size_t len, size_t cap);

/*
 * A qdisc of a kind from a table, its KIND and the OPTIONS its init()
 * parses, for a qdisc add whose header is the message's first len bytes in
 * a buffer of cap bytes; returns the new length, or len to leave the
 * message to the random draws.  Defined in tc/sch.c, called from
 * build_one_nlmsg() in place of them.
 */
size_t append_qdisc_shape(struct nlmsghdr *nlh, size_t len, size_t cap);

/*
 * An fdb or mdb flush for a bridge RTM_DELNEIGH or RTM_DELMDB that carries
 * NLM_F_BULK, header fields and attributes, the message's first len bytes
 * holding its header in a buffer of cap bytes; returns the new length, or
 * len to leave the message to the random draws.  Defined in
 * msg-rtnl-neigh.c, called from build_one_nlmsg() in place of them.
 */
size_t append_bulk_del_shape(struct nlmsghdr *nlh, size_t len, size_t cap);

/*
 * Cut each RTA_DST of an IPv4 route add or delete to its rtm_dst_len, the
 * message's first len bytes holding its header and attributes.  Defined in
 * msg-rtnl-route.c, called from build_one_nlmsg() once the attributes are
 * in.
 */
void mask_route_dst(struct nlmsghdr *nlh, size_t len);

/*
 * Give each prefix of a rule add or delete the FRA_SRC or FRA_DST address
 * fib_nl2rule() wants, the message's first len bytes holding its header
 * and attributes in a buffer of cap bytes; returns the new length.
 * Defined in msg-rtnl-route.c, called from build_one_nlmsg() once the
 * attributes are in.
 */
size_t pair_rule_prefixes(struct nlmsghdr *nlh, size_t len, size_t cap);

/*
 * Address-family picker shared by the rtnetlink body builders and the
 * sock_diag body builder.  Defined in msg-rtnl-body.c; the widened
 * linkage mirrors the descriptor-table pattern above so both TUs can
 * see the same distribution without duplicating the family list.
 */
unsigned char rand_family(void);

/*
 * Router that maps an RTM_* nlmsg_type to the correct per-group body
 * struct emitter.  Defined in msg-rtnl-body.c, called from
 * build_one_nlmsg in msg-core.c.  out_family receives the body's address
 * family byte so the attribute path can size per-family payloads
 * (RTA_DST length, etc.) consistently with the body.
 */
size_t gen_rtnl_body(unsigned char *body, unsigned short nlmsg_type,
		     size_t buflen, unsigned char *out_family);

/*
 * Per-protocol body-struct builders defined in msg-proto-body.c and
 * dispatched from build_one_nlmsg in msg-core.c.  Each writes a
 * family-specific fixed struct (genlmsghdr, nfgenmsg, xfrm_usersa_info,
 * audit_status, sock_diag_req, ...) into body and returns its length.
 * The audit builder writes raw text for some message types instead of
 * a struct; the sock_diag builder shares rand_family() with the
 * rtnetlink builders.  The genl builder also reports, in *cmd_caps,
 * the GENL_CMD_CAP_DO / GENL_CMD_CAP_DUMP bits the controller gave the
 * cmd it picked (0 when unknown); build_one_nlmsg sets the dump flags
 * from them.  It leaves the reserved word 0 unless chaos is set.  The
 * sock_diag builder reports GENL_CMD_CAP_DUMP in *caps the same way for a
 * family whose handler serves nothing but a dump, and the xfrm builder
 * the handler its GETSA body is for.  The nfnl builder takes
 * the nfgen_family a batch pins on its commands, or -1 to draw one.
 */
size_t gen_genl_body(unsigned char *body, unsigned short nlmsg_type,
		     size_t buflen, bool chaos, unsigned char *cmd_caps);
size_t gen_nfnl_body(unsigned char *body, unsigned short nlmsg_type,
		     size_t buflen, int family);
size_t gen_xfrm_body(unsigned char *body, unsigned short nlmsg_type,
		     size_t buflen, unsigned char *caps);
size_t gen_audit_body(unsigned char *body, unsigned short nlmsg_type,
		      size_t buflen);
size_t gen_sockdiag_body(unsigned char *body, unsigned short nlmsg_type,
			 size_t buflen, unsigned char *caps);

/*
 * Legacy random-payload attribute path.  Defined in msg-attr-random.c
 * and dispatched from iter_nlmsg_attr in msg-core.c for families without a
 * curated nla_attr_spec table (NETLINK_ROUTE plus anything unknown).
 * append_nlattr() writes one flat nlattr; append_nested_attr_container()
 * wraps 1-3 children in a NLA_F_NESTED outer attr.  Both routes size
 * per-rtnl-group structured payloads via the msg-rtnl-*.c generators
 * when the (rtnl_group, nla_type) pair is known and fall back to a
 * short random blob otherwise.
 */
size_t append_nlattr(unsigned char *buf, size_t offset, size_t buflen,
		     unsigned short nla_type_hint, unsigned char family,
		     int rtnl_group);
size_t append_nested_attr_container(unsigned char *buf, size_t offset,
				    size_t buflen,
				    unsigned short outer_type,
				    int protocol,
				    const struct nlmsghdr *nlh,
				    unsigned char body_family,
				    int rtnl_group);

/*
 * Per-rtnetlink-group attribute-type hint picker.  Defined in
 * msg-attr-random.c, called from pick_attr_hint in msg-core.c.  Draws from
 * the shared ifla_attrs / rta_attrs / ... tables in msg-tables.c plus
 * a handful of narrower per-group hint lists that live alongside
 * pick_rtnl_attr_type in msg-attr-random.c.  build_one_nlmsg() has set
 * the request's flags and written its header before the attributes, so a
 * GET's draw can follow its dump bit.
 */
unsigned short pick_rtnl_attr_type(const struct nlmsghdr *nlh);

/*
 * pick_attr_hint fans out from msg-core.c to per-family attribute-type
 * pickers; declare it here so append_nested_attr_container in
 * msg-attr-random.c can call back into it when building child
 * attributes for a NLA_F_NESTED container.
 */
unsigned short pick_attr_hint(int protocol, const struct nlmsghdr *nlh);

/*
 * Spec-driven attribute path.  Defined in msg-attr-spec.c and
 * dispatched from build_one_nlmsg / iter_nlmsg_attr in msg-core.c for
 * families with a curated nla_attr_spec table (XFRM, ctnetlink,
 * nftables, genl-ctrl, sock_diag, ...).  pick_spec_table() returns
 * the (table, count) pair for the message under construction (its nlh,
 * with the body built) or NULL to fall through to the legacy
 * random-payload path in msg-attr-random.c.
 * append_specced_nlattr() emits one attribute using that table,
 * routing NLA_KIND_NESTED and NLA_KIND_NESTED_ARRAY entries through an
 * internal 1-3 child container: one with a nest table of its own draws
 * its children from that, one without keeps them one level deep.
 * append_required_attrs() emits the entries of the table that are marked
 * required, most of the time, ahead of the random ones.  Both record in
 * *used the entries marked once that they emitted, append_required_attrs()
 * also the ones it left out, and the random draws then leave those alone;
 * a NULL used keeps no record.  A nest with a table of its own keeps one
 * for its children.
 */
const struct nla_attr_spec *pick_spec_table(int protocol,
					    const struct nlmsghdr *nlh,
					    size_t *nr_out);
size_t append_specced_nlattr(unsigned char *buf, size_t offset,
			     size_t buflen,
			     const struct nla_attr_spec *table,
			     size_t nr_specs, uint64_t *used);
size_t append_required_attrs(unsigned char *buf, size_t offset,
			     size_t buflen,
			     const struct nla_attr_spec *table,
			     size_t nr_specs, uint64_t *used);

#endif /* NET_NETLINK_MSG_INTERNAL_H */
