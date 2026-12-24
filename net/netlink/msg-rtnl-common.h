/*
 * msg-rtnl-common.h
 *
 * Shared helpers (rand_ipv4, rand_ipv6, start_nlattr,
 * build_nested_attrs) used by the per-family rtnetlink payload
 * builders in msg-rtnl-{route,link,neigh,tc,payloads}.c, defined in
 * msg-rtnl-common.c.  This header is private to the msg-rtnl-* TUs —
 * do not include it from anywhere else.
 */

#ifndef NET_NETLINK_MSG_RTNL_COMMON_H
#define NET_NETLINK_MSG_RTNL_COMMON_H

#include <stdbool.h>
#include <stddef.h>
#include <netinet/in.h>
#include <linux/netlink.h>
#include <linux/types.h>

/*
 * A nexthop's id is 1 to NH_IDS and a group's the next NH_IDS, and a
 * group's members are nexthops, so a group names what earlier adds made,
 * as an NDA_NH_ID does.
 */
#define NH_IDS		8

/*
 * Generate random IPv4 address, biased toward useful values.
 */
__u32 rand_ipv4(void);

/*
 * Generate random IPv6 address.
 */
void rand_ipv6(struct in6_addr *addr);

/*
 * Write an nlattr header at buf+offset. Returns pointer past the header,
 * or NULL if there's not enough room. Caller fills the payload.
 * After filling, caller must update nla_len if known, and advance offset
 * by NLA_ALIGN(nla_len).
 */
struct nlattr *start_nlattr(unsigned char *buf, size_t offset,
			    size_t buflen, unsigned short nla_type,
			    size_t payload_len);

/*
 * Write a whole nlattr, header and len bytes of data, at buf + *off and
 * advance *off past it.  Returns false, writing nothing, if it does not
 * fit in cap.
 */
bool put_nlattr(unsigned char *buf, size_t *off, size_t cap,
		unsigned short type, const void *data, size_t len);

/*
 * Per-attribute descriptor used by build_nested_attrs().  Each entry
 * pairs an nlattr type with the exact payload width the kernel's
 * nla_policy for that attribute expects.  build_nested_attrs() emits
 * that exact width 31/32 of the time; the remaining 1/32 deliberately
 * uses a random width to exercise the strict-length validation path in
 * validate_nla().
 */
struct nlattr_width {
	unsigned short type;
	unsigned short width;   /* exact kernel-expected payload bytes */
	unsigned int   min_val; /* if > 0, clamp u32 payload to >= min_val */
};

/*
 * Build a chain of nested sub-attributes inside a buffer.
 * Returns the total length of the nested chain (unaligned).
 * This is used for containers like RTA_METRICS, IFLA_LINKINFO, IFLA_AF_SPEC.
 */
size_t build_nested_attrs(unsigned char *buf, size_t buflen,
			  const struct nlattr_width *attrs,
			  size_t nr_types, int max_depth);

#endif /* NET_NETLINK_MSG_RTNL_COMMON_H */
