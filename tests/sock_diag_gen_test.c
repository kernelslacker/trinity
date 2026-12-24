/*
 * Self-check for the sock_diag request builder.  netlink_gen_msg() runs for
 * NETLINK_SOCK_DIAG, and each lone request is held to a model, written from
 * the kernel, of what the handler its type reaches takes: sock_diag_rcv_msg()
 * and __sock_diag_cmd() in net/core/sock_diag.c, then inet_diag's handler and
 * its attribute parse (net/ipv4/inet_diag.c).  No netlink socket is opened.
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <linux/netlink.h>
#include <linux/sock_diag.h>
#include <linux/inet_diag.h>
#include <linux/unix_diag.h>
#include <linux/netlink_diag.h>
#include <linux/packet_diag.h>
#include <linux/vm_sockets_diag.h>
#include <linux/tipc_sockets_diag.h>
#include <linux/xdp_diag.h>
#include <linux/smc_diag.h>

#include "debug.h"		/* BUG */
#include "kernel/socket.h"	/* AF_SMC, AF_XDP */
#include "socketinfo.h"		/* struct socket_triplet */
#include "utils-macros.h"	/* ARRAY_SIZE */

void netlink_gen_msg(struct socket_triplet *triplet, void **buf, size_t *len);

#define ROUNDS		200000

/*
 * Only a lone message whose nlmsg_len is intact says where its attributes
 * end, and an attribute cut short to fit the smallest buffer is no
 * attribute the kernel takes, so the checks skip both.
 */
#define SMALLEST_BUFFER	(NLMSG_HDRLEN + 1280)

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

/* The protocols inet_diag_register() is called for: tcp_diag.c, udp_diag.c,
 * raw_diag.c, sctp/diag.c and mptcp_diag.c. */
static bool inet_diag_protocol(uint32_t protocol)
{
	switch (protocol) {
	case IPPROTO_TCP:
	case IPPROTO_UDP:
	case IPPROTO_RAW:
	case IPPROTO_SCTP:
	case IPPROTO_MPTCP:
		return true;
	default:
		return false;
	}
}

struct req_protocol {
	unsigned int attrs;	/* INET_DIAG_REQ_PROTOCOL attributes */
	unsigned int u32s;	/* ... four bytes long */
	unsigned int handled;	/* ... naming a protocol with a handler */
	unsigned int mptcp;	/* ... naming MPTCP, which no header byte can */
};

/*
 * The INET_DIAG_REQ_PROTOCOL attributes of a request whose fixed header is
 * hdrlen bytes, where inet_diag_parse_attrs() starts its walk.
 */
static void tally_req_protocol(struct req_protocol *t,
			       const struct nlmsghdr *nlh, size_t hdrlen)
{
	const unsigned char *p;
	size_t len;

	if (nlh->nlmsg_len < NLMSG_SPACE(hdrlen))
		return;
	p = (const unsigned char *) NLMSG_DATA(nlh) + NLMSG_ALIGN(hdrlen);
	len = nlh->nlmsg_len - NLMSG_SPACE(hdrlen);
	while (len >= NLA_HDRLEN) {
		const struct nlattr *nla = (const struct nlattr *) p;
		size_t total;

		if (nla->nla_len < NLA_HDRLEN || nla->nla_len > len)
			return;
		if ((nla->nla_type & NLA_TYPE_MASK) == INET_DIAG_REQ_PROTOCOL) {
			t->attrs++;
			if (nla->nla_len == NLA_HDRLEN + sizeof(uint32_t)) {
				uint32_t protocol;

				memcpy(&protocol, p + NLA_HDRLEN, sizeof(protocol));
				t->u32s++;
				t->handled += inet_diag_protocol(protocol);
				t->mptcp += protocol == IPPROTO_MPTCP;
			}
		}
		total = NLA_ALIGN(nla->nla_len);
		if (total >= len)
			return;
		p += total;
		len -= total;
	}
}

/*
 * inet_diag_parse_attrs() refuses the whole request when an
 * INET_DIAG_REQ_PROTOCOL is any length but four, and inet_diag_get_protocol()
 * takes its value over the header's sdiag_protocol, so each one has to be a
 * u32, and seven in eight name a protocol with a handler: the eighth is
 * random bytes, which the spec draws one time in eight.  A fifth of those
 * seven name MPTCP, 0.175 of them all.
 */
static void expect_req_protocol(const struct req_protocol *t)
{
	expect_fraction(t->u32s, t->attrs, 1.0, 1.0, "INET_DIAG_REQ_PROTOCOL",
			"sock_diag: an INET_DIAG_REQ_PROTOCOL is not a u32");
	expect_fraction(t->handled, t->u32s, 0.80, 0.95, "INET_DIAG_REQ_PROTOCOL",
			"sock_diag: an INET_DIAG_REQ_PROTOCOL does not name an inet_diag handler seven times in eight");
	expect_fraction(t->mptcp, t->u32s, 0.13, 0.22, "INET_DIAG_REQ_PROTOCOL",
			"sock_diag: an INET_DIAG_REQ_PROTOCOL does not name MPTCP a fifth of the time");
}

/*
 * Whether the message holds a hdrlen-byte header and then whole attributes
 * to its end: where a handler that reads that header looks for them.  A
 * header cut short leaves the attributes at the wrong offset, and makes
 * the length only by taking attribute bytes for header.
 */
static bool attrs_follow(const struct nlmsghdr *nlh, size_t hdrlen)
{
	const unsigned char *p;
	size_t len;

	if (nlh->nlmsg_len < NLMSG_SPACE(hdrlen))
		return false;
	p = (const unsigned char *) NLMSG_DATA(nlh) + NLMSG_ALIGN(hdrlen);
	len = nlh->nlmsg_len - NLMSG_SPACE(hdrlen);
	while (len >= NLA_HDRLEN) {
		const struct nlattr *nla = (const struct nlattr *) p;
		size_t total;

		if (nla->nla_len < NLA_HDRLEN || nla->nla_len > len)
			return false;
		total = NLA_ALIGN(nla->nla_len);
		if (total >= len)
			return true;
		p += total;
		len -= total;
	}
	return len == 0;
}

/*
 * The protocol inet_diag_cmd_exact() and inet_diag_dump_start() hand an
 * inet request to: the last INET_DIAG_REQ_PROTOCOL, which
 * inet_diag_get_protocol() prefers to the header's byte, or -1 when one is
 * not four bytes, which inet_diag_parse_attrs() refuses.
 */
static long inet_protocol(const struct nlmsghdr *nlh)
{
	const struct inet_diag_req_v2 *req = NLMSG_DATA(nlh);
	const unsigned char *p = (const unsigned char *) NLMSG_DATA(nlh) +
				 NLMSG_ALIGN(sizeof(*req));
	size_t len = nlh->nlmsg_len - NLMSG_SPACE(sizeof(*req));
	long protocol = req->sdiag_protocol;

	while (len >= NLA_HDRLEN) {
		const struct nlattr *nla = (const struct nlattr *) p;
		size_t total;

		if (nla->nla_len < NLA_HDRLEN || nla->nla_len > len)
			break;
		if ((nla->nla_type & NLA_TYPE_MASK) == INET_DIAG_REQ_PROTOCOL) {
			uint32_t v;

			if (nla->nla_len != NLA_HDRLEN + sizeof(v))
				return -1;
			memcpy(&v, p + NLA_HDRLEN, sizeof(v));
			protocol = v;
		}
		total = NLA_ALIGN(nla->nla_len);
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	return protocol;
}

/*
 * The families with a sock_diag handler (sock_diag_register()), the request
 * each handler_dump() wants whole, and whether it serves a request with
 * neither dump bit: inet and unix look one socket up, netlink, packet,
 * vsock, tipc and xdp answer -EOPNOTSUPP, and smc does nothing.
 */
static const struct diag_family {
	unsigned char family;
	size_t req_len;
	bool dump_only;
} diag_families[] = {
	{ AF_INET,    sizeof(struct inet_diag_req_v2),   false },
	{ AF_INET6,   sizeof(struct inet_diag_req_v2),   false },
	{ AF_UNIX,    sizeof(struct unix_diag_req),      false },
	{ AF_NETLINK, sizeof(struct netlink_diag_req),   true },
	{ AF_PACKET,  sizeof(struct packet_diag_req),    true },
	{ AF_VSOCK,   sizeof(struct vsock_diag_req),     true },
	{ AF_TIPC,    sizeof(struct tipc_sock_diag_req), true },
	{ AF_XDP,     sizeof(struct xdp_diag_req),       true },
	{ AF_SMC,     sizeof(struct smc_diag_req),       true },
};

struct by_family {
	unsigned int msgs;
	unsigned int handled;		/* naming a family with a handler */
	unsigned int whole;		/* ... its request whole, attributes after */
	unsigned int inet;		/* AF_INET or AF_INET6, whole */
	unsigned int inet_protocol;	/* ... reaching a protocol's handler */
	unsigned int inet_mptcp;	/* ... MPTCP's */
	unsigned int inet_states;	/* ... asking for every state */
	unsigned int dump_only, dump_only_dumped;	/* with a dump bit */
	unsigned int both, both_lookups;	/* inet and unix, without one */
	unsigned int packet, packet_zero;	/* sdiag_protocol 0 */
	unsigned int netlink, netlink_ok;	/* NDIAG_PROTO_ALL or a link */
};

static void tally_by_family(struct by_family *t, const struct nlmsghdr *nlh)
{
	const struct sock_diag_req *req = NLMSG_DATA(nlh);
	const struct diag_family *f = NULL;
	size_t body = nlh->nlmsg_len - NLMSG_HDRLEN;
	unsigned int i;

	t->msgs++;
	if (body < sizeof(*req))
		return;
	for (i = 0; i < ARRAY_SIZE(diag_families); i++)
		if (diag_families[i].family == req->sdiag_family)
			f = &diag_families[i];
	if (f == NULL)
		return;
	t->handled++;
	if (body < f->req_len || !attrs_follow(nlh, f->req_len))
		return;
	t->whole++;

	if (f->dump_only) {
		t->dump_only++;
		t->dump_only_dumped += (nlh->nlmsg_flags & NLM_F_DUMP) != 0;
	} else {
		t->both++;
		t->both_lookups += (nlh->nlmsg_flags & NLM_F_DUMP) == 0;
	}

	switch (f->family) {
	case AF_INET:
	case AF_INET6: {
		const struct inet_diag_req_v2 *inet = NLMSG_DATA(nlh);
		long protocol = inet_protocol(nlh);

		t->inet++;
		t->inet_protocol += protocol >= 0 && inet_diag_protocol(protocol);
		t->inet_mptcp += protocol == IPPROTO_MPTCP;
		t->inet_states += inet->idiag_states == ~0U;
		break;
	}
	case AF_PACKET:
		t->packet++;
		t->packet_zero += req->sdiag_protocol == 0;
		break;
	case AF_NETLINK:
		t->netlink++;
		t->netlink_ok += req->sdiag_protocol == NDIAG_PROTO_ALL ||
				 req->sdiag_protocol < MAX_LINKS;
		break;
	}
}

/*
 * __sock_diag_cmd() answers -ENOENT for a family with no handler, after a
 * request_module() for it, and each handler_dump() refuses a request
 * shorter than its own struct, or takes the attributes after a short one
 * for its fields.  The builder names a family with a handler
 * fifteen times in sixteen, inet half of those, and builds its request
 * whole; the sixteenth is a bare sock_diag_req with a random family, which
 * names one with a handler about once in 28.  The families whose handler
 * has no single-socket lookup get both dump bits on every request but the
 * one in ten whose flags are a random word, and those have one three times
 * in four; inet and unix, whose lookups no modifier reaches, draw the
 * NEW/DELETE modifiers that share the dump bits one time in eight, which
 * leaves 0.43 of their requests without a dump bit.  An inet request names
 * TCP, UDP, RAW or SCTP in its header, or MPTCP one time in five in an
 * INET_DIAG_REQ_PROTOCOL after it, and asks for every state seven times in
 * eight; the attribute draws that follow can name another protocol, one
 * time in eight none with a handler.  packet_diag_handler_dump() refuses a
 * nonzero sdiag_protocol and netlink's dump finds no table for one that is
 * neither NDIAG_PROTO_ALL nor below MAX_LINKS; only a bare request whose
 * attributes make up the length carries either.
 */
static void expect_by_family(const struct by_family *t)
{
	const char *what = "SOCK_DIAG_BY_FAMILY";

	expect_fraction(t->handled, t->msgs, 0.91, 0.97, what,
			"sock_diag: a BY_FAMILY request does not name a family with a handler fifteen times in sixteen");
	expect_fraction(t->whole, t->handled, 0.98, 1.0, what,
			"sock_diag: a BY_FAMILY request does not carry its handler's request whole");
	expect_fraction(t->inet, t->whole, 0.44, 0.56, what,
			"sock_diag: a BY_FAMILY request is not inet half the time");
	expect_fraction(t->dump_only_dumped, t->dump_only, 0.95, 1.0, what,
			"sock_diag: a request to a dump-only handler has no dump bit");
	expect_fraction(t->both_lookups, t->both, 0.36, 0.50, what,
			"sock_diag: inet and unix requests are not looked up one socket at a time often enough");
	expect_fraction(t->inet_protocol, t->inet, 0.85, 1.0, what,
			"sock_diag: an inet request does not reach a protocol's handler");
	expect_fraction(t->inet_mptcp, t->inet, 0.15, 0.22, what,
			"sock_diag: an inet request never reaches MPTCP's handler");
	expect_fraction(t->inet_states, t->inet, 0.80, 0.95, what,
			"sock_diag: an inet request does not ask for every state seven times in eight");
	expect_fraction(t->packet_zero, t->packet, 0.99, 1.0, what,
			"sock_diag: a packet request has a protocol packet_diag_handler_dump() refuses");
	expect_fraction(t->netlink_ok, t->netlink, 0.99, 1.0, what,
			"sock_diag: a netlink request names a protocol with no table");
}

struct destroy {
	unsigned int msgs;
	unsigned int whole;		/* an inet_diag_req_v2 whole, attributes after */
	unsigned int inet;		/* ... for AF_INET or AF_INET6 */
	unsigned int destroyable;	/* ... reaching a handler with a destroy */
};

static void tally_destroy(struct destroy *t, const struct nlmsghdr *nlh)
{
	const struct inet_diag_req_v2 *req = NLMSG_DATA(nlh);
	long protocol;

	t->msgs++;
	if (!attrs_follow(nlh, sizeof(*req)))
		return;
	t->whole++;
	if (req->sdiag_family != AF_INET && req->sdiag_family != AF_INET6)
		return;
	t->inet++;
	protocol = inet_protocol(nlh);
	t->destroyable += protocol == IPPROTO_TCP || protocol == IPPROTO_UDP ||
			  protocol == IPPROTO_RAW;
}

/*
 * __sock_diag_cmd() hands SOCK_DESTROY to the family's destroy, which only
 * inet has, and inet_diag_cmd_exact() to the protocol handler's, which only
 * TCP, UDP and RAW have; the rest answer -EOPNOTSUPP.  The builder names one
 * of those three in an inet_diag_req_v2 for AF_INET or AF_INET6, but the
 * attribute draws after it put an INET_DIAG_REQ_PROTOCOL in 0.64 of the
 * requests, and the last of them, the one inet_diag_get_protocol() takes,
 * names SCTP, MPTCP or nothing 0.475 of the time: so 0.70 reach a destroy.
 */
static void expect_destroy(const struct destroy *t)
{
	const char *what = "SOCK_DESTROY";

	expect_fraction(t->whole, t->msgs, 0.99, 1.0, what,
			"sock_diag: a SOCK_DESTROY request does not carry an inet_diag_req_v2 whole");
	expect_fraction(t->inet, t->whole, 0.99, 1.0, what,
			"sock_diag: a SOCK_DESTROY request is not for an inet family");
	expect_fraction(t->destroyable, t->inet, 0.62, 0.80, what,
			"sock_diag: a SOCK_DESTROY request does not reach a handler with a destroy");
}

struct legacy {
	unsigned int msgs;
	unsigned int whole;	/* an inet_diag_req whole, attributes after */
	unsigned int inet;	/* ... for AF_INET or AF_INET6 */
};

static void tally_legacy(struct legacy *t, const struct nlmsghdr *nlh)
{
	const struct inet_diag_req *req = NLMSG_DATA(nlh);

	t->msgs++;
	if (!attrs_follow(nlh, sizeof(*req)))
		return;
	t->whole++;
	t->inet += req->idiag_family == AF_INET ||
		   req->idiag_family == AF_INET6;
}

/*
 * sock_diag_rcv_msg() hands TCPDIAG_GETSOCK, the one legacy type it still
 * serves, to inet_diag_rcv_msg_compat(), which wants the old 60-byte struct
 * inet_diag_req whole and parses the attributes after it.  Its single-socket
 * lookup reads idiag_family, which the builder sets to AF_INET or AF_INET6.
 */
static void expect_legacy(const struct legacy *t)
{
	const char *what = "TCPDIAG_GETSOCK";

	expect_fraction(t->whole, t->msgs, 0.99, 1.0, what,
			"sock_diag: a TCPDIAG_GETSOCK request does not carry a struct inet_diag_req whole");
	expect_fraction(t->inet, t->whole, 0.99, 1.0, what,
			"sock_diag: a TCPDIAG_GETSOCK request is not for an inet family");
}

struct tallies {
	struct req_protocol destroy_protocol;
	struct destroy destroy;
	struct by_family by_family;
	struct legacy legacy;
};

static void run_rounds(struct tallies *t)
{
	struct socket_triplet triplet = {
		.family = PF_NETLINK,
		.type = SOCK_DGRAM,
		.protocol = NETLINK_SOCK_DIAG,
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

		if (nlh->nlmsg_type == SOCK_DESTROY) {
			tally_req_protocol(&t->destroy_protocol, nlh,
					   sizeof(struct inet_diag_req_v2));
			tally_destroy(&t->destroy, nlh);
		}
		else if (nlh->nlmsg_type == SOCK_DIAG_BY_FAMILY)
			tally_by_family(&t->by_family, nlh);
		else if (nlh->nlmsg_type == TCPDIAG_GETSOCK)
			tally_legacy(&t->legacy, nlh);
next:
		free(buf);
	}
}

void sock_diag_gen_self_check(void);
void sock_diag_gen_self_check(void)
{
	static struct tallies t;

	run_rounds(&t);
	expect_req_protocol(&t.destroy_protocol);
	expect_destroy(&t.destroy);
	expect_by_family(&t.by_family);
	expect_legacy(&t.legacy);
}
