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

#include "debug.h"		/* BUG */
#include "socketinfo.h"		/* struct socket_triplet */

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

struct tallies {
	struct req_protocol destroy_protocol;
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

		if (nlh->nlmsg_type == SOCK_DESTROY)
			tally_req_protocol(&t->destroy_protocol, nlh,
					   sizeof(struct inet_diag_req_v2));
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
}
