/*
 * Self-check for the xfrm request builder.  netlink_gen_msg() runs for
 * NETLINK_XFRM, and each lone request is held to a model, written from
 * net/xfrm/xfrm_user.c, of what xfrm_user_rcv_msg() parses: the header
 * xfrm_msg_min[] sizes for its type, after which nlmsg_parse_deprecated()
 * reads the attributes from four-byte alignment.  No netlink socket is
 * opened.
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <linux/netlink.h>
#include <linux/xfrm.h>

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

/* Room for every type from XFRM_MSG_BASE on. */
#define NR_TYPES	64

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

/*
 * The header xfrm_msg_min[] gives the types with a doit, or -1 for the
 * rest, whose requests xfrm_user_rcv_msg() refuses whatever they hold.
 */
static long xfrm_hdrlen(unsigned short type)
{
	switch (type) {
	case XFRM_MSG_NEWSA:
	case XFRM_MSG_UPDSA:		return sizeof(struct xfrm_usersa_info);
	case XFRM_MSG_DELSA:
	case XFRM_MSG_GETSA:		return sizeof(struct xfrm_usersa_id);
	case XFRM_MSG_NEWPOLICY:
	case XFRM_MSG_UPDPOLICY:	return sizeof(struct xfrm_userpolicy_info);
	case XFRM_MSG_DELPOLICY:
	case XFRM_MSG_GETPOLICY:	return sizeof(struct xfrm_userpolicy_id);
	case XFRM_MSG_ALLOCSPI:		return sizeof(struct xfrm_userspi_info);
	case XFRM_MSG_ACQUIRE:		return sizeof(struct xfrm_user_acquire);
	case XFRM_MSG_EXPIRE:		return sizeof(struct xfrm_user_expire);
	case XFRM_MSG_POLEXPIRE:	return sizeof(struct xfrm_user_polexpire);
	case XFRM_MSG_FLUSHSA:		return sizeof(struct xfrm_usersa_flush);
	case XFRM_MSG_FLUSHPOLICY:	return 0;
	case XFRM_MSG_NEWAE:
	case XFRM_MSG_GETAE:		return sizeof(struct xfrm_aevent_id);
	case XFRM_MSG_MIGRATE:		return sizeof(struct xfrm_userpolicy_id);
	case XFRM_MSG_GETSADINFO:
	case XFRM_MSG_NEWSPDINFO:
	case XFRM_MSG_GETSPDINFO:	return sizeof(uint32_t);
	case XFRM_MSG_SETDEFAULT:
	case XFRM_MSG_GETDEFAULT:	return sizeof(struct xfrm_userpolicy_default);
	default:			return -1;
	}
}

static const char *type_name(unsigned short type)
{
	static char name[24];

	snprintf(name, sizeof(name), "xfrm type 0x%x", type);
	return name;
}

/*
 * Whether the message holds a hdrlen-byte header and then whole attributes
 * to its end, from the four-byte boundary nlmsg_parse_deprecated() starts
 * at.  A header short of its padding leaves the attributes where the parse
 * does not look.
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

struct tallies {
	unsigned int msgs[NR_TYPES];
	unsigned int whole[NR_TYPES];	/* its header, then whole attributes */
	unsigned int migrate, migrate_inet;	/* MIGRATE, its selector inet */
};

static void run_rounds(struct tallies *t)
{
	struct socket_triplet triplet = {
		.family = PF_NETLINK,
		.type = SOCK_RAW,
		.protocol = NETLINK_XFRM,
	};
	unsigned int round;

	for (round = 0; round < ROUNDS; round++) {
		const struct nlmsghdr *nlh;
		unsigned int i;
		void *buf;
		size_t len;
		long hdrlen;

		netlink_gen_msg(&triplet, &buf, &len);
		nlh = buf;
		if (len < NLMSG_HDRLEN || len >= SMALLEST_BUFFER ||
		    NLMSG_ALIGN(nlh->nlmsg_len) != len)
			goto next;
		if (nlh->nlmsg_type < XFRM_MSG_BASE ||
		    nlh->nlmsg_type >= XFRM_MSG_BASE + NR_TYPES)
			goto next;

		i = nlh->nlmsg_type - XFRM_MSG_BASE;
		t->msgs[i]++;
		hdrlen = xfrm_hdrlen(nlh->nlmsg_type);
		if (hdrlen >= 0 && attrs_follow(nlh, hdrlen))
			t->whole[i]++;
		if (nlh->nlmsg_type == XFRM_MSG_MIGRATE &&
		    nlh->nlmsg_len >= NLMSG_LENGTH(sizeof(struct xfrm_userpolicy_id))) {
			const struct xfrm_userpolicy_id *pi = NLMSG_DATA(nlh);

			t->migrate++;
			t->migrate_inet += pi->sel.family == AF_INET ||
					   pi->sel.family == AF_INET6;
		}
next:
		free(buf);
	}
}

/*
 * Each type with a doit carries the header its xfrm_msg_min[] entry names,
 * padded to four bytes, with its attributes after it: the builder sizes
 * every one so, and the attributes it appends are whole.
 */
static void expect_headers(const struct tallies *t)
{
	unsigned int i;

	for (i = 0; i < NR_TYPES; i++) {
		unsigned short type = XFRM_MSG_BASE + i;

		if (xfrm_hdrlen(type) < 0)
			continue;
		expect_fraction(t->whole[i], t->msgs[i], 0.99, 1.0,
				type_name(type),
				"xfrm: a request does not carry its type's header and then its attributes");
	}
}

/*
 * xfrm_do_migrate() looks the policy up by the selector of the
 * xfrm_userpolicy_id it reads, whose family the builder pins to AF_INET or
 * AF_INET6 as it does a DELPOLICY's.
 */
static void expect_migrate(const struct tallies *t)
{
	expect_fraction(t->migrate_inet, t->migrate, 0.99, 1.0,
			"XFRM_MSG_MIGRATE",
			"xfrm: a MIGRATE request's selector is not for an inet family");
}

void xfrm_gen_self_check(void);
void xfrm_gen_self_check(void)
{
	static struct tallies t;

	run_rounds(&t);
	expect_headers(&t);
	expect_migrate(&t);
}
