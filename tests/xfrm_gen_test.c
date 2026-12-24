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
#include "kernel/xfrm.h"	/* the newer XFRMA_* ids, XFRM_MAX_DEPTH */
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
	case XFRM_MSG_MIGRATE_STATE:
		return sizeof(struct trinity_xfrm_user_migrate_state);
	case XFRM_MSG_GETSADINFO:
	case XFRM_MSG_NEWSPDINFO:
	case XFRM_MSG_GETSPDINFO:	return sizeof(uint32_t);
	case XFRM_MSG_SETDEFAULT:
	case XFRM_MSG_GETDEFAULT:	return sizeof(struct xfrm_userpolicy_default);
	default:			return -1;
	}
}

#define A(attr)	(1ULL << (attr))

/*
 * The attributes each type's doit reads, from net/xfrm/xfrm_user.c and the
 * helpers it calls: verify_newsa_info(), xfrm_state_construct() and
 * xfrm_update_ae_params() for an SA add, xfrm_user_state_lookup() for an SA
 * lookup, xfrm_policy_construct() and copy_from_user_policy_type() for a
 * policy, copy_from_user_migrate() for MIGRATE, and for MIGRATE_STATE the
 * seven attributes xfrm_reject_unused_attr() lets it carry.  NEWSPDINFO's
 * are in the xfrma_spd_policy namespace.  An attribute outside its type's set is one no
 * handler looks at, or one xfrm_reject_unused_attr() refuses: SA_DIR and
 * SA_PCPU outside the few types that read them.
 */
static uint64_t xfrm_reads(unsigned short type)
{
	const uint64_t sa_add = A(XFRMA_ALG_AUTH) | A(XFRMA_ALG_AUTH_TRUNC) |
		A(XFRMA_ALG_AEAD) | A(XFRMA_ALG_CRYPT) | A(XFRMA_ALG_COMP) |
		A(XFRMA_ENCAP) | A(XFRMA_SEC_CTX) | A(XFRMA_LTIME_VAL) |
		A(XFRMA_REPLAY_VAL) | A(XFRMA_REPLAY_THRESH) |
		A(XFRMA_ETIMER_THRESH) | A(XFRMA_COADDR) | A(XFRMA_MARK) |
		A(XFRMA_TFCPAD) | A(XFRMA_REPLAY_ESN_VAL) |
		A(XFRMA_SA_EXTRA_FLAGS) | A(XFRMA_OFFLOAD_DEV) |
		A(XFRMA_SET_MARK) | A(XFRMA_SET_MARK_MASK) | A(XFRMA_IF_ID) |
		A(XFRMA_MTIMER_THRESH) | A(XFRMA_SA_DIR) |
		A(XFRMA_NAT_KEEPALIVE_INTERVAL) | A(XFRMA_SA_PCPU) |
		A(XFRMA_IPTFS_DROP_TIME) | A(XFRMA_IPTFS_REORDER_WINDOW) |
		A(XFRMA_IPTFS_DONT_FRAG) | A(XFRMA_IPTFS_INIT_DELAY) |
		A(XFRMA_IPTFS_MAX_QSIZE) | A(XFRMA_IPTFS_PKT_SIZE);
	const uint64_t policy_lookup = A(XFRMA_POLICY_TYPE) | A(XFRMA_IF_ID) |
		A(XFRMA_MARK) | A(XFRMA_SEC_CTX);
	const uint64_t policy_add = A(XFRMA_SEC_CTX) | A(XFRMA_TMPL) |
		A(XFRMA_POLICY_TYPE) | A(XFRMA_MARK) | A(XFRMA_IF_ID) |
		A(XFRMA_OFFLOAD_DEV);

	switch (type) {
	case XFRM_MSG_NEWSA:
	case XFRM_MSG_UPDSA:		return sa_add;
	case XFRM_MSG_DELSA:
	case XFRM_MSG_GETSA:		return A(XFRMA_MARK) | A(XFRMA_SRCADDR);
	case XFRM_MSG_NEWPOLICY:
	case XFRM_MSG_UPDPOLICY:	return policy_add;
	case XFRM_MSG_DELPOLICY:
	case XFRM_MSG_GETPOLICY:
	case XFRM_MSG_POLEXPIRE:	return policy_lookup;
	case XFRM_MSG_ALLOCSPI:		return A(XFRMA_MARK) | A(XFRMA_IF_ID) |
					       A(XFRMA_SA_DIR) | A(XFRMA_SA_PCPU);
	case XFRM_MSG_ACQUIRE:		return policy_add | A(XFRMA_SA_PCPU);
	case XFRM_MSG_EXPIRE:
	case XFRM_MSG_GETAE:		return A(XFRMA_MARK);
	case XFRM_MSG_FLUSHPOLICY:	return A(XFRMA_POLICY_TYPE);
	case XFRM_MSG_NEWAE:		return A(XFRMA_REPLAY_VAL) |
					       A(XFRMA_REPLAY_ESN_VAL) |
					       A(XFRMA_LTIME_VAL) |
					       A(XFRMA_ETIMER_THRESH) |
					       A(XFRMA_REPLAY_THRESH) |
					       A(XFRMA_MARK) |
					       A(XFRMA_MTIMER_THRESH);
	case XFRM_MSG_MIGRATE:		return A(XFRMA_MIGRATE) |
					       A(XFRMA_KMADDRESS) |
					       A(XFRMA_POLICY_TYPE) |
					       A(XFRMA_ENCAP) | A(XFRMA_IF_ID) |
					       A(XFRMA_OFFLOAD_DEV);
	case XFRM_MSG_NEWSPDINFO:	return A(XFRMA_SPD_IPV4_HTHRESH) |
					       A(XFRMA_SPD_IPV6_HTHRESH);
	case XFRM_MSG_MIGRATE_STATE:	return A(XFRMA_MARK) | A(XFRMA_ENCAP) |
					       A(XFRMA_OFFLOAD_DEV) |
					       A(XFRMA_SET_MARK) |
					       A(XFRMA_SET_MARK_MASK) |
					       A(XFRMA_MTIMER_THRESH) |
					       A(XFRMA_NAT_KEEPALIVE_INTERVAL);
	default:			return 0;
	}
}

/*
 * Whether every attribute of a message whose header is hdrlen bytes is in
 * reads, the set its type's doit reads.
 */
static bool attrs_read(const struct nlmsghdr *nlh, size_t hdrlen,
		       uint64_t reads)
{
	const unsigned char *p;
	size_t len;

	if (nlh->nlmsg_len < NLMSG_SPACE(hdrlen))
		return true;
	p = (const unsigned char *) NLMSG_DATA(nlh) + NLMSG_ALIGN(hdrlen);
	len = nlh->nlmsg_len - NLMSG_SPACE(hdrlen);
	while (len >= NLA_HDRLEN) {
		const struct nlattr *nla = (const struct nlattr *) p;
		unsigned int type = nla->nla_type & NLA_TYPE_MASK;
		size_t total;

		if (nla->nla_len < NLA_HDRLEN || nla->nla_len > len)
			return false;
		if (type >= 64 || !(reads & A(type)))
			return false;
		total = NLA_ALIGN(nla->nla_len);
		if (total >= len)
			break;
		p += total;
		len -= total;
	}
	return true;
}

/*
 * The length xfrma_policy holds each request attribute to: a struct's
 * size, the least an NLA_UNSPEC with a .len takes, or a typed scalar's
 * width.  0 is an attribute no request carries.  NEWSPDINFO's, from
 * xfrma_spd_policy, are a struct xfrmu_spdhthresh each.
 */
static size_t policy_len(unsigned short type, unsigned int attr)
{
	if (type == XFRM_MSG_NEWSPDINFO)
		return sizeof(struct xfrmu_spdhthresh);

	switch (attr) {
	case XFRMA_ALG_AUTH:
	case XFRMA_ALG_CRYPT:
	case XFRMA_ALG_COMP:		return sizeof(struct xfrm_algo);
	case XFRMA_ALG_AUTH_TRUNC:	return sizeof(struct xfrm_algo_auth);
	case XFRMA_ALG_AEAD:		return sizeof(struct xfrm_algo_aead);
	case XFRMA_ENCAP:		return sizeof(struct xfrm_encap_tmpl);
	case XFRMA_TMPL:		return sizeof(struct xfrm_user_tmpl);
	case XFRMA_SEC_CTX:		return sizeof(struct xfrm_user_sec_ctx);
	case XFRMA_LTIME_VAL:		return sizeof(struct xfrm_lifetime_cur);
	case XFRMA_REPLAY_VAL:		return sizeof(struct xfrm_replay_state);
	case XFRMA_SRCADDR:
	case XFRMA_COADDR:		return sizeof(xfrm_address_t);
	case XFRMA_POLICY_TYPE:		return sizeof(struct xfrm_userpolicy_type);
	case XFRMA_MIGRATE:		return sizeof(struct xfrm_user_migrate);
	case XFRMA_KMADDRESS:		return sizeof(struct xfrm_user_kmaddress);
	case XFRMA_MARK:		return sizeof(struct xfrm_mark);
	case XFRMA_ADDRESS_FILTER:	return sizeof(struct xfrm_address_filter);
	case XFRMA_PROTO:		return sizeof(uint8_t);
	case XFRMA_REPLAY_ESN_VAL:	return sizeof(struct xfrm_replay_state_esn);
	case XFRMA_OFFLOAD_DEV:		return sizeof(struct xfrm_user_offload);
	case XFRMA_SA_DIR:		return sizeof(uint8_t);
	case XFRMA_IPTFS_REORDER_WINDOW: return sizeof(uint16_t);
	case XFRMA_IPTFS_DONT_FRAG:	return 0;
	case XFRMA_REPLAY_THRESH:
	case XFRMA_ETIMER_THRESH:
	case XFRMA_TFCPAD:
	case XFRMA_SA_EXTRA_FLAGS:
	case XFRMA_SET_MARK:
	case XFRMA_SET_MARK_MASK:
	case XFRMA_IF_ID:
	case XFRMA_MTIMER_THRESH:
	case XFRMA_NAT_KEEPALIVE_INTERVAL:
	case XFRMA_SA_PCPU:
	case XFRMA_IPTFS_DROP_TIME:
	case XFRMA_IPTFS_INIT_DELAY:
	case XFRMA_IPTFS_MAX_QSIZE:
	case XFRMA_IPTFS_PKT_SIZE:	return sizeof(uint32_t);
	default:			return 0;
	}
}

/*
 * The algorithms net/xfrm/xfrm_algo.c lists for each ALG attribute, by
 * the name attach_one_algo() and its kin look up, with the ICV width in
 * bits each takes: the most attach_auth_trunc() allows an AUTH_TRUNC's
 * alg_trunc_len, and the lengths xfrm_aead_get_byname() matches an AEAD's
 * alg_icv_len against.
 */
static const struct alg_desc {
	unsigned int attr;
	const char *name;
	unsigned int icv_bits[3];
} algs[] = {
	{ XFRMA_ALG_AUTH, "digest_null", { 0 } },
	{ XFRMA_ALG_AUTH, "hmac(md5)", { 128 } },
	{ XFRMA_ALG_AUTH, "hmac(sha1)", { 160 } },
	{ XFRMA_ALG_AUTH, "hmac(sha256)", { 256 } },
	{ XFRMA_ALG_AUTH, "hmac(sha384)", { 384 } },
	{ XFRMA_ALG_AUTH, "hmac(sha512)", { 512 } },
	{ XFRMA_ALG_AUTH, "xcbc(aes)", { 128 } },
	{ XFRMA_ALG_AUTH, "cmac(aes)", { 128 } },
	{ XFRMA_ALG_AUTH, "hmac(sm3)", { 256 } },
	{ XFRMA_ALG_CRYPT, "ecb(cipher_null)", { 0 } },
	{ XFRMA_ALG_CRYPT, "cbc(des)", { 0 } },
	{ XFRMA_ALG_CRYPT, "cbc(des3_ede)", { 0 } },
	{ XFRMA_ALG_CRYPT, "cbc(cast5)", { 0 } },
	{ XFRMA_ALG_CRYPT, "cbc(blowfish)", { 0 } },
	{ XFRMA_ALG_CRYPT, "cbc(aes)", { 0 } },
	{ XFRMA_ALG_CRYPT, "cbc(serpent)", { 0 } },
	{ XFRMA_ALG_CRYPT, "cbc(camellia)", { 0 } },
	{ XFRMA_ALG_CRYPT, "cbc(twofish)", { 0 } },
	{ XFRMA_ALG_CRYPT, "rfc3686(ctr(aes))", { 0 } },
	{ XFRMA_ALG_CRYPT, "cbc(sm4)", { 0 } },
	{ XFRMA_ALG_COMP, "deflate", { 0 } },
	{ XFRMA_ALG_COMP, "lzs", { 0 } },
	{ XFRMA_ALG_COMP, "lzjh", { 0 } },
	{ XFRMA_ALG_AEAD, "rfc4106(gcm(aes))", { 64, 96, 128 } },
	{ XFRMA_ALG_AEAD, "rfc4309(ccm(aes))", { 64, 96, 128 } },
	{ XFRMA_ALG_AEAD, "rfc4543(gcm(aes))", { 128 } },
	{ XFRMA_ALG_AEAD, "rfc7539esp(chacha20,poly1305)", { 128 } },
};

/*
 * Whether an ALG attribute's payload is one the kernel takes: a name its
 * list holds, NUL-terminated inside alg_name, a payload as long as the
 * struct and the alg_key_len bits of key after it (xfrm_alg_len() and its
 * kin), and for AUTH_TRUNC a truncation within the algorithm's ICV, for
 * AEAD an ICV length it is listed with.
 */
static bool alg_taken(unsigned int attr, const unsigned char *p,
		      size_t payload)
{
	const unsigned int list = attr == XFRMA_ALG_AUTH_TRUNC ?
				  XFRMA_ALG_AUTH : attr;
	size_t hdr = attr == XFRMA_ALG_AUTH_TRUNC ? sizeof(struct xfrm_algo_auth) :
		     attr == XFRMA_ALG_AEAD ? sizeof(struct xfrm_algo_aead) :
		     sizeof(struct xfrm_algo);
	struct xfrm_algo_auth alg;
	unsigned int i, j;

	if (payload < hdr)
		return false;
	memset(&alg, 0, sizeof(alg));
	memcpy(&alg, p, hdr);
	if (memchr(alg.alg_name, '\0', sizeof(alg.alg_name)) == NULL ||
	    payload < hdr + (alg.alg_key_len + 7) / 8)
		return false;
	for (i = 0; i < sizeof(algs) / sizeof(algs[0]); i++) {
		if (algs[i].attr != list || strcmp(algs[i].name, alg.alg_name))
			continue;
		if (attr == XFRMA_ALG_AUTH_TRUNC)
			return alg.alg_trunc_len <= algs[i].icv_bits[0] &&
			       alg.alg_trunc_len / 8 <= 64;
		if (attr != XFRMA_ALG_AEAD)
			return true;
		for (j = 0; j < 3; j++)
			if (algs[i].icv_bits[j] &&
			    alg.alg_trunc_len == algs[i].icv_bits[j])
				return true;
		return false;
	}
	return false;
}

struct attr_lens {
	unsigned int attrs[64], taken[64];	/* by id: at the policy's length */
	unsigned int dirs, dirs_taken;		/* SA_DIR, IN or OUT */
	unsigned int arrays, arrays_whole;	/* TMPL and MIGRATE, 1-6 whole */
	unsigned int algs, algs_taken;		/* the ALG structs */
};

/*
 * Tally each attribute of a request whose header is hdrlen bytes against
 * the length its policy takes.  copy_from_user_tmpl() and
 * copy_from_user_migrate() read TMPL and MIGRATE as arrays of their struct,
 * as many as the length holds and XFRM_MAX_DEPTH at most.
 */
static void tally_attr_lens(struct attr_lens *t, const struct nlmsghdr *nlh,
			    size_t hdrlen)
{
	const unsigned char *p;
	size_t len;

	if (nlh->nlmsg_len < NLMSG_SPACE(hdrlen))
		return;
	p = (const unsigned char *) NLMSG_DATA(nlh) + NLMSG_ALIGN(hdrlen);
	len = nlh->nlmsg_len - NLMSG_SPACE(hdrlen);
	while (len >= NLA_HDRLEN) {
		const struct nlattr *nla = (const struct nlattr *) p;
		unsigned int attr = nla->nla_type & NLA_TYPE_MASK;
		size_t payload, want, total;

		if (nla->nla_len < NLA_HDRLEN || nla->nla_len > len || attr >= 64)
			return;
		payload = nla->nla_len - NLA_HDRLEN;
		want = policy_len(nlh->nlmsg_type, attr);
		t->attrs[attr]++;
		t->taken[attr] += payload >= want;
		if (nlh->nlmsg_type != XFRM_MSG_NEWSPDINFO &&
		    attr == XFRMA_SA_DIR && payload == 1) {
			t->dirs++;
			t->dirs_taken += p[NLA_HDRLEN] == XFRM_SA_DIR_IN ||
					 p[NLA_HDRLEN] == XFRM_SA_DIR_OUT;
		}
		if (nlh->nlmsg_type != XFRM_MSG_NEWSPDINFO &&
		    (attr == XFRMA_ALG_AUTH || attr == XFRMA_ALG_CRYPT ||
		     attr == XFRMA_ALG_COMP || attr == XFRMA_ALG_AUTH_TRUNC ||
		     attr == XFRMA_ALG_AEAD)) {
			t->algs++;
			t->algs_taken += alg_taken(attr, p + NLA_HDRLEN,
						   payload);
		}
		if (nlh->nlmsg_type != XFRM_MSG_NEWSPDINFO &&
		    (attr == XFRMA_TMPL || attr == XFRMA_MIGRATE)) {
			t->arrays++;
			t->arrays_whole += payload % want == 0 &&
					   payload / want >= 1 &&
					   payload / want <= XFRM_MAX_DEPTH;
		}
		total = NLA_ALIGN(nla->nla_len);
		if (total >= len)
			return;
		p += total;
		len -= total;
	}
}

/*
 * xfrm_user_rcv_msg() hands a GETSA or GETPOLICY with a dump bit to the
 * dump before its own parse.  xfrm_dump_sa() parses the attributes itself,
 * from straight after the nlmsghdr, and reads only ADDRESS_FILTER and
 * PROTO; the policy dump parses nothing.
 */
static bool is_dump(const struct nlmsghdr *nlh)
{
	return (nlh->nlmsg_type == XFRM_MSG_GETSA ||
		nlh->nlmsg_type == XFRM_MSG_GETPOLICY) &&
	       (nlh->nlmsg_flags & NLM_F_DUMP);
}

static long request_hdrlen(const struct nlmsghdr *nlh)
{
	if (is_dump(nlh) && nlh->nlmsg_type == XFRM_MSG_GETSA)
		return 0;
	return xfrm_hdrlen(nlh->nlmsg_type);
}

static uint64_t request_reads(const struct nlmsghdr *nlh)
{
	if (is_dump(nlh))
		return nlh->nlmsg_type == XFRM_MSG_GETSA ?
		       A(XFRMA_ADDRESS_FILTER) | A(XFRMA_PROTO) : 0;
	return xfrm_reads(nlh->nlmsg_type);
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
	unsigned int read[NR_TYPES];	/* ... each one its doit reads */
	unsigned int migrate, migrate_inet;	/* MIGRATE, its selector inet */
	unsigned int mstate, mstate_taken;	/* MIGRATE_STATE, its header taken */
	unsigned int getsa, getsa_dumps;	/* GETSA, with a dump bit */
	unsigned int filters, filters_taken;	/* a dump's ADDRESS_FILTER, taken */
	struct attr_lens lens;
};

/*
 * The ADDRESS_FILTERs of a GETSA dump, whose attributes start straight
 * after the nlmsghdr: xfrm_dump_sa() refuses one with a prefix longer
 * than an address's 128 bits.
 */
static void tally_filters(struct tallies *t, const struct nlmsghdr *nlh)
{
	const unsigned char *p = (const unsigned char *) NLMSG_DATA(nlh);
	size_t len = nlh->nlmsg_len - NLMSG_HDRLEN;

	while (len >= NLA_HDRLEN) {
		const struct nlattr *nla = (const struct nlattr *) p;
		size_t total;

		if (nla->nla_len < NLA_HDRLEN || nla->nla_len > len)
			return;
		if ((nla->nla_type & NLA_TYPE_MASK) == XFRMA_ADDRESS_FILTER &&
		    nla->nla_len >= NLA_HDRLEN + sizeof(struct xfrm_address_filter)) {
			struct xfrm_address_filter f;

			memcpy(&f, p + NLA_HDRLEN, sizeof(f));
			t->filters++;
			t->filters_taken += f.splen <= 128 && f.dplen <= 128;
		}
		total = NLA_ALIGN(nla->nla_len);
		if (total >= len)
			return;
		p += total;
		len -= total;
	}
}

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
		hdrlen = request_hdrlen(nlh);
		if (hdrlen >= 0 && attrs_follow(nlh, hdrlen)) {
			t->whole[i]++;
			t->read[i] += attrs_read(nlh, hdrlen,
						 request_reads(nlh));
			tally_attr_lens(&t->lens, nlh, hdrlen);
			if (is_dump(nlh) && nlh->nlmsg_type == XFRM_MSG_GETSA)
				tally_filters(t, nlh);
		}
		if (nlh->nlmsg_type == XFRM_MSG_GETSA) {
			t->getsa++;
			t->getsa_dumps += is_dump(nlh);
		}
		if (nlh->nlmsg_type == XFRM_MSG_MIGRATE_STATE &&
		    nlh->nlmsg_len >= NLMSG_LENGTH(sizeof(struct trinity_xfrm_user_migrate_state))) {
			const struct trinity_xfrm_user_migrate_state *um =
				NLMSG_DATA(nlh);

			t->mstate++;
			t->mstate_taken += um->id.spi != 0 && um->reserved == 0 &&
				!(um->flags & ~TRINITY_XFRM_MIGRATE_STATE_FLAGS) &&
				(um->id.family == AF_INET ||
				 um->id.family == AF_INET6) &&
				um->new_family == um->id.family;
		}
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
 * every one so, and the attributes it appends are whole.  A GETSA dump
 * carries none, and the one GETSA in ten whose flags are a random word
 * disagrees with its body about the dump bit half the time.
 */
static void expect_headers(const struct tallies *t)
{
	unsigned int i;

	for (i = 0; i < NR_TYPES; i++) {
		unsigned short type = XFRM_MSG_BASE + i;

		if (xfrm_hdrlen(type) < 0)
			continue;
		expect_fraction(t->whole[i], t->msgs[i],
				type == XFRM_MSG_GETSA ? 0.93 : 0.99, 1.0,
				type_name(type),
				"xfrm: a request does not carry its type's header and then its attributes");
	}
}

/*
 * Each type with a doit draws its attributes from the ones that doit
 * reads, and a type whose doit reads none carries none.  The odd miss is a
 * batch whose first message's corrupted length runs over the next.
 */
static void expect_attrs_read(const struct tallies *t)
{
	unsigned int i;

	for (i = 0; i < NR_TYPES; i++) {
		unsigned short type = XFRM_MSG_BASE + i;

		if (xfrm_hdrlen(type) < 0)
			continue;
		expect_fraction(t->read[i], t->whole[i], 0.995, 1.0,
				type_name(type),
				"xfrm: a request carries an attribute its doit does not read");
	}
}

/*
 * nlmsg_parse_deprecated() refuses the whole request for one attribute
 * shorter than xfrma_policy's length for it, so every attribute is at
 * least that long but the one in eight the TMPL and MIGRATE arrays leave as
 * random bytes, which are still as long as one element.  SA_DIR, an
 * NLA_POLICY_RANGE past the policy's strict_start_type, is IN or OUT but
 * the one draw in eight left random.  TMPL and MIGRATE are whole arrays
 * seven times in eight, and so is each ALG struct one the kernel takes:
 * an algorithm its list names, with the key its alg_key_len counts after
 * it and a truncation or ICV length the algorithm allows.
 */
static void expect_attr_lens(const struct attr_lens *t)
{
	unsigned int attr;

	for (attr = 0; attr < 64; attr++) {
		char what[32];

		if (t->attrs[attr] < 500)
			continue;
		snprintf(what, sizeof(what), "XFRMA id %u", attr);
		expect_fraction(t->taken[attr], t->attrs[attr], 0.995, 1.0, what,
				"xfrm: an attribute is shorter than xfrma_policy takes");
	}
	expect_fraction(t->dirs_taken, t->dirs, 0.84, 0.95, "XFRMA_SA_DIR",
			"xfrm: an XFRMA_SA_DIR is not IN or OUT seven times in eight");
	expect_fraction(t->arrays_whole, t->arrays, 0.84, 0.95,
			"XFRMA_TMPL and XFRMA_MIGRATE",
			"xfrm: a TMPL or MIGRATE is not a whole array of its structs seven times in eight");
	expect_fraction(t->algs_taken, t->algs, 0.84, 0.95, "the ALG structs",
			"xfrm: an ALG struct is not one the kernel takes seven times in eight");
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

/*
 * The builder sends half the GETSAs as dumps, but for the one in ten
 * whose flags are a random word, and those have a dump bit three times in
 * four.  A dump's ADDRESS_FILTER keeps its prefixes within its family's
 * address but the one in eight left random.
 */
static void expect_getsa_dump(const struct tallies *t)
{
	expect_fraction(t->getsa_dumps, t->getsa, 0.45, 0.60, "XFRM_MSG_GETSA",
			"xfrm: GETSA is not a dump half the time");
	expect_fraction(t->filters_taken, t->filters, 0.84, 0.95,
			"XFRMA_ADDRESS_FILTER",
			"xfrm: a GETSA dump's ADDRESS_FILTER is not one xfrm_dump_sa() takes seven times in eight");
}

/*
 * NEWSADINFO, MAPPING and REPORT have no doit, which xfrm_user_rcv_msg()
 * answers -EINVAL once the parse is done, so the builder sends them one
 * request in sixteen of those whose type it picks, 0.06 of them all.
 */
static void expect_nodoit_share(const struct tallies *t)
{
	unsigned int all = 0, nodoit, i;

	for (i = 0; i < NR_TYPES; i++)
		all += t->msgs[i];
	nodoit = t->msgs[XFRM_MSG_NEWSADINFO - XFRM_MSG_BASE] +
		 t->msgs[XFRM_MSG_MAPPING - XFRM_MSG_BASE] +
		 t->msgs[XFRM_MSG_REPORT - XFRM_MSG_BASE];
	expect_fraction(nodoit, all, 0.045, 0.075,
			"NEWSADINFO, MAPPING and REPORT",
			"xfrm: the types with no doit are not one request in sixteen");
}

/*
 * xfrm_do_migrate_state() refuses an SPI of 0, a nonzero reserved word and
 * a flag past CLEAR_OFFLOAD and UPDATE_H2H_SEL, then looks the SA up by the
 * id's family; the builder keeps all of that, and the new family the id's,
 * but for the one header in eight it leaves random.
 */
static void expect_migrate_state(const struct tallies *t)
{
	expect_fraction(t->mstate_taken, t->mstate, 0.84, 0.95,
			"XFRM_MSG_MIGRATE_STATE",
			"xfrm: a MIGRATE_STATE header is not one xfrm_do_migrate_state() takes seven times in eight");
}

void xfrm_gen_self_check(void);
void xfrm_gen_self_check(void)
{
	static struct tallies t;

	run_rounds(&t);
	expect_headers(&t);
	expect_attrs_read(&t);
	expect_attr_lens(&t.lens);
	expect_migrate(&t);
	expect_migrate_state(&t);
	expect_nodoit_share(&t);
	expect_getsa_dump(&t);
}
