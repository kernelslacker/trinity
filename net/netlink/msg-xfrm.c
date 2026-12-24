/*
 * NETLINK_XFRM request attributes (net/xfrm/xfrm_user.c).  Each type draws
 * from the attributes its doit reads: xfrm_user_rcv_msg() parses every
 * request against xfrma_policy, or NEWSPDINFO's against xfrma_spd_policy,
 * before the doit runs, and xfrm_reject_unused_attr() refuses SA_DIR and
 * SA_PCPU outside the few types that read them, so an attribute no doit
 * reads is at best ignored and at worst refuses the whole message.  The
 * parse is liberal but holds each attribute to at least xfrma_policy's
 * length, a struct's size for most, and one short attribute refuses the
 * message too.
 */

#include <sys/socket.h>
#include <netinet/in.h>
#include <linux/ipsec.h>
#include <linux/netlink.h>
#include <linux/xfrm.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>

#include "kernel/xfrm.h"	/* the newer XFRMA_* ids, XFRM_MAX_DEPTH */
#include "msg-internal.h"
#include "netlink-attrs.h"
#include "random.h"
#include "rnd.h"
#include "utils.h"		/* ARRAY_SIZE */

/*
 * TMPL and MIGRATE: an array of min_len-byte structs, as many as the
 * length holds, which copy_from_user_tmpl() and copy_from_user_migrate()
 * read and refuse past XFRM_MAX_DEPTH, the max_len / min_len of the spec.
 * The structs stay random.
 */
static size_t build_xfrm_array(unsigned char *p, size_t avail,
			       const struct nla_attr_spec *spec)
{
	size_t n = RAND_RANGE(1U, spec->max_len / spec->min_len);

	if (n * spec->min_len > avail)
		n = avail / spec->min_len;
	generate_rand_bytes(p, n * spec->min_len);
	return n * spec->min_len;
}

/*
 * The algorithms net/xfrm/xfrm_algo.c lists for each ALG attribute, under
 * the names attach_one_algo() and its kin look up (an unknown one costs a
 * crypto probe and -ENOSYS), each with a key size its transform's setkey
 * takes and, for an AUTH_TRUNC or an AEAD, a truncation or ICV length in
 * bits: within the hash's ICV for attach_auth_trunc(), one the algorithm
 * is listed with for xfrm_aead_get_byname().
 */
struct xfrm_alg_name {
	const char *name;
	unsigned char key_bytes;
	unsigned short icv_bits;
};

static const struct xfrm_alg_name xfrm_auth_algs[] = {
	{ "digest_null", 0, 0 },	{ "hmac(md5)", 16, 96 },
	{ "hmac(sha1)", 20, 96 },	{ "hmac(sha256)", 32, 128 },
	{ "hmac(sha384)", 48, 192 },	{ "hmac(sha512)", 64, 256 },
	{ "xcbc(aes)", 16, 96 },	{ "cmac(aes)", 16, 96 },
	{ "hmac(sm3)", 32, 256 },
};

static const struct xfrm_alg_name xfrm_crypt_algs[] = {
	{ "ecb(cipher_null)", 0, 0 },	{ "cbc(des)", 8, 0 },
	{ "cbc(des3_ede)", 24, 0 },	{ "cbc(cast5)", 16, 0 },
	{ "cbc(blowfish)", 16, 0 },	{ "cbc(aes)", 16, 0 },
	{ "cbc(serpent)", 32, 0 },	{ "cbc(camellia)", 32, 0 },
	{ "cbc(twofish)", 32, 0 },	{ "rfc3686(ctr(aes))", 20, 0 },
	{ "cbc(sm4)", 16, 0 },
};

static const struct xfrm_alg_name xfrm_comp_algs[] = {
	{ "deflate", 0, 0 },	{ "lzs", 0, 0 },	{ "lzjh", 0, 0 },
};

/* The key carries the salt or nonce the RFC transform takes after it. */
static const struct xfrm_alg_name xfrm_aead_algs[] = {
	{ "rfc4106(gcm(aes))", 20, 128 },
	{ "rfc4309(ccm(aes))", 19, 128 },
	{ "rfc4543(gcm(aes))", 20, 128 },
	{ "rfc7539esp(chacha20,poly1305)", 36, 128 },
};

_Static_assert(offsetof(struct xfrm_algo_aead, alg_icv_len) ==
	       offsetof(struct xfrm_algo_auth, alg_trunc_len),
	       "build_xfrm_alg() writes an AEAD's ICV length as a truncation");

/*
 * An ALG attribute: struct xfrm_algo, or the xfrm_algo_auth or
 * xfrm_algo_aead whose size min_len is, naming an algorithm of the
 * attribute's list, then the key whose length in bits alg_key_len gives,
 * which verify_one_alg() and its kin hold the attribute's length to.  One
 * key in eight is any length up to 64 bytes, still counted right, for the
 * transforms' setkey to refuse.
 */
static size_t build_xfrm_alg(unsigned char *p, size_t avail,
			     const struct nla_attr_spec *spec)
{
	const struct xfrm_alg_name *names, *alg;
	struct xfrm_algo_auth hdr;
	size_t n, key;

	switch (spec->type) {
	case XFRMA_ALG_CRYPT:
		names = xfrm_crypt_algs;
		n = ARRAY_SIZE(xfrm_crypt_algs);
		break;
	case XFRMA_ALG_COMP:
		names = xfrm_comp_algs;
		n = ARRAY_SIZE(xfrm_comp_algs);
		break;
	case XFRMA_ALG_AEAD:
		names = xfrm_aead_algs;
		n = ARRAY_SIZE(xfrm_aead_algs);
		break;
	default:
		names = xfrm_auth_algs;
		n = ARRAY_SIZE(xfrm_auth_algs);
		break;
	}
	alg = &names[rnd_modulo_u32(n)];
	key = ONE_IN(8) ? rnd_modulo_u32(65) : alg->key_bytes;
	if (spec->min_len + key > avail)
		return 0;

	/* xfrm_algo_aead's alg_icv_len sits where xfrm_algo_auth's
	 * alg_trunc_len does, and xfrm_algo stops short of both. */
	memset(&hdr, 0, sizeof(hdr));
	strncpy(hdr.alg_name, alg->name, sizeof(hdr.alg_name) - 1);
	hdr.alg_key_len = key * 8;
	hdr.alg_trunc_len = alg->icv_bits;
	memcpy(p, &hdr, spec->min_len);
	generate_rand_bytes(p + spec->min_len, key);
	return spec->min_len + key;
}

/*
 * A GETSA dump's XFRMA_ADDRESS_FILTER: xfrm_dump_sa() refuses one with a
 * prefix longer than 128 bits, and the walk matches states of the family,
 * so the prefixes stay within the family's address.
 */
static size_t build_xfrm_address_filter(unsigned char *p, size_t avail,
					const struct nla_attr_spec *spec)
{
	struct xfrm_address_filter f;
	unsigned int bits;

	(void) spec;
	if (sizeof(f) > avail)
		return 0;
	generate_rand_bytes((unsigned char *) &f, sizeof(f));
	f.family = RAND_BOOL() ? AF_INET : AF_INET6;
	bits = f.family == AF_INET ? 32 : 128;
	f.splen = rnd_modulo_u32(bits + 1);
	f.dplen = rnd_modulo_u32(bits + 1);
	memcpy(p, &f, sizeof(f));
	return sizeof(f);
}

/* A struct the policy holds to its size, which is all a doit reads. */
#define STRUCT(attr, type) \
	{ attr, NLA_KIND_BINARY, sizeof(type), sizeof(type) }
#define ARRAY(attr, type, req) \
	{ attr, NLA_KIND_BUILT, XFRM_MAX_DEPTH * sizeof(type), sizeof(type), \
	  .build = build_xfrm_array, .required = req }

/* An algorithm struct and a key of up to 64 bytes after it. */
#define ALG(attr, type) \
	{ attr, NLA_KIND_BUILT, sizeof(type) + 64, sizeof(type), \
	  .build = build_xfrm_alg }

#define ALG_AUTH	ALG(XFRMA_ALG_AUTH, struct xfrm_algo)
#define ALG_AUTH_TRUNC	ALG(XFRMA_ALG_AUTH_TRUNC, struct xfrm_algo_auth)
#define ALG_AEAD	ALG(XFRMA_ALG_AEAD, struct xfrm_algo_aead)
#define ALG_CRYPT	ALG(XFRMA_ALG_CRYPT, struct xfrm_algo)
#define ALG_COMP	ALG(XFRMA_ALG_COMP, struct xfrm_algo)
#define ENCAP		STRUCT(XFRMA_ENCAP, struct xfrm_encap_tmpl)
#define TMPL		ARRAY(XFRMA_TMPL, struct xfrm_user_tmpl, false)
/* The context string runs past the struct, ctx_len bytes of it. */
#define SEC_CTX		{ XFRMA_SEC_CTX, NLA_KIND_BINARY, 32, \
			  sizeof(struct xfrm_user_sec_ctx) }
#define LTIME_VAL	STRUCT(XFRMA_LTIME_VAL, struct xfrm_lifetime_cur)
#define REPLAY_VAL	STRUCT(XFRMA_REPLAY_VAL, struct xfrm_replay_state)
#define REPLAY_THRESH	{ XFRMA_REPLAY_THRESH,	NLA_KIND_U32,	 4 }
#define ETIMER_THRESH	{ XFRMA_ETIMER_THRESH,	NLA_KIND_U32,	 4 }
#define SRCADDR(req)	{ XFRMA_SRCADDR, NLA_KIND_BINARY, sizeof(xfrm_address_t), \
			  sizeof(xfrm_address_t), .required = req }
#define COADDR		STRUCT(XFRMA_COADDR, xfrm_address_t)
#define POLICY_TYPE	STRUCT(XFRMA_POLICY_TYPE, struct xfrm_userpolicy_type)
#define MIGRATE(req)	ARRAY(XFRMA_MIGRATE, struct xfrm_user_migrate, req)
#define KMADDRESS	STRUCT(XFRMA_KMADDRESS, struct xfrm_user_kmaddress)
#define MARK		STRUCT(XFRMA_MARK, struct xfrm_mark)
#define TFCPAD		{ XFRMA_TFCPAD,		NLA_KIND_U32,	 4 }
/* The replay bitmap runs past the struct, bmp_len words of it. */
#define REPLAY_ESN_VAL	{ XFRMA_REPLAY_ESN_VAL, NLA_KIND_BINARY, \
			  sizeof(struct xfrm_replay_state_esn) + 32, \
			  sizeof(struct xfrm_replay_state_esn) }
#define SA_EXTRA_FLAGS	{ XFRMA_SA_EXTRA_FLAGS,	NLA_KIND_U32,	 4 }
#define OFFLOAD_DEV	STRUCT(XFRMA_OFFLOAD_DEV, struct xfrm_user_offload)
#define SET_MARK	{ XFRMA_SET_MARK,	NLA_KIND_U32,	 4 }
#define SET_MARK_MASK	{ XFRMA_SET_MARK_MASK,	NLA_KIND_U32,	 4 }
#define IF_ID		{ XFRMA_IF_ID,		NLA_KIND_U32,	 4 }
#define MTIMER_THRESH	{ XFRMA_MTIMER_THRESH,	NLA_KIND_U32,	 4 }
/* NLA_POLICY_RANGE(NLA_U8, XFRM_SA_DIR_IN, XFRM_SA_DIR_OUT). */
#define SA_DIR		{ XFRMA_SA_DIR, NLA_KIND_U8_RANGE, XFRM_SA_DIR_OUT, \
			  XFRM_SA_DIR_IN }
#define NAT_KEEPALIVE	{ XFRMA_NAT_KEEPALIVE_INTERVAL, NLA_KIND_U32, 4 }
#define SA_PCPU		{ XFRMA_SA_PCPU,	NLA_KIND_U32,	 4 }

/* NEWSA and UPDSA: verify_newsa_info(), xfrm_state_construct() and
 * xfrm_update_ae_params(), with the IP-TFS mode's own init. */
static const struct nla_attr_spec xfrm_sa_add_attrs[] = {
	ALG_AUTH, ALG_AUTH_TRUNC, ALG_AEAD, ALG_CRYPT, ALG_COMP, ENCAP,
	SEC_CTX, LTIME_VAL, REPLAY_VAL, REPLAY_THRESH, ETIMER_THRESH, COADDR,
	MARK, TFCPAD, REPLAY_ESN_VAL, SA_EXTRA_FLAGS, OFFLOAD_DEV, SET_MARK,
	SET_MARK_MASK, IF_ID, MTIMER_THRESH, SA_DIR, NAT_KEEPALIVE, SA_PCPU,
	{ XFRMA_IPTFS_DROP_TIME,	NLA_KIND_U32,	4 },
	{ XFRMA_IPTFS_REORDER_WINDOW,	NLA_KIND_U16,	2 },
	{ XFRMA_IPTFS_DONT_FRAG,	NLA_KIND_FLAG,	0 },
	{ XFRMA_IPTFS_INIT_DELAY,	NLA_KIND_U32,	4 },
	{ XFRMA_IPTFS_MAX_QSIZE,	NLA_KIND_U32,	4 },
	{ XFRMA_IPTFS_PKT_SIZE,		NLA_KIND_U32,	4 },
};

/* DELSA and GETSA: xfrm_user_state_lookup(), which wants the source
 * address unless the header's protocol is ESP, AH or IPComp. */
static const struct nla_attr_spec xfrm_sa_lookup_attrs[] = {
	MARK, SRCADDR(true),
};

/* NEWPOLICY and UPDPOLICY: xfrm_policy_construct(). */
static const struct nla_attr_spec xfrm_policy_add_attrs[] = {
	SEC_CTX, TMPL, POLICY_TYPE, MARK, IF_ID, OFFLOAD_DEV,
};

/* DELPOLICY, GETPOLICY and POLEXPIRE look a policy up. */
static const struct nla_attr_spec xfrm_policy_lookup_attrs[] = {
	POLICY_TYPE, IF_ID, MARK, SEC_CTX,
};

static const struct nla_attr_spec xfrm_allocspi_attrs[] = {
	MARK, IF_ID, SA_DIR, SA_PCPU,
};

/* ACQUIRE builds a policy as NEWPOLICY does, and an SA's per-cpu id. */
static const struct nla_attr_spec xfrm_acquire_attrs[] = {
	SEC_CTX, TMPL, POLICY_TYPE, MARK, IF_ID, OFFLOAD_DEV, SA_PCPU,
};

/* EXPIRE and GETAE find an SA by its mark. */
static const struct nla_attr_spec xfrm_mark_attrs[] = {
	MARK,
};

static const struct nla_attr_spec xfrm_flushpolicy_attrs[] = {
	POLICY_TYPE,
};

/* NEWAE: xfrm_new_ae() and xfrm_update_ae_params(). */
static const struct nla_attr_spec xfrm_newae_attrs[] = {
	REPLAY_VAL, REPLAY_ESN_VAL, LTIME_VAL, ETIMER_THRESH, REPLAY_THRESH,
	MARK, MTIMER_THRESH,
};

/* MIGRATE refuses a request without XFRMA_MIGRATE. */
static const struct nla_attr_spec xfrm_migrate_attrs[] = {
	MIGRATE(true), KMADDRESS, POLICY_TYPE, ENCAP, IF_ID, OFFLOAD_DEV,
};

/* MIGRATE_STATE: the seven attributes xfrm_reject_unused_attr() lets it
 * carry, each of which xfrm_do_migrate_state() reads. */
static const struct nla_attr_spec xfrm_migrate_state_attrs[] = {
	MARK, ENCAP, OFFLOAD_DEV, SET_MARK, SET_MARK_MASK, MTIMER_THRESH,
	NAT_KEEPALIVE,
};

/* NEWSPDINFO parses against xfrma_spd_policy, whose two request
 * attributes are a struct xfrmu_spdhthresh each. */
static const struct nla_attr_spec xfrm_spdinfo_attrs[] = {
	{ XFRMA_SPD_IPV4_HTHRESH, NLA_KIND_BINARY, 2, 2 },
	{ XFRMA_SPD_IPV6_HTHRESH, NLA_KIND_BINARY, 2, 2 },
};

/*
 * xfrm_dump_sa() parses its own attributes and reads a filter of the
 * states it walks, and the protocol they are for: 0 for any,
 * IPSEC_PROTO_ANY for ESP, AH and IPComp, or one of those.
 */
static const unsigned int xfrm_dump_protos[] = {
	0, IPPROTO_ESP, IPPROTO_AH, IPPROTO_COMP, IPSEC_PROTO_ANY,
};

static const struct nla_attr_spec xfrm_sa_dump_attrs[] = {
	{ XFRMA_ADDRESS_FILTER, NLA_KIND_BUILT,
	  sizeof(struct xfrm_address_filter), sizeof(struct xfrm_address_filter),
	  .build = build_xfrm_address_filter },
	{ XFRMA_PROTO, NLA_KIND_U8_ONEOF, 0, .oneof = xfrm_dump_protos,
	  .n_oneof = ARRAY_SIZE(xfrm_dump_protos) },
};

/* FLUSHSA, GETSADINFO, GETSPDINFO, SETDEFAULT and GETDEFAULT read their
 * header alone, and the policy dump reads nothing at all. */
static const struct nla_attr_spec xfrm_no_attrs[1];

struct xfrm_op {
	unsigned short type;
	const struct nla_attr_spec *attrs;
	unsigned int n_attrs;
	const struct nla_attr_spec *dump_attrs;
	unsigned int n_dump_attrs;
};

#define OP(type, attrs)	{ type, attrs, ARRAY_SIZE(attrs) }
#define NO_ATTRS(type)	{ type, xfrm_no_attrs, 0 }

/* The types with a doit, each with what it reads. */
static const struct xfrm_op xfrm_ops[] = {
	OP(XFRM_MSG_NEWSA,		xfrm_sa_add_attrs),
	OP(XFRM_MSG_UPDSA,		xfrm_sa_add_attrs),
	OP(XFRM_MSG_DELSA,		xfrm_sa_lookup_attrs),
	{ XFRM_MSG_GETSA, xfrm_sa_lookup_attrs, ARRAY_SIZE(xfrm_sa_lookup_attrs),
	  xfrm_sa_dump_attrs, ARRAY_SIZE(xfrm_sa_dump_attrs) },
	OP(XFRM_MSG_NEWPOLICY,		xfrm_policy_add_attrs),
	OP(XFRM_MSG_UPDPOLICY,		xfrm_policy_add_attrs),
	OP(XFRM_MSG_DELPOLICY,		xfrm_policy_lookup_attrs),
	{ XFRM_MSG_GETPOLICY, xfrm_policy_lookup_attrs,
	  ARRAY_SIZE(xfrm_policy_lookup_attrs), xfrm_no_attrs, 0 },
	OP(XFRM_MSG_POLEXPIRE,		xfrm_policy_lookup_attrs),
	OP(XFRM_MSG_ALLOCSPI,		xfrm_allocspi_attrs),
	OP(XFRM_MSG_ACQUIRE,		xfrm_acquire_attrs),
	OP(XFRM_MSG_EXPIRE,		xfrm_mark_attrs),
	OP(XFRM_MSG_GETAE,		xfrm_mark_attrs),
	OP(XFRM_MSG_NEWAE,		xfrm_newae_attrs),
	OP(XFRM_MSG_FLUSHPOLICY,	xfrm_flushpolicy_attrs),
	OP(XFRM_MSG_MIGRATE,		xfrm_migrate_attrs),
	OP(XFRM_MSG_MIGRATE_STATE,	xfrm_migrate_state_attrs),
	OP(XFRM_MSG_NEWSPDINFO,		xfrm_spdinfo_attrs),
	NO_ATTRS(XFRM_MSG_FLUSHSA),
	NO_ATTRS(XFRM_MSG_GETSADINFO),
	NO_ATTRS(XFRM_MSG_GETSPDINFO),
	NO_ATTRS(XFRM_MSG_SETDEFAULT),
	NO_ATTRS(XFRM_MSG_GETDEFAULT),
};

/* Only GETSA and GETPOLICY have a dump, which a dump bit routes them to;
 * every other type's doit reads the same whatever the flags say. */
const struct nla_attr_spec *xfrm_type_attrs(unsigned short nlmsg_type,
					    bool dump, size_t *nr_out)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(xfrm_ops); i++) {
		const struct xfrm_op *op = &xfrm_ops[i];

		if (op->type != nlmsg_type)
			continue;
		if (dump && op->dump_attrs != NULL) {
			*nr_out = op->n_dump_attrs;
			return op->dump_attrs;
		}
		*nr_out = op->n_attrs;
		return op->attrs;
	}
	return NULL;
}
