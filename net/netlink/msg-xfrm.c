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

#include <linux/netlink.h>
#include <linux/xfrm.h>
#include <stddef.h>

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

/* A struct the policy holds to its size, which is all a doit reads. */
#define STRUCT(attr, type) \
	{ attr, NLA_KIND_BINARY, sizeof(type), sizeof(type) }
#define ARRAY(attr, type, req) \
	{ attr, NLA_KIND_BUILT, XFRM_MAX_DEPTH * sizeof(type), sizeof(type), \
	  .build = build_xfrm_array, .required = req }

/* An algorithm struct and a key of up to 64 bytes after it. */
#define ALG(attr, type) \
	{ attr, NLA_KIND_BINARY, sizeof(type) + 64, sizeof(type) }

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

/* NEWSPDINFO parses against xfrma_spd_policy, whose two request
 * attributes are a struct xfrmu_spdhthresh each. */
static const struct nla_attr_spec xfrm_spdinfo_attrs[] = {
	{ XFRMA_SPD_IPV4_HTHRESH, NLA_KIND_BINARY, 2, 2 },
	{ XFRMA_SPD_IPV6_HTHRESH, NLA_KIND_BINARY, 2, 2 },
};

/* FLUSHSA, GETSADINFO, GETSPDINFO, SETDEFAULT and GETDEFAULT read their
 * header alone. */
static const struct nla_attr_spec xfrm_no_attrs[1];

struct xfrm_op {
	unsigned short type;
	const struct nla_attr_spec *attrs;
	unsigned int n_attrs;
};

#define OP(type, attrs)	{ type, attrs, ARRAY_SIZE(attrs) }
#define NO_ATTRS(type)	{ type, xfrm_no_attrs, 0 }

/* The types with a doit, each with what it reads. */
static const struct xfrm_op xfrm_ops[] = {
	OP(XFRM_MSG_NEWSA,		xfrm_sa_add_attrs),
	OP(XFRM_MSG_UPDSA,		xfrm_sa_add_attrs),
	OP(XFRM_MSG_DELSA,		xfrm_sa_lookup_attrs),
	OP(XFRM_MSG_GETSA,		xfrm_sa_lookup_attrs),
	OP(XFRM_MSG_NEWPOLICY,		xfrm_policy_add_attrs),
	OP(XFRM_MSG_UPDPOLICY,		xfrm_policy_add_attrs),
	OP(XFRM_MSG_DELPOLICY,		xfrm_policy_lookup_attrs),
	OP(XFRM_MSG_GETPOLICY,		xfrm_policy_lookup_attrs),
	OP(XFRM_MSG_POLEXPIRE,		xfrm_policy_lookup_attrs),
	OP(XFRM_MSG_ALLOCSPI,		xfrm_allocspi_attrs),
	OP(XFRM_MSG_ACQUIRE,		xfrm_acquire_attrs),
	OP(XFRM_MSG_EXPIRE,		xfrm_mark_attrs),
	OP(XFRM_MSG_GETAE,		xfrm_mark_attrs),
	OP(XFRM_MSG_NEWAE,		xfrm_newae_attrs),
	OP(XFRM_MSG_FLUSHPOLICY,	xfrm_flushpolicy_attrs),
	OP(XFRM_MSG_MIGRATE,		xfrm_migrate_attrs),
	OP(XFRM_MSG_NEWSPDINFO,		xfrm_spdinfo_attrs),
	NO_ATTRS(XFRM_MSG_FLUSHSA),
	NO_ATTRS(XFRM_MSG_GETSADINFO),
	NO_ATTRS(XFRM_MSG_GETSPDINFO),
	NO_ATTRS(XFRM_MSG_SETDEFAULT),
	NO_ATTRS(XFRM_MSG_GETDEFAULT),
};

const struct nla_attr_spec *xfrm_type_attrs(unsigned short nlmsg_type,
					    size_t *nr_out)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(xfrm_ops); i++) {
		if (xfrm_ops[i].type == nlmsg_type) {
			*nr_out = xfrm_ops[i].n_attrs;
			return xfrm_ops[i].attrs;
		}
	}
	return NULL;
}
