/*
 * NETLINK_XFRM request attributes (net/xfrm/xfrm_user.c).  Each type draws
 * from the attributes its doit reads: xfrm_user_rcv_msg() parses every
 * request against xfrma_policy, or NEWSPDINFO's against xfrma_spd_policy,
 * before the doit runs, and xfrm_reject_unused_attr() refuses SA_DIR and
 * SA_PCPU outside the few types that read them, so an attribute no doit
 * reads is at best ignored and at worst refuses the whole message.
 */

#include <linux/netlink.h>
#include <linux/xfrm.h>
#include <stddef.h>

#include "kernel/xfrm.h"	/* the newer XFRMA_* ids */
#include "msg-internal.h"
#include "netlink-attrs.h"
#include "utils.h"		/* ARRAY_SIZE */

#define ALG_AUTH	{ XFRMA_ALG_AUTH,	NLA_KIND_BINARY, 128 }
#define ALG_AUTH_TRUNC	{ XFRMA_ALG_AUTH_TRUNC,	NLA_KIND_BINARY, 128 }
#define ALG_AEAD	{ XFRMA_ALG_AEAD,	NLA_KIND_BINARY, 128 }
#define ALG_CRYPT	{ XFRMA_ALG_CRYPT,	NLA_KIND_BINARY, 128 }
#define ALG_COMP	{ XFRMA_ALG_COMP,	NLA_KIND_BINARY, 128 }
#define ENCAP		{ XFRMA_ENCAP,		NLA_KIND_BINARY, 24 }
#define TMPL		{ XFRMA_TMPL,		NLA_KIND_BINARY, 64 }
#define SEC_CTX		{ XFRMA_SEC_CTX,	NLA_KIND_BINARY, 32 }
#define LTIME_VAL	{ XFRMA_LTIME_VAL,	NLA_KIND_BINARY, 32 }
#define REPLAY_VAL	{ XFRMA_REPLAY_VAL,	NLA_KIND_BINARY, 16 }
#define REPLAY_THRESH	{ XFRMA_REPLAY_THRESH,	NLA_KIND_U32,	 4 }
#define ETIMER_THRESH	{ XFRMA_ETIMER_THRESH,	NLA_KIND_U32,	 4 }
#define SRCADDR(req)	{ XFRMA_SRCADDR,	NLA_KIND_BINARY, 16, .required = req }
#define COADDR		{ XFRMA_COADDR,		NLA_KIND_BINARY, 16 }
#define POLICY_TYPE	{ XFRMA_POLICY_TYPE,	NLA_KIND_BINARY, 4 }
#define MIGRATE(req)	{ XFRMA_MIGRATE,	NLA_KIND_BINARY, 64, .required = req }
#define KMADDRESS	{ XFRMA_KMADDRESS,	NLA_KIND_BINARY, 36 }
#define MARK		{ XFRMA_MARK,		NLA_KIND_BINARY, 8 }
#define TFCPAD		{ XFRMA_TFCPAD,		NLA_KIND_U32,	 4 }
#define REPLAY_ESN_VAL	{ XFRMA_REPLAY_ESN_VAL,	NLA_KIND_BINARY, 32 }
#define SA_EXTRA_FLAGS	{ XFRMA_SA_EXTRA_FLAGS,	NLA_KIND_U32,	 4 }
#define OFFLOAD_DEV	{ XFRMA_OFFLOAD_DEV,	NLA_KIND_BINARY, 8 }
#define SET_MARK	{ XFRMA_SET_MARK,	NLA_KIND_U32,	 4 }
#define SET_MARK_MASK	{ XFRMA_SET_MARK_MASK,	NLA_KIND_U32,	 4 }
#define IF_ID		{ XFRMA_IF_ID,		NLA_KIND_U32,	 4 }
#define MTIMER_THRESH	{ XFRMA_MTIMER_THRESH,	NLA_KIND_U32,	 4 }
#define SA_DIR		{ XFRMA_SA_DIR,		NLA_KIND_U8,	 1 }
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
