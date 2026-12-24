/*
 * tc classifier payloads: the TCA_KIND and TCA_OPTIONS of a filter add,
 * with the action array act.c builds.
 */
#include <sys/socket.h>
#include <netinet/in.h>
#include <stddef.h>
#include <string.h>
#include <linux/bpf.h>
#include <linux/filter.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/pkt_sched.h>
#include <linux/pkt_cls.h>
#include <linux/tc_ematch/tc_em_cmp.h>
#include <linux/tc_ematch/tc_em_ipt.h>
#include <linux/tc_ematch/tc_em_meta.h>
#include <linux/tc_ematch/tc_em_nbyte.h>
#include <linux/tc_ematch/tc_em_text.h>
#include <linux/can.h>
#include <linux/netfilter.h>
#include <linux/netfilter/xt_addrtype.h>
#include <linux/netfilter/xt_policy.h>
#include <linux/netfilter/xt_set.h>
#include <linux/if_ether.h>
#include <linux/ppp_defs.h>
#include "bpf.h"
#include "kernel/in.h"		/* IPPROTO_L2TP */
#include "../msg-internal.h"
#include "../msg-rtnl-common.h"
#include "rtnl-tc-internal.h"
#include "random.h"
#include "rnd.h"
#include "trinity.h"		/* __unused__ */
#include "utils-macros.h"		/* ARRAY_SIZE, RAND_ARRAY */

/*
 * The action array of one to three actions build_tca_root_tab_nested()
 * lays down, as attribute type: what tcf_exts_validate_ex() hands
 * tcf_action_init() for the classifier, and the one way an action
 * reaches a lane child, since tc_ctl_action() tests CAP_NET_ADMIN in the
 * initial user namespace and a filter add only over the request
 * socket's netns.
 */
static bool put_actions(unsigned char *msg, size_t *off, size_t cap,
			unsigned short type)
{
	size_t start = *off, alen;
	struct nlattr nla;

	if (start + NLA_HDRLEN > cap)
		return false;
	alen = build_tca_root_tab_nested(msg + start + NLA_HDRLEN,
					 cap - start - NLA_HDRLEN);
	if (alen == 0)
		return false;
	nla.nla_len = NLA_HDRLEN + alen;
	nla.nla_type = type | NLA_F_NESTED;
	memcpy(msg + start, &nla, NLA_HDRLEN);
	*off = start + NLA_ALIGN(nla.nla_len);
	return true;
}

/*
 * A classifier's actions, as put_actions() lays them down, or one time in
 * eight its legacy police: tcf_exts_validate_ex() takes the police in
 * place of the actions, binding a police action whose options
 * tcf_action_init_1() hands tcf_police_init() as they stand, the
 * TCA_OLD_COMPAT action nothing else builds.  matchall and flower have no
 * police.
 */
static bool put_exts(unsigned char *msg, size_t *off, size_t cap,
		     unsigned short act, unsigned short police)
{
	size_t start = *off, plen;
	struct nlattr nla;

	if (!ONE_IN(8))
		return put_actions(msg, off, cap, act);
	if (start + NLA_HDRLEN > cap)
		return false;
	plen = build_police_options(msg + start + NLA_HDRLEN,
				    cap - start - NLA_HDRLEN);
	if (plen == 0)
		return false;
	nla.nla_len = NLA_HDRLEN + plen;
	nla.nla_type = police | NLA_F_NESTED;
	memcpy(msg + start, &nla, NLA_HDRLEN);
	*off = start + NLA_ALIGN(nla.nla_len);
	return true;
}

/*
 * One side of a meta comparison of @type, as meta_is_supported() takes
 * it: an int names any id but the unimplemented SK_ROUTE_CAPS, a var a
 * VALUE, a device or a bound-interface name, and a right side is a VALUE
 * three times in four.
 */
static struct tcf_meta_val meta_side(unsigned int type, bool right)
{
	static const __u16 var_ids[] = {
		TCF_META_ID_VALUE, TCF_META_ID_DEV, TCF_META_ID_SK_BOUND_IF,
	};
	struct tcf_meta_val side = { 0 };
	unsigned int id;

	if (right && !ONE_IN(4))
		id = TCF_META_ID_VALUE;
	else if (type == TCF_META_TYPE_VAR)
		id = RAND_ARRAY(var_ids);
	else if ((id = rnd_modulo_u32(TCF_META_ID_MAX + 1)) ==
		 __TCF_META_ID_SK_ROUTE_CAPS)
		id = TCF_META_ID_VALUE;
	side.kind = type << 12 | id;
	side.shift = ONE_IN(4) ? rnd_modulo_u32(8) : 0;
	side.op = rnd_modulo_u32(TCF_EM_OPND_LT + 1);
	return side;
}

/*
 * A meta match's data, as em_meta_change() takes it: a TCA_EM_META_HDR
 * whose sides share a type, and for each VALUE side the value it stands
 * for, which meta_change_data() wants non-empty: an int's u32 or u64, a
 * var's bytes, "lo" half the time.  Returns the length written to p.
 */
static size_t build_meta_data(unsigned char *p, size_t room)
{
	unsigned char val[16];
	struct tcf_meta_hdr hdr;
	unsigned int type = RAND_BOOL() ? TCF_META_TYPE_INT :
					  TCF_META_TYPE_VAR;
	size_t off = 0, vlen;
	unsigned int i;

	hdr.left = meta_side(type, false);
	hdr.right = meta_side(type, true);
	if (!put_nlattr(p, &off, room, TCA_EM_META_HDR, &hdr, sizeof(hdr)))
		return 0;
	for (i = 0; i < 2; i++) {
		if (TCF_META_ID((i ? hdr.right : hdr.left).kind) !=
		    TCF_META_ID_VALUE)
			continue;
		if (type == TCF_META_TYPE_INT) {
			vlen = RAND_BOOL() ? sizeof(__u32) : sizeof(__u64);
			generate_rand_bytes(val, vlen);
		} else if (RAND_BOOL()) {
			vlen = sizeof("lo");
			memcpy(val, "lo", vlen);
		} else {
			vlen = RAND_RANGE(1U, (unsigned int) sizeof(val));
			generate_rand_bytes(val, vlen);
		}
		if (!put_nlattr(p, &off, room,
				i ? TCA_EM_META_RVALUE : TCA_EM_META_LVALUE,
				val, vlen))
			return 0;
	}
	return off;
}

/*
 * An ipt match's data, as em_ipt_change() and the xt match's checks take
 * it: one of the two matches it lets an ematch run, by name, revision,
 * hook and an IPv4 or IPv6 nfproto, and data of that match's size.
 * "policy" is revision 0 on PRE_ROUTING alone, an incoming policy (an
 * outgoing one is refused there) of up to XT_POLICY_MAX_ELEM elements;
 * "addrtype" is revision 1 on any hook, limited to an interface
 * direction the hook allows, and for IPv6 to the address types below
 * PROHIBIT but BLACKHOLE and BROADCAST.  Returns the length written.
 */
static size_t build_ipt_data(unsigned char *p, size_t room)
{
	struct xt_addrtype_info_v1 at;
	struct xt_policy_info pol;
	__u8 rev, nfproto = RAND_BOOL() ? NFPROTO_IPV4 : NFPROTO_IPV6;
	bool policy = RAND_BOOL();
	size_t off = 0;
	__u16 types;
	__u32 hook;

	if (policy) {
		rev = 0;
		hook = NF_INET_PRE_ROUTING;
		generate_rand_bytes((unsigned char *) &pol, sizeof(pol));
		pol.flags = XT_POLICY_MATCH_IN |
			    (rnd_u32() & (XT_POLICY_MATCH_NONE |
					  XT_POLICY_MATCH_STRICT));
		pol.len = rnd_modulo_u32(XT_POLICY_MAX_ELEM + 1);
	} else {
		rev = 1;
		hook = rnd_modulo_u32(NF_INET_NUMHOOKS);
		types = nfproto == NFPROTO_IPV4 ? 0xfff :
			(XT_ADDRTYPE_PROHIBIT - 1) &
			~(XT_ADDRTYPE_BLACKHOLE | XT_ADDRTYPE_BROADCAST);
		at.source = rnd_u32() & types;
		at.dest = rnd_u32() & types;
		at.flags = rnd_u32() & (XT_ADDRTYPE_INVERT_SOURCE |
					XT_ADDRTYPE_INVERT_DEST);
		if (RAND_BOOL() && hook != NF_INET_POST_ROUTING &&
		    hook != NF_INET_LOCAL_OUT)
			at.flags |= XT_ADDRTYPE_LIMIT_IFACE_IN;
		else if (RAND_BOOL() && hook != NF_INET_PRE_ROUTING &&
			 hook != NF_INET_LOCAL_IN)
			at.flags |= XT_ADDRTYPE_LIMIT_IFACE_OUT;
	}
	if (!put_nlattr(p, &off, room, TCA_EM_IPT_HOOK, &hook, sizeof(hook)) ||
	    !put_nlattr(p, &off, room, TCA_EM_IPT_MATCH_NAME,
			policy ? "policy" : "addrtype",
			policy ? sizeof("policy") : sizeof("addrtype")) ||
	    !put_nlattr(p, &off, room, TCA_EM_IPT_MATCH_REVISION, &rev,
			sizeof(rev)) ||
	    !put_nlattr(p, &off, room, TCA_EM_IPT_NFPROTO, &nfproto,
			sizeof(nfproto)) ||
	    !put_nlattr(p, &off, room, TCA_EM_IPT_MATCH_DATA,
			policy ? (void *) &pol : (void *) &at,
			policy ? sizeof(pol) : sizeof(at)))
		return 0;
	return off;
}

/*
 * One match of an ematch tree, typed idx + 1 of nmatches, as
 * tcf_em_validate() takes it: a tcf_ematch_hdr whose relation to the
 * next match is AND or OR, END on the last, inverted one time in four,
 * then its kind's data.  Before the last match, one in six is a
 * container, whose reference names a later match (it may not point back
 * or at itself); the rest are a cmp or u32 key at its ops' datalen, an
 * nbyte needle as long as its header says, a text search for kmp or bm
 * whose start does not come after its end (em_text_change()), one to
 * four canid rules, a meta comparison, an ipset lookup naming a small
 * set index, which em_ipset_change() wants a set of the filter's netns
 * to have (the nfnl ipset requests make them, numbered from 0), and an
 * xt match (build_ipt_data()).  Offsets stay small, inside a packet's
 * headers.
 */
static bool put_ematch(unsigned char *msg, size_t *off, size_t cap,
		       unsigned int idx, unsigned int nmatches)
{
	static const __u16 kinds[] = {
		TCF_EM_CMP, TCF_EM_NBYTE, TCF_EM_U32, TCF_EM_TEXT, TCF_EM_CANID,
		TCF_EM_META, TCF_EM_IPSET, TCF_EM_IPT,
	};
	unsigned char buf[sizeof(struct tcf_ematch_hdr) + 64 +
			  sizeof(struct xt_policy_info)];
	unsigned char *data = buf + sizeof(struct tcf_ematch_hdr);
	struct tcf_ematch_hdr hdr = { 0 };
	struct tcf_em_cmp cmp = { 0 };
	struct tcf_em_nbyte nbyte = { 0 };
	struct tcf_em_text text = { 0 };
	struct tc_u32_key key;
	struct can_filter rule;
	struct xt_set_info set;
	size_t dlen = 0;
	unsigned int i, n, layer;
	__u32 ref;

	hdr.matchid = idx;
	if (idx + 1 == nmatches)
		hdr.flags = TCF_EM_REL_END;
	else
		hdr.flags = RAND_BOOL() ? TCF_EM_REL_AND : TCF_EM_REL_OR;
	if (ONE_IN(4))
		hdr.flags |= TCF_EM_INVERT;
	if (idx + 1 < nmatches && ONE_IN(6))
		hdr.kind = TCF_EM_CONTAINER;
	else
		hdr.kind = RAND_ARRAY(kinds);

	switch (hdr.kind) {
	case TCF_EM_CONTAINER:
		ref = RAND_RANGE(idx + 1, nmatches - 1);
		memcpy(data, &ref, sizeof(ref));
		dlen = sizeof(ref);
		break;
	case TCF_EM_CMP:
		cmp.mask = RAND_BOOL() ? 0xffffffff : rnd_u32();
		cmp.val = rnd_u32() & cmp.mask;
		cmp.off = rnd_modulo_u32(64);
		cmp.align = 1U << rnd_modulo_u32(3);
		cmp.flags = ONE_IN(4) ? TCF_EM_CMP_TRANS : 0;
		cmp.layer = rnd_modulo_u32(TCF_LAYER_MAX + 1);
		cmp.opnd = rnd_modulo_u32(TCF_EM_OPND_LT + 1);
		memcpy(data, &cmp, sizeof(cmp));
		dlen = sizeof(cmp);
		break;
	case TCF_EM_NBYTE:
		nbyte.off = rnd_modulo_u32(64);
		nbyte.len = RAND_RANGE(1U, 16U);
		nbyte.layer = rnd_modulo_u32(TCF_LAYER_MAX + 1);
		memcpy(data, &nbyte, sizeof(nbyte));
		generate_rand_bytes(data + sizeof(nbyte), nbyte.len);
		dlen = sizeof(nbyte) + nbyte.len;
		break;
	case TCF_EM_U32:
		key.mask = RAND_BOOL() ? 0xffffffff : rnd_u32();
		key.val = rnd_u32() & key.mask;
		key.off = 4 * rnd_modulo_u32(16);
		key.offmask = 0;
		memcpy(data, &key, sizeof(key));
		dlen = sizeof(key);
		break;
	case TCF_EM_TEXT:
		strcpy(text.algo, RAND_BOOL() ? "kmp" : "bm");
		layer = rnd_modulo_u32(TCF_LAYER_MAX + 1);
		text.from_layer = layer;
		text.to_layer = RAND_RANGE(layer, (unsigned int) TCF_LAYER_MAX);
		text.from_offset = rnd_modulo_u32(64);
		text.to_offset = text.from_layer == text.to_layer ?
			RAND_RANGE(text.from_offset, 128U) : rnd_modulo_u32(128);
		text.pattern_len = RAND_RANGE(1U, 16U);
		memcpy(data, &text, sizeof(text));
		generate_rand_bytes(data + sizeof(text), text.pattern_len);
		dlen = sizeof(text) + text.pattern_len;
		break;
	case TCF_EM_CANID:
		n = RAND_RANGE(1U, 4U);
		for (i = 0; i < n; i++) {
			rule.can_id = rnd_u32() & (CAN_EFF_FLAG | CAN_EFF_MASK);
			rule.can_mask = RAND_BOOL() ? CAN_EFF_MASK : rnd_u32();
			memcpy(data + i * sizeof(rule), &rule, sizeof(rule));
		}
		dlen = n * sizeof(rule);
		break;
	case TCF_EM_META:
		dlen = build_meta_data(data, sizeof(buf) - sizeof(hdr));
		if (dlen == 0)
			return false;
		break;
	case TCF_EM_IPSET:
		set.index = rnd_modulo_u32(8);
		set.dim = RAND_RANGE(1U, (unsigned int) IPSET_DIM_MAX);
		set.flags = rnd_u32() & ((1U << (set.dim + 1)) - 1);
		memcpy(data, &set, sizeof(set));
		dlen = sizeof(set);
		break;
	case TCF_EM_IPT:
		dlen = build_ipt_data(data, sizeof(buf) - sizeof(hdr));
		if (dlen == 0)
			return false;
		break;
	}
	memcpy(buf, &hdr, sizeof(hdr));
	return put_nlattr(msg, off, cap, idx + 1, buf, sizeof(hdr) + dlen);
}

/*
 * An ematch tree for basic, cgroup and flow filters, as
 * tcf_em_tree_validate() takes it: a TCA_EMATCH_TREE_HDR whose nmatches
 * counts the one to four matches of the TCA_EMATCH_TREE_LIST after it.
 * A tree that does not fit is left out.
 */
static void put_ematches(unsigned char *msg, size_t *off, size_t cap,
			 unsigned short type)
{
	struct tcf_ematch_tree_hdr thdr = { 0 };
	size_t start = *off, list;
	struct nlattr nla;
	unsigned int i;

	thdr.nmatches = RAND_RANGE(1U, 4U);
	thdr.progid = TCF_EM_PROG_TC;
	*off += NLA_HDRLEN;
	if (*off > cap ||
	    !put_nlattr(msg, off, cap, TCA_EMATCH_TREE_HDR, &thdr,
			sizeof(thdr)))
		goto undo;
	list = *off;
	*off += NLA_HDRLEN;
	if (*off > cap)
		goto undo;
	for (i = 0; i < thdr.nmatches; i++)
		if (!put_ematch(msg, off, cap, i, thdr.nmatches))
			goto undo;

	nla.nla_len = *off - list;
	nla.nla_type = TCA_EMATCH_TREE_LIST | NLA_F_NESTED;
	memcpy(msg + list, &nla, NLA_HDRLEN);
	nla.nla_len = *off - start;
	nla.nla_type = type | NLA_F_NESTED;
	memcpy(msg + start, &nla, NLA_HDRLEN);
	return;
undo:
	*off = start;
}

/*
 * mall_change() (mall_policy): a classid and flags beside the actions.
 * The flags are 0 or one skip bit half the time (tc_flags_valid()
 * refuses both), and a classid goes in one filter in four, naming a
 * small class as the tc headers do.
 */
static bool mall_options(unsigned char *msg, size_t *off, size_t cap,
			 __unused__ __u32 *handle)
{
	static const __u32 mall_flags[] = {
		0, TCA_CLS_FLAGS_SKIP_HW, TCA_CLS_FLAGS_SKIP_SW,
	};
	__u32 val;

	if (!put_actions(msg, off, cap, TCA_MATCHALL_ACT))
		return false;
	if (RAND_BOOL()) {
		val = RAND_ARRAY(mall_flags);
		put_nlattr(msg, off, cap, TCA_MATCHALL_FLAGS, &val,
			   sizeof(val));
	}
	if (ONE_IN(4)) {
		val = TC_H_MAKE(RAND_RANGE(1U, 4U) << 16, RAND_RANGE(1U, 4U));
		put_nlattr(msg, off, cap, TCA_MATCHALL_CLASSID, &val,
			   sizeof(val));
	}
	return true;
}

/*
 * basic_change() (basic_policy): the actions, a small classid
 * tcf_bind_filter() binds half the time, and an ematch tree half the
 * time.
 */
static bool basic_options(unsigned char *msg, size_t *off, size_t cap,
			  __unused__ __u32 *handle)
{
	__u32 val;

	if (!put_exts(msg, off, cap, TCA_BASIC_ACT, TCA_BASIC_POLICE))
		return false;
	if (RAND_BOOL()) {
		val = TC_H_MAKE(RAND_RANGE(1U, 4U) << 16, RAND_RANGE(1U, 4U));
		put_nlattr(msg, off, cap, TCA_BASIC_CLASSID, &val,
			   sizeof(val));
	}
	if (RAND_BOOL())
		put_ematches(msg, off, cap, TCA_BASIC_EMATCHES);
	return true;
}

/*
 * fw_change() (fw_policy): a new filter matches the mark its handle
 * names, so the handle is never 0 (-EINVAL), and the first filter of a
 * tcf_proto fixes its mask: all ones without TCA_FW_MASK, which every
 * later filter must then repeat or leave out, so the mask goes in one
 * filter in four, all ones three times in four.  TCA_FW_INDEV names lo,
 * the one device of a lane child's netns (tcf_change_indev()), one time
 * in four, and a small classid goes in half the time.
 */
static bool fw_options(unsigned char *msg, size_t *off, size_t cap,
		       __u32 *handle)
{
	__u32 val;

	if (*handle == 0)
		*handle = RAND_RANGE(1U, 8U);
	if (!put_exts(msg, off, cap, TCA_FW_ACT, TCA_FW_POLICE))
		return false;
	if (ONE_IN(4)) {
		val = ONE_IN(4) ? 0xffff : 0xffffffff;
		put_nlattr(msg, off, cap, TCA_FW_MASK, &val, sizeof(val));
	}
	if (ONE_IN(4))
		put_nlattr(msg, off, cap, TCA_FW_INDEV, "lo", sizeof("lo"));
	if (RAND_BOOL()) {
		val = TC_H_MAKE(RAND_RANGE(1U, 4U) << 16, RAND_RANGE(1U, 4U));
		put_nlattr(msg, off, cap, TCA_FW_CLASSID, &val, sizeof(val));
	}
	return true;
}

/*
 * route4_change() (route4_policy) refuses a new filter whose handle is
 * not the one route4_set_parms() derives from its options: TO's realm in
 * the low byte, or 0x8000 without one, FROM's realm, IIF's ifindex with
 * 0x8000, or 0xffff without either in the high half (FROM and IIF
 * exclude each other), and only bits 0x7f00 of the handle's own, drawn
 * so that filters of one bucket rarely collide (-EEXIST).  TO goes in
 * three filters in four, FROM or IIF (lo's, or a small one) in two in
 * three, and a small classid half the time.
 */
static bool route4_options(unsigned char *msg, size_t *off, size_t cap,
			   __u32 *handle)
{
	__u32 to = RAND_RANGE(0U, 0xffU), id, val;
	bool has_to = !ONE_IN(4);

	*handle = (has_to ? to : 0x8000) | (rnd_u32() & 0x7f00);
	if (!put_exts(msg, off, cap, TCA_ROUTE4_ACT, TCA_ROUTE4_POLICE))
		return false;
	if (has_to)
		put_nlattr(msg, off, cap, TCA_ROUTE4_TO, &to, sizeof(to));
	switch (rnd_modulo_u32(3)) {
	case 0:
		id = RAND_RANGE(0U, 0xffU);
		put_nlattr(msg, off, cap, TCA_ROUTE4_FROM, &id, sizeof(id));
		*handle |= id << 16;
		break;
	case 1:
		id = RAND_BOOL() ? 1 : RAND_RANGE(0U, 63U);
		put_nlattr(msg, off, cap, TCA_ROUTE4_IIF, &id, sizeof(id));
		*handle |= (id | 0x8000) << 16;
		break;
	default:
		*handle |= 0xffffU << 16;
		break;
	}
	if (RAND_BOOL()) {
		val = TC_H_MAKE(RAND_RANGE(1U, 4U) << 16, RAND_RANGE(1U, 4U));
		put_nlattr(msg, off, cap, TCA_ROUTE4_CLASSID, &val,
			   sizeof(val));
	}
	return true;
}

/*
 * cls_cgroup_change() (cgroup_policy) keeps one filter per tcf_proto: a
 * handle of 0 cannot make it (-EINVAL), and a later change must name the
 * same handle (-ENOENT), so a 0 handle becomes 1, which most of a
 * tcf_proto's changes then share and so replace the filter.  An ematch
 * tree goes in half the time.
 */
static bool cgroup_options(unsigned char *msg, size_t *off, size_t cap,
			   __u32 *handle)
{
	if (*handle == 0)
		*handle = 1;
	if (!put_exts(msg, off, cap, TCA_CGROUP_ACT, TCA_CGROUP_POLICE))
		return false;
	if (RAND_BOOL())
		put_ematches(msg, off, cap, TCA_CGROUP_EMATCHES);
	return true;
}

/*
 * flow_change() (flow_policy): a new filter wants a nonzero handle and
 * TCA_FLOW_KEYS, a mask of FLOW_KEY_* bits (which, below).  MAP mode, the
 * default, maps exactly one key (-EINVAL past it) through MASK, XOR,
 * ADDEND, DIVISOR and RSHIFT (31 at most), each in half the filters;
 * HASH mode hashes one to four keys into DIVISOR buckets, re-seeded
 * every PERTURB seconds in a quarter of them (MAP refuses PERTURB).  A
 * BASECLASS needs a nonzero minor and goes in three filters in four; one
 * on a shared block must carry it.  An ematch tree goes in half the
 * time.
 */
static bool flow_options(unsigned char *msg, size_t *off, size_t cap,
			 __u32 *handle)
{
	static const unsigned short map_attrs[] = {
		TCA_FLOW_MASK, TCA_FLOW_XOR, TCA_FLOW_ADDEND, TCA_FLOW_DIVISOR,
	};
	bool hash = RAND_BOOL();
	unsigned int nkeys = hash ? RAND_RANGE(1U, 4U) : 1, i;
	unsigned int lowest;
	__u32 keys = 0, val;

	if (*handle == 0)
		*handle = RAND_RANGE(1U, 8U);
	if (!put_exts(msg, off, cap, TCA_FLOW_ACT, TCA_FLOW_POLICE))
		return false;
	/* flow_change() refuses keys 0 to 3, FLOW_KEY_SRC to PROTO_SRC, to a
	 * socket outside the initial user namespace, as a lane child's is:
	 * meaning to refuse FLOW_KEY_SKUID and FLOW_KEY_SKGID there, it tests
	 * the OR of their enum values, 14 and 15, as a mask of key bits.  So
	 * seven filters in eight leave those four out. */
	lowest = ONE_IN(8) ? FLOW_KEY_SRC : FLOW_KEY_PROTO_DST;
	while ((unsigned int) __builtin_popcount(keys) < nkeys)
		keys |= 1U << RAND_RANGE(lowest, (unsigned int) FLOW_KEY_MAX);
	put_nlattr(msg, off, cap, TCA_FLOW_KEYS, &keys, sizeof(keys));
	if (hash || RAND_BOOL()) {
		val = hash ? FLOW_MODE_HASH : FLOW_MODE_MAP;
		put_nlattr(msg, off, cap, TCA_FLOW_MODE, &val, sizeof(val));
	}
	if (hash) {
		val = 1U << rnd_modulo_u32(11);
		put_nlattr(msg, off, cap, TCA_FLOW_DIVISOR, &val, sizeof(val));
		if (ONE_IN(4)) {
			val = RAND_RANGE(1U, 60U);
			put_nlattr(msg, off, cap, TCA_FLOW_PERTURB, &val,
				   sizeof(val));
		}
	} else {
		for (i = 0; i < ARRAY_SIZE(map_attrs); i++) {
			if (RAND_BOOL()) {
				val = rnd_u32();
				put_nlattr(msg, off, cap, map_attrs[i], &val,
					   sizeof(val));
			}
		}
		if (RAND_BOOL()) {
			val = rnd_modulo_u32(32);
			put_nlattr(msg, off, cap, TCA_FLOW_RSHIFT, &val,
				   sizeof(val));
		}
	}
	if (!ONE_IN(4)) {
		val = TC_H_MAKE(RAND_RANGE(1U, 4U) << 16, RAND_RANGE(1U, 4U));
		put_nlattr(msg, off, cap, TCA_FLOW_BASECLASS, &val,
			   sizeof(val));
	}
	if (RAND_BOOL())
		put_ematches(msg, off, cap, TCA_FLOW_EMATCHES);
	return true;
}

/*
 * cls_bpf_change() (bpf_policy) runs one program: a classic one
 * (TCA_BPF_OPS_LEN and TCA_BPF_OPS, which bpf_prog_create() checks) or
 * the fd of a sched_cls one, never both (-EINVAL).  Half the filters run
 * a pooled sched_cls program when the pool holds one, named half of
 * those, and the rest the small classic program a bpf action runs.
 * TCA_BPF_FLAG_ACT_DIRECT, half the time, takes the program's return for
 * the verdict instead of the classid.  TCA_BPF_FLAGS_GEN goes in one
 * filter in four, 0 or SKIP_HW (SKIP_SW wants a program bound to an
 * offload device), and a small classid one time in four.
 */
static bool bpf_options(unsigned char *msg, size_t *off, size_t cap,
			__unused__ __u32 *handle)
{
	struct sock_filter insns[4];
	__u16 nops;
	__u32 val;
	int fd;

	if (!put_exts(msg, off, cap, TCA_BPF_ACT, TCA_BPF_POLICE))
		return false;
	fd = get_rand_bpf_prog_fd_of_type(BPF_PROG_TYPE_SCHED_CLS);
	if (fd >= 0 && RAND_BOOL()) {
		val = (__u32) fd;
		put_nlattr(msg, off, cap, TCA_BPF_FD, &val, sizeof(val));
		if (RAND_BOOL())
			put_nlattr(msg, off, cap, TCA_BPF_NAME, "trinity",
				   sizeof("trinity"));
	} else {
		nops = build_act_bpf_classic(insns);
		put_nlattr(msg, off, cap, TCA_BPF_OPS_LEN, &nops,
			   sizeof(nops));
		put_nlattr(msg, off, cap, TCA_BPF_OPS, insns,
			   nops * sizeof(insns[0]));
	}
	if (RAND_BOOL()) {
		val = TCA_BPF_FLAG_ACT_DIRECT;
		put_nlattr(msg, off, cap, TCA_BPF_FLAGS, &val, sizeof(val));
	}
	if (ONE_IN(4)) {
		val = RAND_BOOL() ? TCA_CLS_FLAGS_SKIP_HW : 0;
		put_nlattr(msg, off, cap, TCA_BPF_FLAGS_GEN, &val, sizeof(val));
	}
	if (ONE_IN(4)) {
		val = TC_H_MAKE(RAND_RANGE(1U, 4U) << 16, RAND_RANGE(1U, 4U));
		put_nlattr(msg, off, cap, TCA_BPF_CLASSID, &val, sizeof(val));
	}
	return true;
}

/*
 * u32_change() (u32_policy).  One filter in four makes a hash table:
 * TCA_U32_DIVISOR a power of two up to 256, and a handle naming a table
 * alone, no bucket or node bits (-EINVAL either way), a small user id of
 * 1 to 8 or 0 for the next free one.  The rest are key nodes: a
 * TCA_U32_SEL of one to four keys at word offsets in the first 64 bytes,
 * TERMINAL half the time and offshift under 16 (-EINVAL).  A node goes,
 * under the node bits of the handle the header drew (0, or an id of 1 to
 * 8; table bits would have to name the node's table), into the table
 * TCA_U32_HASH names, the root or a small id an earlier filter may have
 * made, one time in four each, or into the root without it.
 * One node in eight links a small table below it (TCA_U32_LINK), one in
 * eight matches lo as its device, one in eight a mark, one in four
 * carries FLAGS of 0 or SKIP_HW, and half a small classid.
 */
static bool u32_options(unsigned char *msg, size_t *off, size_t cap,
			__u32 *handle)
{
	unsigned char sel_buf[sizeof(struct tc_u32_sel) +
			      4 * sizeof(struct tc_u32_key)];
	struct tc_u32_sel sel;
	struct tc_u32_key key;
	struct tc_u32_mark mark;
	unsigned int i;
	__u32 val;

	if (!put_exts(msg, off, cap, TCA_U32_ACT, TCA_U32_POLICE))
		return false;
	if (ONE_IN(4)) {
		*handle = RAND_BOOL() ? 0 : RAND_RANGE(1U, 8U) << 20;
		val = 1U << rnd_modulo_u32(9);
		put_nlattr(msg, off, cap, TCA_U32_DIVISOR, &val, sizeof(val));
		return true;
	}

	*handle = TC_U32_NODE(*handle);
	memset(&sel, 0, sizeof(sel));
	sel.nkeys = RAND_RANGE(1U, 4U);
	sel.flags = RAND_BOOL() ? TC_U32_TERMINAL : 0;
	sel.offshift = rnd_modulo_u32(16);
	memcpy(sel_buf, &sel, sizeof(sel));
	for (i = 0; i < sel.nkeys; i++) {
		key.mask = rnd_u32();
		key.val = rnd_u32() & key.mask;
		key.off = 4 * rnd_modulo_u32(16);
		key.offmask = 0;
		memcpy(sel_buf + sizeof(sel) + i * sizeof(key), &key,
		       sizeof(key));
	}
	put_nlattr(msg, off, cap, TCA_U32_SEL, sel_buf,
		   sizeof(sel) + sel.nkeys * sizeof(key));

	switch (rnd_modulo_u32(4)) {
	case 0:
		val = TC_U32_ROOT;
		put_nlattr(msg, off, cap, TCA_U32_HASH, &val, sizeof(val));
		break;
	case 1:
		val = RAND_RANGE(1U, 8U) << 20;
		put_nlattr(msg, off, cap, TCA_U32_HASH, &val, sizeof(val));
		break;
	default:
		break;
	}
	if (ONE_IN(8)) {
		val = RAND_RANGE(1U, 8U) << 20;
		put_nlattr(msg, off, cap, TCA_U32_LINK, &val, sizeof(val));
	}
	if (ONE_IN(8))
		put_nlattr(msg, off, cap, TCA_U32_INDEV, "lo", sizeof("lo"));
	if (ONE_IN(8)) {
		mark.val = rnd_u32();
		mark.mask = rnd_u32();
		mark.val &= mark.mask;
		mark.success = 0;
		put_nlattr(msg, off, cap, TCA_U32_MARK, &mark, sizeof(mark));
	}
	if (ONE_IN(4)) {
		val = RAND_BOOL() ? TCA_CLS_FLAGS_SKIP_HW : 0;
		put_nlattr(msg, off, cap, TCA_U32_FLAGS, &val, sizeof(val));
	}
	if (RAND_BOOL()) {
		val = TC_H_MAKE(RAND_RANGE(1U, 4U) << 16, RAND_RANGE(1U, 4U));
		put_nlattr(msg, off, cap, TCA_U32_CLASSID, &val, sizeof(val));
	}
	return true;
}

/* A flower key of len random bytes in half the filters, with its mask
 * (all ones without it) in half of those. */
static void put_flower_key(unsigned char *msg, size_t *off, size_t cap,
			   unsigned short key, unsigned short mask, size_t len)
{
	unsigned char val[16];

	if (RAND_BOOL())
		return;
	generate_rand_bytes(val, len);
	put_nlattr(msg, off, cap, key, val, len);
	if (RAND_BOOL()) {
		generate_rand_bytes(val, len);
		put_nlattr(msg, off, cap, mask, val, len);
	}
}

/* A TCP, UDP or SCTP filter's ports: exact ones, each half the time, or
 * one time in four a source range, a destination range or both, whose
 * minimum fl_set_key_port_range() wants strictly below its maximum. */
static void put_flower_ports(unsigned char *msg, size_t *off, size_t cap,
			     unsigned short src, unsigned short src_mask,
			     unsigned short dst, unsigned short dst_mask)
{
	static const unsigned short ranges[2][2] = {
		{ TCA_FLOWER_KEY_PORT_SRC_MIN, TCA_FLOWER_KEY_PORT_SRC_MAX },
		{ TCA_FLOWER_KEY_PORT_DST_MIN, TCA_FLOWER_KEY_PORT_DST_MAX },
	};
	unsigned int which, i, min;
	__be16 port;

	if (!ONE_IN(4)) {
		put_flower_key(msg, off, cap, src, src_mask, 2);
		put_flower_key(msg, off, cap, dst, dst_mask, 2);
		return;
	}
	which = RAND_RANGE(1U, 3U);
	for (i = 0; i < 2; i++) {
		if (!(which & (1U << i)))
			continue;
		min = rnd_modulo_u32(0xffff);
		port = htons(min);
		put_nlattr(msg, off, cap, ranges[i][0], &port, sizeof(port));
		port = htons(RAND_RANGE(min + 1, 0xffffU));
		put_nlattr(msg, off, cap, ranges[i][1], &port, sizeof(port));
	}
}

/* The IPv4 or IPv6 keys of a flower filter: an IP protocol, drawn evenly,
 * and its keys (ports, TCP flags, ICMP type and code, an L2TPv3 session
 * or an ESP or AH SPI), and the addresses, TOS and TTL. */
static void put_flower_ip_keys(unsigned char *msg, size_t *off, size_t cap,
			       bool v6)
{
	static const __u8 protos[] = {
		IPPROTO_TCP, IPPROTO_UDP, IPPROTO_SCTP, IPPROTO_ICMP,
		IPPROTO_L2TP, IPPROTO_ESP, IPPROTO_AH,
	};
	__u8 proto = RAND_ARRAY(protos);
	__be32 sid;

	if (proto == IPPROTO_ICMP && v6)
		proto = IPPROTO_ICMPV6;
	put_nlattr(msg, off, cap, TCA_FLOWER_KEY_IP_PROTO, &proto,
		   sizeof(proto));
	if (v6) {
		put_flower_key(msg, off, cap, TCA_FLOWER_KEY_IPV6_SRC,
			       TCA_FLOWER_KEY_IPV6_SRC_MASK, 16);
		put_flower_key(msg, off, cap, TCA_FLOWER_KEY_IPV6_DST,
			       TCA_FLOWER_KEY_IPV6_DST_MASK, 16);
	} else {
		put_flower_key(msg, off, cap, TCA_FLOWER_KEY_IPV4_SRC,
			       TCA_FLOWER_KEY_IPV4_SRC_MASK, 4);
		put_flower_key(msg, off, cap, TCA_FLOWER_KEY_IPV4_DST,
			       TCA_FLOWER_KEY_IPV4_DST_MASK, 4);
	}
	put_flower_key(msg, off, cap, TCA_FLOWER_KEY_IP_TOS,
		       TCA_FLOWER_KEY_IP_TOS_MASK, 1);
	put_flower_key(msg, off, cap, TCA_FLOWER_KEY_IP_TTL,
		       TCA_FLOWER_KEY_IP_TTL_MASK, 1);
	switch (proto) {
	case IPPROTO_TCP:
		put_flower_ports(msg, off, cap, TCA_FLOWER_KEY_TCP_SRC,
				 TCA_FLOWER_KEY_TCP_SRC_MASK,
				 TCA_FLOWER_KEY_TCP_DST,
				 TCA_FLOWER_KEY_TCP_DST_MASK);
		put_flower_key(msg, off, cap, TCA_FLOWER_KEY_TCP_FLAGS,
			       TCA_FLOWER_KEY_TCP_FLAGS_MASK, 2);
		break;
	case IPPROTO_UDP:
		put_flower_ports(msg, off, cap, TCA_FLOWER_KEY_UDP_SRC,
				 TCA_FLOWER_KEY_UDP_SRC_MASK,
				 TCA_FLOWER_KEY_UDP_DST,
				 TCA_FLOWER_KEY_UDP_DST_MASK);
		break;
	case IPPROTO_SCTP:
		put_flower_ports(msg, off, cap, TCA_FLOWER_KEY_SCTP_SRC,
				 TCA_FLOWER_KEY_SCTP_SRC_MASK,
				 TCA_FLOWER_KEY_SCTP_DST,
				 TCA_FLOWER_KEY_SCTP_DST_MASK);
		break;
	case IPPROTO_ICMP:
		put_flower_key(msg, off, cap, TCA_FLOWER_KEY_ICMPV4_TYPE,
			       TCA_FLOWER_KEY_ICMPV4_TYPE_MASK, 1);
		put_flower_key(msg, off, cap, TCA_FLOWER_KEY_ICMPV4_CODE,
			       TCA_FLOWER_KEY_ICMPV4_CODE_MASK, 1);
		break;
	case IPPROTO_ICMPV6:
		put_flower_key(msg, off, cap, TCA_FLOWER_KEY_ICMPV6_TYPE,
			       TCA_FLOWER_KEY_ICMPV6_TYPE_MASK, 1);
		put_flower_key(msg, off, cap, TCA_FLOWER_KEY_ICMPV6_CODE,
			       TCA_FLOWER_KEY_ICMPV6_CODE_MASK, 1);
		break;
	case IPPROTO_L2TP:
		if (RAND_BOOL()) {
			sid = htonl(rnd_u32());
			put_nlattr(msg, off, cap, TCA_FLOWER_KEY_L2TPV3_SID,
				   &sid, sizeof(sid));
		}
		break;
	default:	/* ESP or AH, which fl_set_key_spi() wants */
		put_flower_key(msg, off, cap, TCA_FLOWER_KEY_SPI,
			       TCA_FLOWER_KEY_SPI_MASK, 4);
		break;
	}
}

/* An MPLS label's fields, as fl_set_key_mpls() holds them, under the
 * attribute types in @types: a TTL, a bottom-of-stack bit, a traffic
 * class of 7 at most and a 20-bit label, each half the time. */
static void put_flower_mpls_fields(unsigned char *msg, size_t *off,
				   size_t cap, const unsigned short types[4])
{
	__u32 label;
	__u8 v;

	if (RAND_BOOL()) {
		v = rnd_u32();
		put_nlattr(msg, off, cap, types[0], &v, sizeof(v));
	}
	if (RAND_BOOL()) {
		v = RAND_BOOL();
		put_nlattr(msg, off, cap, types[1], &v, sizeof(v));
	}
	if (RAND_BOOL()) {
		v = rnd_modulo_u32(8);
		put_nlattr(msg, off, cap, types[2], &v, sizeof(v));
	}
	if (RAND_BOOL()) {
		label = rnd_u32() & 0xfffff;
		put_nlattr(msg, off, cap, types[3], &label, sizeof(label));
	}
}

/*
 * An MPLS frame's keys: half the time the single-label keys, and half a
 * label stack (fl_set_key_mpls_opts()), which excludes them: one to
 * three entries, each a nest fl_set_key_mpls_lse() parses strictly, its
 * depth from 1 and the fields put_flower_mpls_fields() draws.
 */
static void put_flower_mpls_keys(unsigned char *msg, size_t *off, size_t cap)
{
	static const unsigned short label_keys[4] = {
		TCA_FLOWER_KEY_MPLS_TTL, TCA_FLOWER_KEY_MPLS_BOS,
		TCA_FLOWER_KEY_MPLS_TC, TCA_FLOWER_KEY_MPLS_LABEL,
	};
	static const unsigned short lse_keys[4] = {
		TCA_FLOWER_KEY_MPLS_OPT_LSE_TTL, TCA_FLOWER_KEY_MPLS_OPT_LSE_BOS,
		TCA_FLOWER_KEY_MPLS_OPT_LSE_TC, TCA_FLOWER_KEY_MPLS_OPT_LSE_LABEL,
	};
	size_t opts = *off, lse;
	unsigned int n, i;
	struct nlattr nla;
	__u8 depth;

	if (RAND_BOOL()) {
		put_flower_mpls_fields(msg, off, cap, label_keys);
		return;
	}
	if (opts + NLA_HDRLEN > cap)
		return;
	*off += NLA_HDRLEN;
	n = RAND_RANGE(1U, 3U);
	for (i = 0; i < n; i++) {
		lse = *off;
		*off += NLA_HDRLEN;
		depth = i + 1;
		if (*off > cap ||
		    !put_nlattr(msg, off, cap, TCA_FLOWER_KEY_MPLS_OPT_LSE_DEPTH,
				&depth, sizeof(depth))) {
			*off = lse;
			break;
		}
		put_flower_mpls_fields(msg, off, cap, lse_keys);
		nla.nla_len = *off - lse;
		nla.nla_type = TCA_FLOWER_KEY_MPLS_OPTS_LSE | NLA_F_NESTED;
		memcpy(msg + lse, &nla, NLA_HDRLEN);
	}
	nla.nla_len = *off - opts;
	nla.nla_type = TCA_FLOWER_KEY_MPLS_OPTS | NLA_F_NESTED;
	memcpy(msg + opts, &nla, NLA_HDRLEN);
}

/* A PPPoE session frame's keys (fl_set_key_pppoe()): a session id and a
 * PPP protocol, each half the time; the protocol is IPv4, IPv6 or MPLS
 * three times in four, which the frame's protocol then becomes. */
static void put_flower_pppoe_keys(unsigned char *msg, size_t *off,
				  size_t cap)
{
	static const __u16 ppp_protos[] = {
		PPP_IP, PPP_IPV6, PPP_MPLS_UC, PPP_MPLS_MC,
	};
	__be16 v;

	if (RAND_BOOL()) {
		v = htons(rnd_u32());
		put_nlattr(msg, off, cap, TCA_FLOWER_KEY_PPPOE_SID, &v,
			   sizeof(v));
	}
	if (RAND_BOOL()) {
		v = htons(ONE_IN(4) ? rnd_u32() : RAND_ARRAY(ppp_protos));
		put_nlattr(msg, off, cap, TCA_FLOWER_KEY_PPP_PROTO, &v,
			   sizeof(v));
	}
}

/* A CFM frame's options, which fl_set_key_cfm() parses strictly as a
 * nest: an MD level of 7 at most and an opcode, each half the time. */
static void put_flower_cfm_keys(unsigned char *msg, size_t *off, size_t cap)
{
	size_t start = *off;
	struct nlattr nla;
	__u8 v;

	if (start + NLA_HDRLEN > cap)
		return;
	*off += NLA_HDRLEN;
	if (RAND_BOOL()) {
		v = rnd_modulo_u32(8);
		put_nlattr(msg, off, cap, TCA_FLOWER_KEY_CFM_MD_LEVEL, &v,
			   sizeof(v));
	}
	if (RAND_BOOL()) {
		v = rnd_u32();
		put_nlattr(msg, off, cap, TCA_FLOWER_KEY_CFM_OPCODE, &v,
			   sizeof(v));
	}
	nla.nla_len = *off - start;
	nla.nla_type = TCA_FLOWER_KEY_CFM | NLA_F_NESTED;
	memcpy(msg + start, &nla, NLA_HDRLEN);
}

/*
 * A VLAN-tagged frame's keys: an 802.1Q tag's id, its priority half the
 * time and the protocol it carries, IPv4 or IPv6; or, half the time, an
 * 802.1AD tag carrying an 802.1Q one, whose id, priority and protocol go
 * in the CVLAN keys fl_set_key() reads under an inner tag.
 */
static void put_flower_vlan_keys(unsigned char *msg, size_t *off, size_t cap)
{
	bool qinq = RAND_BOOL();
	__be16 eth;
	__u16 vid;
	__u8 prio;

	eth = htons(qinq ? ETH_P_8021AD : ETH_P_8021Q);
	put_nlattr(msg, off, cap, TCA_FLOWER_KEY_ETH_TYPE, &eth, sizeof(eth));
	vid = rnd_modulo_u32(4096);
	put_nlattr(msg, off, cap, TCA_FLOWER_KEY_VLAN_ID, &vid, sizeof(vid));
	if (RAND_BOOL()) {
		prio = rnd_modulo_u32(8);
		put_nlattr(msg, off, cap, TCA_FLOWER_KEY_VLAN_PRIO, &prio,
			   sizeof(prio));
	}
	if (qinq) {
		eth = htons(ETH_P_8021Q);
		put_nlattr(msg, off, cap, TCA_FLOWER_KEY_VLAN_ETH_TYPE, &eth,
			   sizeof(eth));
		vid = rnd_modulo_u32(4096);
		put_nlattr(msg, off, cap, TCA_FLOWER_KEY_CVLAN_ID, &vid,
			   sizeof(vid));
		if (RAND_BOOL()) {
			prio = rnd_modulo_u32(8);
			put_nlattr(msg, off, cap, TCA_FLOWER_KEY_CVLAN_PRIO,
				   &prio, sizeof(prio));
		}
	}
	eth = htons(RAND_BOOL() ? ETH_P_IP : ETH_P_IPV6);
	put_nlattr(msg, off, cap, qinq ? TCA_FLOWER_KEY_CVLAN_ETH_TYPE :
					 TCA_FLOWER_KEY_VLAN_ETH_TYPE,
		   &eth, sizeof(eth));
}

/*
 * A flower filter's conntrack keys (fl_set_key_ct()): a state, masked
 * three times in four by a mask that keeps its bits, so the state they
 * leave is one fl_validate_ct_state() takes (tracked or nothing, new
 * neither established nor a reply, invalid alone); then a zone, a mark
 * and labels, each half the time.
 */
static void put_flower_ct_keys(unsigned char *msg, size_t *off, size_t cap)
{
	static const __u16 states[] = {
		0,
		TCA_FLOWER_KEY_CT_FLAGS_TRACKED,
		TCA_FLOWER_KEY_CT_FLAGS_TRACKED | TCA_FLOWER_KEY_CT_FLAGS_NEW,
		TCA_FLOWER_KEY_CT_FLAGS_TRACKED |
			TCA_FLOWER_KEY_CT_FLAGS_ESTABLISHED,
		TCA_FLOWER_KEY_CT_FLAGS_TRACKED |
			TCA_FLOWER_KEY_CT_FLAGS_ESTABLISHED |
			TCA_FLOWER_KEY_CT_FLAGS_REPLY,
		TCA_FLOWER_KEY_CT_FLAGS_TRACKED |
			TCA_FLOWER_KEY_CT_FLAGS_RELATED,
		TCA_FLOWER_KEY_CT_FLAGS_TRACKED |
			TCA_FLOWER_KEY_CT_FLAGS_INVALID,
	};
	const __u16 all = (TCA_FLOWER_KEY_CT_FLAGS_REPLY << 1) - 1;
	__u16 state = RAND_ARRAY(states), mask;

	put_nlattr(msg, off, cap, TCA_FLOWER_KEY_CT_STATE, &state,
		   sizeof(state));
	if (!ONE_IN(4)) {
		mask = state | (rnd_u32() & all);
		put_nlattr(msg, off, cap, TCA_FLOWER_KEY_CT_STATE_MASK, &mask,
			   sizeof(mask));
	}
	put_flower_key(msg, off, cap, TCA_FLOWER_KEY_CT_ZONE,
		       TCA_FLOWER_KEY_CT_ZONE_MASK, 2);
	put_flower_key(msg, off, cap, TCA_FLOWER_KEY_CT_MARK,
		       TCA_FLOWER_KEY_CT_MARK_MASK, 4);
	put_flower_key(msg, off, cap, TCA_FLOWER_KEY_CT_LABELS,
		       TCA_FLOWER_KEY_CT_LABELS_MASK, 16);
}

/* The shape of one filter's tunnel options, which its mask repeats. */
struct enc_opts_shape {
	unsigned short kind;		/* TCA_FLOWER_KEY_ENC_OPTS_* */
	unsigned int n;			/* entries: 1 to 3 geneve, else 1 */
	unsigned int data_len[3];	/* geneve DATA: 4 to 16 bytes in fours */
	__u8 erspan_ver;		/* 1 or 2 */
};

/*
 * Entry @i of the tunnel options @s, a key's or a mask's, as
 * fl_set_<kind>_opt() takes it, flagged NLA_F_NESTED as the kinds after
 * geneve must be: a key carries every field its kind wants, a mask each
 * field half the time but for geneve's DATA, which is as long as the
 * key's when it goes in, and erspan's version, which must be the key's
 * (a v1 mask may leave it out).
 */
static void put_enc_opt(unsigned char *msg, size_t *off, size_t cap,
			const struct enc_opts_shape *s, unsigned int i,
			bool mask)
{
	unsigned char data[16];
	size_t start = *off;
	struct nlattr nla;
	__be64 v64;
	__be32 v32;
	__be16 v16;
	__u32 gbp;
	__u8 v8;

	if (start + NLA_HDRLEN > cap)
		return;
	*off += NLA_HDRLEN;
	switch (s->kind) {
	case TCA_FLOWER_KEY_ENC_OPTS_GENEVE:
		if (!mask || RAND_BOOL()) {
			v16 = htons(rnd_u32());
			put_nlattr(msg, off, cap, TCA_FLOWER_KEY_ENC_OPT_GENEVE_CLASS,
				   &v16, sizeof(v16));
		}
		if (!mask || RAND_BOOL()) {
			v8 = rnd_u32();
			put_nlattr(msg, off, cap, TCA_FLOWER_KEY_ENC_OPT_GENEVE_TYPE,
				   &v8, sizeof(v8));
		}
		if (!mask || RAND_BOOL()) {
			generate_rand_bytes(data, s->data_len[i]);
			put_nlattr(msg, off, cap, TCA_FLOWER_KEY_ENC_OPT_GENEVE_DATA,
				   data, s->data_len[i]);
		}
		break;
	case TCA_FLOWER_KEY_ENC_OPTS_VXLAN:
		if (!mask || RAND_BOOL()) {
			gbp = rnd_u32();
			put_nlattr(msg, off, cap, TCA_FLOWER_KEY_ENC_OPT_VXLAN_GBP,
				   &gbp, sizeof(gbp));
		}
		break;
	case TCA_FLOWER_KEY_ENC_OPTS_ERSPAN:
		if (!mask || s->erspan_ver == 2 || RAND_BOOL()) {
			v8 = s->erspan_ver;
			put_nlattr(msg, off, cap, TCA_FLOWER_KEY_ENC_OPT_ERSPAN_VER,
				   &v8, sizeof(v8));
		}
		if (s->erspan_ver == 1) {
			if (!mask || RAND_BOOL()) {
				v32 = htonl(rnd_u32());
				put_nlattr(msg, off, cap,
					   TCA_FLOWER_KEY_ENC_OPT_ERSPAN_INDEX,
					   &v32, sizeof(v32));
			}
			break;
		}
		if (!mask || RAND_BOOL()) {
			v8 = RAND_BOOL();
			put_nlattr(msg, off, cap, TCA_FLOWER_KEY_ENC_OPT_ERSPAN_DIR,
				   &v8, sizeof(v8));
		}
		if (!mask || RAND_BOOL()) {
			v8 = rnd_modulo_u32(64);
			put_nlattr(msg, off, cap, TCA_FLOWER_KEY_ENC_OPT_ERSPAN_HWID,
				   &v8, sizeof(v8));
		}
		break;
	case TCA_FLOWER_KEY_ENC_OPTS_GTP:
		if (!mask || RAND_BOOL()) {
			v8 = rnd_u32();
			put_nlattr(msg, off, cap, TCA_FLOWER_KEY_ENC_OPT_GTP_PDU_TYPE,
				   &v8, sizeof(v8));
		}
		if (!mask || RAND_BOOL()) {
			v8 = rnd_modulo_u32(64);
			put_nlattr(msg, off, cap, TCA_FLOWER_KEY_ENC_OPT_GTP_QFI,
				   &v8, sizeof(v8));
		}
		break;
	default:	/* pfcp */
		if (!mask || RAND_BOOL()) {
			v8 = rnd_u32();
			put_nlattr(msg, off, cap, TCA_FLOWER_KEY_ENC_OPT_PFCP_TYPE,
				   &v8, sizeof(v8));
		}
		if (RAND_BOOL()) {
			v64 = rnd_u64();
			put_nlattr(msg, off, cap, TCA_FLOWER_KEY_ENC_OPT_PFCP_SEID,
				   &v64, sizeof(v64));
		}
		break;
	}
	nla.nla_len = *off - start;
	nla.nla_type = s->kind | NLA_F_NESTED;
	memcpy(msg + start, &nla, NLA_HDRLEN);
}

/*
 * A flower filter's tunnel options (fl_set_enc_opt()): one to three
 * geneve options, which the kernel lets repeat, or one vxlan, erspan, gtp
 * or pfcp option, drawn evenly; and half the time a mask, whose entries
 * fl_set_enc_opt() walks beside the key's and holds to their kinds.
 */
static void put_flower_enc_opts(unsigned char *msg, size_t *off, size_t cap)
{
	static const unsigned short kinds[] = {
		TCA_FLOWER_KEY_ENC_OPTS_GENEVE, TCA_FLOWER_KEY_ENC_OPTS_VXLAN,
		TCA_FLOWER_KEY_ENC_OPTS_ERSPAN, TCA_FLOWER_KEY_ENC_OPTS_GTP,
		TCA_FLOWER_KEY_ENC_OPTS_PFCP,
	};
	struct enc_opts_shape s;
	unsigned int i, pass;
	struct nlattr nla;
	size_t start;

	s.kind = RAND_ARRAY(kinds);
	s.n = s.kind == TCA_FLOWER_KEY_ENC_OPTS_GENEVE ? RAND_RANGE(1U, 3U) : 1;
	for (i = 0; i < ARRAY_SIZE(s.data_len); i++)
		s.data_len[i] = 4 * RAND_RANGE(1U, 4U);
	s.erspan_ver = RAND_RANGE(1U, 2U);
	for (pass = 0; pass < 2; pass++) {
		if (pass == 1 && RAND_BOOL())
			break;
		start = *off;
		if (start + NLA_HDRLEN > cap)
			return;
		*off += NLA_HDRLEN;
		for (i = 0; i < s.n; i++)
			put_enc_opt(msg, off, cap, &s, i, pass == 1);
		nla.nla_len = *off - start;
		nla.nla_type = (pass == 1 ? TCA_FLOWER_KEY_ENC_OPTS_MASK :
					    TCA_FLOWER_KEY_ENC_OPTS) | NLA_F_NESTED;
		memcpy(msg + start, &nla, NLA_HDRLEN);
	}
}

/*
 * The tunnel keys of a flower filter, which fl_set_key() reads whatever
 * the protocol: outer IPv4 or IPv6 addresses, a key id, UDP ports, TOS
 * and TTL, each half the time, one time in four ENC_FLAGS with the mask
 * fl_set_key_flags() wants beside it, both inside fl_policy's tunnel
 * bits, and one time in four tunnel options (put_flower_enc_opts()).
 */
static void put_flower_enc_keys(unsigned char *msg, size_t *off, size_t cap)
{
	const __u32 bits = TCA_FLOWER_KEY_FLAGS_TUNNEL_CSUM |
			   TCA_FLOWER_KEY_FLAGS_TUNNEL_DONT_FRAGMENT |
			   TCA_FLOWER_KEY_FLAGS_TUNNEL_OAM |
			   TCA_FLOWER_KEY_FLAGS_TUNNEL_CRIT_OPT;
	__be32 val;

	if (RAND_BOOL()) {
		put_flower_key(msg, off, cap, TCA_FLOWER_KEY_ENC_IPV4_SRC,
			       TCA_FLOWER_KEY_ENC_IPV4_SRC_MASK, 4);
		put_flower_key(msg, off, cap, TCA_FLOWER_KEY_ENC_IPV4_DST,
			       TCA_FLOWER_KEY_ENC_IPV4_DST_MASK, 4);
	} else {
		put_flower_key(msg, off, cap, TCA_FLOWER_KEY_ENC_IPV6_SRC,
			       TCA_FLOWER_KEY_ENC_IPV6_SRC_MASK, 16);
		put_flower_key(msg, off, cap, TCA_FLOWER_KEY_ENC_IPV6_DST,
			       TCA_FLOWER_KEY_ENC_IPV6_DST_MASK, 16);
	}
	if (RAND_BOOL()) {
		val = htonl(rnd_u32());
		put_nlattr(msg, off, cap, TCA_FLOWER_KEY_ENC_KEY_ID, &val,
			   sizeof(val));
	}
	put_flower_key(msg, off, cap, TCA_FLOWER_KEY_ENC_UDP_SRC_PORT,
		       TCA_FLOWER_KEY_ENC_UDP_SRC_PORT_MASK, 2);
	put_flower_key(msg, off, cap, TCA_FLOWER_KEY_ENC_UDP_DST_PORT,
		       TCA_FLOWER_KEY_ENC_UDP_DST_PORT_MASK, 2);
	put_flower_key(msg, off, cap, TCA_FLOWER_KEY_ENC_IP_TOS,
		       TCA_FLOWER_KEY_ENC_IP_TOS_MASK, 1);
	put_flower_key(msg, off, cap, TCA_FLOWER_KEY_ENC_IP_TTL,
		       TCA_FLOWER_KEY_ENC_IP_TTL_MASK, 1);
	if (ONE_IN(4)) {
		val = htonl(rnd_u32() & bits);
		put_nlattr(msg, off, cap, TCA_FLOWER_KEY_ENC_FLAGS, &val,
			   sizeof(val));
		val = htonl(rnd_u32() & bits);
		put_nlattr(msg, off, cap, TCA_FLOWER_KEY_ENC_FLAGS_MASK, &val,
			   sizeof(val));
	}
	if (ONE_IN(4))
		put_flower_enc_opts(msg, off, cap);
}

/*
 * fl_change() (fl_policy): fl_set_key() parses a key only under the
 * keys that select it, ETH_TYPE and then IP_PROTO, so a filter picks a
 * protocol first: IPv4 three times in eight and IPv6 three in sixteen,
 * each with an IP protocol and that protocol's keys
 * (put_flower_ip_keys()), a VLAN tag, or two, one in eight
 * (put_flower_vlan_keys()), and ARP, MPLS, PPPoE, CFM and no ETH_TYPE one
 * in sixteen each.  Every filter may match MACs too, and
 * conntrack and tunnel keys one time in four each; KEY_FLAGS, with the
 * mask fl_set_key_flags() wants beside it, inside fl_policy's fragment
 * bits, and KEY_HASH one time in eight each.
 * TCA_FLOWER_FLAGS go in one filter in four, 0 or SKIP_HW (SKIP_SW is
 * refused without hardware to take the filter), lo for its device in
 * one in eight, and a small classid in half.
 */
static bool flower_options(unsigned char *msg, size_t *off, size_t cap,
			   __unused__ __u32 *handle)
{
	unsigned int r = rnd_modulo_u32(16);
	__be32 flags;
	__be16 eth;
	__u32 val;

	if (!put_actions(msg, off, cap, TCA_FLOWER_ACT))
		return false;
	put_flower_key(msg, off, cap, TCA_FLOWER_KEY_ETH_DST,
		       TCA_FLOWER_KEY_ETH_DST_MASK, 6);
	put_flower_key(msg, off, cap, TCA_FLOWER_KEY_ETH_SRC,
		       TCA_FLOWER_KEY_ETH_SRC_MASK, 6);
	if (r < 9) {
		eth = htons(r < 6 ? ETH_P_IP : ETH_P_IPV6);
		put_nlattr(msg, off, cap, TCA_FLOWER_KEY_ETH_TYPE, &eth,
			   sizeof(eth));
		put_flower_ip_keys(msg, off, cap, r >= 6);
	} else if (r < 11) {
		put_flower_vlan_keys(msg, off, cap);
	} else if (r == 11) {
		eth = htons(ETH_P_ARP);
		put_nlattr(msg, off, cap, TCA_FLOWER_KEY_ETH_TYPE, &eth,
			   sizeof(eth));
		put_flower_key(msg, off, cap, TCA_FLOWER_KEY_ARP_SIP,
			       TCA_FLOWER_KEY_ARP_SIP_MASK, 4);
		put_flower_key(msg, off, cap, TCA_FLOWER_KEY_ARP_TIP,
			       TCA_FLOWER_KEY_ARP_TIP_MASK, 4);
		put_flower_key(msg, off, cap, TCA_FLOWER_KEY_ARP_OP,
			       TCA_FLOWER_KEY_ARP_OP_MASK, 1);
		put_flower_key(msg, off, cap, TCA_FLOWER_KEY_ARP_SHA,
			       TCA_FLOWER_KEY_ARP_SHA_MASK, 6);
		put_flower_key(msg, off, cap, TCA_FLOWER_KEY_ARP_THA,
			       TCA_FLOWER_KEY_ARP_THA_MASK, 6);
	} else if (r == 12) {
		eth = htons(RAND_BOOL() ? ETH_P_MPLS_UC : ETH_P_MPLS_MC);
		put_nlattr(msg, off, cap, TCA_FLOWER_KEY_ETH_TYPE, &eth,
			   sizeof(eth));
		put_flower_mpls_keys(msg, off, cap);
	} else if (r == 13) {
		eth = htons(ETH_P_PPP_SES);
		put_nlattr(msg, off, cap, TCA_FLOWER_KEY_ETH_TYPE, &eth,
			   sizeof(eth));
		put_flower_pppoe_keys(msg, off, cap);
	} else if (r == 14) {
		eth = htons(ETH_P_CFM);
		put_nlattr(msg, off, cap, TCA_FLOWER_KEY_ETH_TYPE, &eth,
			   sizeof(eth));
		put_flower_cfm_keys(msg, off, cap);
	}
	if (ONE_IN(4))
		put_flower_ct_keys(msg, off, cap);
	if (ONE_IN(4))
		put_flower_enc_keys(msg, off, cap);
	if (ONE_IN(8)) {
		flags = htonl(rnd_u32() & (TCA_FLOWER_KEY_FLAGS_IS_FRAGMENT |
					   TCA_FLOWER_KEY_FLAGS_FRAG_IS_FIRST));
		put_nlattr(msg, off, cap, TCA_FLOWER_KEY_FLAGS, &flags,
			   sizeof(flags));
		flags = htonl(rnd_u32() & (TCA_FLOWER_KEY_FLAGS_IS_FRAGMENT |
					   TCA_FLOWER_KEY_FLAGS_FRAG_IS_FIRST));
		put_nlattr(msg, off, cap, TCA_FLOWER_KEY_FLAGS_MASK, &flags,
			   sizeof(flags));
	}
	if (ONE_IN(8)) {
		val = rnd_u32();
		put_nlattr(msg, off, cap, TCA_FLOWER_KEY_HASH, &val,
			   sizeof(val));
		if (RAND_BOOL()) {
			val = rnd_u32();
			put_nlattr(msg, off, cap, TCA_FLOWER_KEY_HASH_MASK,
				   &val, sizeof(val));
		}
	}
	if (ONE_IN(4)) {
		val = RAND_BOOL() ? TCA_CLS_FLAGS_SKIP_HW : 0;
		put_nlattr(msg, off, cap, TCA_FLOWER_FLAGS, &val, sizeof(val));
	}
	if (ONE_IN(8))
		put_nlattr(msg, off, cap, TCA_FLOWER_INDEV, "lo", sizeof("lo"));
	if (RAND_BOOL()) {
		val = TC_H_MAKE(RAND_RANGE(1U, 4U) << 16, RAND_RANGE(1U, 4U));
		put_nlattr(msg, off, cap, TCA_FLOWER_CLASSID, &val,
			   sizeof(val));
	}
	return true;
}

/*
 * Every classifier parses its own TCA_OPTIONS namespace, which the outer
 * TCA_* types the attribute draws give it never are, so seven filter adds
 * in eight go out as one of these classifiers, drawn evenly: its
 * TCA_KIND, then the TCA_OPTIONS its change() parses, which hold the
 * actions.  A builder may set the filter's handle, which some
 * classifiers want nonzero or derive from their options.  Returns the new length of the message,
 * whose first len bytes hold its header in a buffer of cap bytes; len
 * leaves it to the random draws.
 */
size_t append_tfilter_shape(struct nlmsghdr *nlh, size_t len, size_t cap)
{
	static const struct {
		const char *kind;
		bool (*options)(unsigned char *msg, size_t *off, size_t cap,
				__u32 *handle);
	} classifiers[] = {
		{ "matchall", mall_options },
		{ "basic", basic_options },
		{ "fw", fw_options },
		{ "route", route4_options },
		{ "cgroup", cgroup_options },
		{ "flow", flow_options },
		{ "bpf", bpf_options },
		{ "u32", u32_options },
		{ "flower", flower_options },
	};
	unsigned char *msg = (unsigned char *) nlh;
	size_t off = NLMSG_ALIGN(len), opts;
	struct tcmsg tcm;
	struct nlattr nla;
	unsigned int i;

	if (len < NLMSG_LENGTH(sizeof(struct tcmsg)) || ONE_IN(8))
		return len;
	i = rnd_modulo_u32(ARRAY_SIZE(classifiers));
	if (!put_nlattr(msg, &off, cap, TCA_KIND, classifiers[i].kind,
			strlen(classifiers[i].kind) + 1))
		return len;

	opts = off;
	off += NLA_HDRLEN;
	memcpy(&tcm, NLMSG_DATA(nlh), sizeof(tcm));
	if (off > cap ||
	    !classifiers[i].options(msg, &off, cap, &tcm.tcm_handle))
		return len;
	memcpy(NLMSG_DATA(nlh), &tcm, sizeof(tcm));

	nla.nla_len = off - opts;
	nla.nla_type = TCA_OPTIONS | NLA_F_NESTED;
	memcpy(msg + opts, &nla, NLA_HDRLEN);
	return off;
}
