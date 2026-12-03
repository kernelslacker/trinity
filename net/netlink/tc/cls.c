/*
 * tc classifier payloads: the TCA_KIND and TCA_OPTIONS of a filter add,
 * with the action array act.c builds.
 */
#include <sys/socket.h>
#include <stddef.h>
#include <string.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/pkt_sched.h>
#include <linux/pkt_cls.h>
#include "../msg-internal.h"
#include "../msg-rtnl-common.h"
#include "rtnl-tc-internal.h"
#include "random.h"
#include "rnd.h"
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
 * mall_change() (mall_policy): a classid and flags beside the actions.
 * The flags are 0 or one skip bit half the time (tc_flags_valid()
 * refuses both), and a classid goes in one filter in four, naming a
 * small class as the tc headers do.
 */
static bool mall_options(unsigned char *msg, size_t *off, size_t cap)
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
 * basic_change() (basic_policy): the actions, and a small classid
 * tcf_bind_filter() binds half the time.
 */
static bool basic_options(unsigned char *msg, size_t *off, size_t cap)
{
	__u32 val;

	if (!put_actions(msg, off, cap, TCA_BASIC_ACT))
		return false;
	if (RAND_BOOL()) {
		val = TC_H_MAKE(RAND_RANGE(1U, 4U) << 16, RAND_RANGE(1U, 4U));
		put_nlattr(msg, off, cap, TCA_BASIC_CLASSID, &val,
			   sizeof(val));
	}
	return true;
}

/*
 * Every classifier parses its own TCA_OPTIONS namespace, which the outer
 * TCA_* types the attribute draws give it never are, so seven filter adds
 * in eight go out as one of these classifiers, drawn evenly: its
 * TCA_KIND, then the TCA_OPTIONS its change() parses, which hold the
 * actions.  Returns the new length of the message, whose first len bytes
 * hold its header in a buffer of cap bytes; len leaves it to the random
 * draws.
 */
size_t append_tfilter_shape(struct nlmsghdr *nlh, size_t len, size_t cap)
{
	static const struct {
		const char *kind;
		bool (*options)(unsigned char *msg, size_t *off, size_t cap);
	} classifiers[] = {
		{ "matchall", mall_options },
		{ "basic", basic_options },
	};
	unsigned char *msg = (unsigned char *) nlh;
	size_t off = NLMSG_ALIGN(len), opts;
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
	if (off > cap || !classifiers[i].options(msg, &off, cap))
		return len;

	nla.nla_len = off - opts;
	nla.nla_type = TCA_OPTIONS | NLA_F_NESTED;
	memcpy(msg + opts, &nla, NLA_HDRLEN);
	return off;
}
