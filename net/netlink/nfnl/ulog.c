/*
 * NETLINK_NETFILTER subsystem grammar: ulog (NFNL_SUBSYS_ULOG), targeting
 * nfulnl_recv_config() in net/netfilter/nfnetlink_log.c.  Only
 * NFULNL_MSG_CONFIG is listed (PACKET is kernel-to-user; its callback is
 * nfulnl_recv_unsupp()); the command byte of NFULA_CFG_CMD picks BIND,
 * UNBIND or the PF_BIND / PF_UNBIND logger registration.
 */

#include <arpa/inet.h>
#include <string.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_log.h>

#include "netlink-attrs.h"
#include "netlink-nfnl-subsystems.h"
#include "random.h"
#include "utils.h"

/*
 * nfulnl_recv_config() takes BIND, UNBIND, PF_BIND and PF_UNBIND (the last
 * two for the nfgen_family's logger) and answers any other command
 * -ENOTSUPP; every other attribute applies to the group a BIND made, in
 * this message or an earlier one, and meets -ENODEV without it.
 */
static const unsigned int ulog_commands[] = {
	NFULNL_CFG_CMD_BIND, NFULNL_CFG_CMD_UNBIND,
	NFULNL_CFG_CMD_PF_BIND, NFULNL_CFG_CMD_PF_UNBIND,
};

/*
 * nfulnl_set_mode() takes NONE, META and PACKET and answers any other mode
 * -EINVAL; PACKET reads copy_range, which it caps at NFULNL_COPY_RANGE_MAX,
 * 0 meaning the cap.
 */
static size_t build_ulog_mode(unsigned char *p, size_t avail,
			      const struct nla_attr_spec *spec)
{
	struct nfulnl_msg_config_mode mode = {
		.copy_range = htonl(RAND_RANGE(0U, 0xffffU)),
		.copy_mode = RAND_RANGE(NFULNL_COPY_NONE, NFULNL_COPY_PACKET),
	};

	(void)spec;
	if (avail < sizeof(mode))
		return 0;
	memcpy(p, &mode, sizeof(mode));
	return sizeof(mode);
}

/*
 * CMD and MODE are NLA_UNSPEC with a minimum .len in nfula_cfg_policy, and
 * go out at exactly the struct size: CMD is its one byte, a command, and
 * MODE is built; one draw in eight of either is random bytes.  CMD is
 * marked, since without a BIND nothing else in the message has a group to
 * act on.  FLAGS is NLA_POLICY_MASK of the three NFULNL_CFG_F_ bits there.
 */
static const struct nla_attr_spec ulog_attrs[] = {
	{ NFULA_CFG_CMD, NLA_KIND_U8_ONEOF, 0, 0,
	  .oneof = ulog_commands, .n_oneof = ARRAY_SIZE(ulog_commands),
	  .required = true },
	{ NFULA_CFG_MODE, NLA_KIND_BUILT,
	  sizeof(struct nfulnl_msg_config_mode),
	  sizeof(struct nfulnl_msg_config_mode), .build = build_ulog_mode },
	{ NFULA_CFG_NLBUFSIZ, NLA_KIND_U32, 0, 0 },
	{ NFULA_CFG_TIMEOUT,  NLA_KIND_U32, 0, 0 },
	{ NFULA_CFG_QTHRESH,  NLA_KIND_U32, 0, 0 },
	{ NFULA_CFG_FLAGS,    NLA_KIND_BE16_MASK,
			      NFULNL_CFG_F_SEQ | NFULNL_CFG_F_SEQ_GLOBAL |
			      NFULNL_CFG_F_CONNTRACK },
};

/* CONFIG's table is also the subsystem's, which a command the grammar
 * does not list draws from. */
static const struct nfnl_cmd_grammar ulog_cmds[] = {
	{ NFULNL_MSG_CONFIG, "NFULNL_MSG_CONFIG", false,
	  ulog_attrs, ARRAY_SIZE(ulog_attrs) },
};

struct nfnl_subsys_grammar sub_ulog = {
	.name = "ulog",
	.subsys_id = NFNL_SUBSYS_ULOG,
	.cmds = ulog_cmds,
	.n_cmds = ARRAY_SIZE(ulog_cmds),
	.attrs = ulog_attrs,
	.n_attrs = ARRAY_SIZE(ulog_attrs),
};
