/*
 * NETLINK_NETFILTER subsystem grammar: nfqueue (NFNL_SUBSYS_QUEUE), targeting
 * nfqnl_recv_config() in net/netfilter/nfnetlink_queue.c.  The command byte
 * of NFQA_CFG_CMD picks BIND or UNBIND (PF_BIND and PF_UNBIND are obsolete
 * no-ops); other attributes apply only to a queue this socket has bound.
 */

#include <arpa/inet.h>
#include <string.h>
#include <sys/socket.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_queue.h>

#include "netlink-attrs.h"
#include "netlink-nfnl-subsystems.h"
#include "random.h"
#include "utils.h"

/*
 * nfqnl_recv_config() takes BIND, UNBIND and the obsolete PF_BIND and
 * PF_UNBIND, which it answers 0 at once, and answers any other command
 * -EOPNOTSUPP; every other attribute applies to the queue a BIND made, in
 * this message or an earlier one, and meets -ENODEV without it.  So the
 * command is one of the four, with a pf of AF_INET or AF_INET6.
 */
static size_t build_nfqueue_cmd(unsigned char *p, size_t avail,
				const struct nla_attr_spec *spec)
{
	struct nfqnl_msg_config_cmd cmd = {
		.command = RAND_RANGE(NFQNL_CFG_CMD_BIND, NFQNL_CFG_CMD_PF_UNBIND),
		.pf = htons(RAND_BOOL() ? AF_INET : AF_INET6),
	};

	(void)spec;
	if (avail < sizeof(cmd))
		return 0;
	memcpy(p, &cmd, sizeof(cmd));
	return sizeof(cmd);
}

/*
 * nfqnl_set_mode() takes NONE, META and PACKET and answers any other mode
 * -EINVAL; PACKET reads copy_range, which it caps at NFQNL_MAX_COPY_RANGE,
 * 0 and anything past it meaning the cap.
 */
static size_t build_nfqueue_params(unsigned char *p, size_t avail,
				   const struct nla_attr_spec *spec)
{
	struct nfqnl_msg_config_params params = {
		.copy_range = htonl(RAND_RANGE(0U, 0xffffU)),
		.copy_mode = RAND_RANGE(NFQNL_COPY_NONE, NFQNL_COPY_PACKET),
	};

	(void)spec;
	if (avail < sizeof(params))
		return 0;
	memcpy(p, &params, sizeof(params));
	return sizeof(params);
}

/*
 * CMD and PARAMS are NLA_UNSPEC with a minimum .len in nfqa_cfg_policy, and
 * are built at exactly the struct size; one draw in eight is random bytes
 * of that size.  CMD is marked, since without a BIND nothing else in the
 * message has a queue to act on.  FLAGS is NLA_POLICY_MASK with
 * NFQA_CFG_F_MAX - 1 there, and the handler answers -EINVAL to a FLAGS
 * without a MASK beside it.
 */
static const struct nla_attr_spec nfqueue_attrs[] = {
	{ NFQA_CFG_CMD, NLA_KIND_BUILT,
	  sizeof(struct nfqnl_msg_config_cmd),
	  sizeof(struct nfqnl_msg_config_cmd), .build = build_nfqueue_cmd,
	  .required = true },
	{ NFQA_CFG_PARAMS, NLA_KIND_BUILT,
	  sizeof(struct nfqnl_msg_config_params),
	  sizeof(struct nfqnl_msg_config_params),
	  .build = build_nfqueue_params },
	{ NFQA_CFG_QUEUE_MAXLEN, NLA_KIND_U32, 0, 0 },
	{ NFQA_CFG_FLAGS,        NLA_KIND_BE32_MASK, NFQA_CFG_F_MAX - 1 },
	{ NFQA_CFG_MASK,         NLA_KIND_U32, 0, 0 },
};

/*
 * Not listed: VERDICT and VERDICT_BATCH, which answer -ENODEV until this
 * socket has bound a queue and -ENOENT without a queued packet id (only a
 * kernel NFQNL_MSG_PACKET delivers one), and PACKET, which is kernel-to-user
 * (nfqnl_recv_unsupp()).  CONFIG's table is also the subsystem's, which a
 * command the grammar does not list draws from.
 */
static const struct nfnl_cmd_grammar nfqueue_cmds[] = {
	{ NFQNL_MSG_CONFIG, "NFQNL_MSG_CONFIG", false,
	  nfqueue_attrs, ARRAY_SIZE(nfqueue_attrs) },
};

struct nfnl_subsys_grammar sub_nfqueue = {
	.name = "nfqueue",
	.subsys_id = NFNL_SUBSYS_QUEUE,
	.cmds = nfqueue_cmds,
	.n_cmds = ARRAY_SIZE(nfqueue_cmds),
	.attrs = nfqueue_attrs,
	.n_attrs = ARRAY_SIZE(nfqueue_attrs),
};
