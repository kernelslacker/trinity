/*
 * Genetlink family grammar: NET_DM (drop monitor), targeting
 * net/core/drop_monitor.c.  START, STOP and CONFIG are GENL_ADMIN_PERM; the
 * policy lists only ALERT_MODE, TRUNC_LEN, QUEUE_LEN, SW_DROPS and
 * HW_DROPS and rejects every other attribute as unsupported.
 */

#if __has_include(<linux/net_dropmon.h>)

#include "kernel/net_dropmon.h"
#include "netlink-genl-families.h"
#include "utils.h"

/*
 * net_dm_nl_policy sets strict_start_type to the first id, so every op
 * answers an attribute it does not type -EINVAL, the liberal START, STOP
 * and CONFIG included; the reply-only ids (PC, SYMBOL, the stats and HW
 * nests, ...) are therefore never sent.  ALERT_MODE is a u8 selector
 * (NET_DM_ALERT_MODE_SUMMARY / _PACKET), TRUNC_LEN and QUEUE_LEN u32s, and
 * SW_DROPS / HW_DROPS flags that pick the drops START and STOP trace.
 */
static const struct nla_attr_spec net_dm_attrs[] = {
	{ NET_DM_ATTR_ALERT_MODE,		NLA_KIND_U8,     1 },
	{ NET_DM_ATTR_TRUNC_LEN,		NLA_KIND_U32,    4 },
	{ NET_DM_ATTR_QUEUE_LEN,		NLA_KIND_U32,    4 },
	{ NET_DM_ATTR_SW_DROPS,			NLA_KIND_FLAG,   0 },
	{ NET_DM_ATTR_HW_DROPS,			NLA_KIND_FLAG,   0 },
};

/*
 * ALERT, PACKET_ALERT, CONFIG_NEW and STATS_NEW are kernel-to-userspace
 * ids with no op, so they are not listed.  CONFIG_GET and STATS_GET read
 * no attribute and validate strictly, so they are sent none.
 */
static const struct genl_cmd_grammar net_dm_cmds[] = {
	{ NET_DM_CMD_START,	"NET_DM_CMD_START" },
	{ NET_DM_CMD_STOP,	"NET_DM_CMD_STOP" },
	{ NET_DM_CMD_CONFIG,	"NET_DM_CMD_CONFIG" },
	{ NET_DM_CMD_CONFIG_GET,"NET_DM_CMD_CONFIG_GET", genl_no_attrs },
	{ NET_DM_CMD_STATS_GET,	"NET_DM_CMD_STATS_GET", genl_no_attrs },
};

struct genl_family_grammar fam_net_dm = {
	/* The uapi header has no NET_DM_GENL_NAME; the kernel registers the
	 * literal. */
	.name = "NET_DM",
	.cmds = net_dm_cmds,
	.n_cmds = ARRAY_SIZE(net_dm_cmds),
	.attrs = net_dm_attrs,
	.n_attrs = ARRAY_SIZE(net_dm_attrs),
};

#endif /* __has_include(<linux/net_dropmon.h>) */
