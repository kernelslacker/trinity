/*
 * Genetlink family grammar: net-shaper, the 6.13+ per-netdev HW rate
 * limiting control plane (net/shaper/).  The inner HANDLE attribute
 * namespace is not listed, and the CAPS one only for CAP_GET; see the
 * attribute tables.
 */

/* Keeps the TU non-empty when the guard below drops the family. */
#include "arch.h"

#if __has_include(<linux/net_shaper.h>)

#include "kernel/net_shaper.h"
#include "netlink-genl-families.h"
#include "utils.h"

/*
 * CAP_GET reads the NET_SHAPER_A_CAPS_* namespace of its own, not the
 * top-level one the other cmds share (net_shaper_cap_get_do_nl_policy and
 * its dump's, in net/shaper/shaper_nl_gen.c), and the strict parse turns
 * an id past CAPS_SCOPE away.  The doit takes the netdev, which
 * net_shaper_nl_cap_pre_doit() needs, and a scope of at most 3
 * (NET_SHAPER_SCOPE_MAX), which net_shaper_nl_cap_get_doit() needs; the
 * dump takes the netdev alone, which its pre_dumpit needs.
 */
static const struct nla_attr_spec net_shaper_cap_get_attrs[] = {
	{ NET_SHAPER_A_CAPS_IFINDEX,	NLA_KIND_U32,       4, 0,
	  .required = true },
	{ NET_SHAPER_A_CAPS_SCOPE,	NLA_KIND_U32_RANGE, 3, 0,
	  .required = true },
};

static const struct nla_attr_spec net_shaper_cap_get_dump_attrs[] = {
	{ NET_SHAPER_A_CAPS_IFINDEX,	NLA_KIND_U32,       4, 0,
	  .required = true },
};

/*
 * net_shaper exposes five user-callable commands.  SET / DELETE /
 * GROUP are GENL_ADMIN_PERM, which the genl core checks before the
 * nla_policy walker runs; CAP_GET / GET are not.  Listing every id
 * exercises every per-cmd parser symmetrically for a child that
 * passes that check.
 */
static const struct genl_cmd_grammar net_shaper_cmds[] = {
	{ NET_SHAPER_CMD_CAP_GET,	"NET_SHAPER_CMD_CAP_GET",
	  net_shaper_cap_get_attrs, ARRAY_SIZE(net_shaper_cap_get_attrs),
	  net_shaper_cap_get_dump_attrs,
	  ARRAY_SIZE(net_shaper_cap_get_dump_attrs) },
	{ NET_SHAPER_CMD_GET,		"NET_SHAPER_CMD_GET" },
	{ NET_SHAPER_CMD_SET,		"NET_SHAPER_CMD_SET" },
	{ NET_SHAPER_CMD_DELETE,	"NET_SHAPER_CMD_DELETE" },
	{ NET_SHAPER_CMD_GROUP,		"NET_SHAPER_CMD_GROUP" },
};

/*
 * Attribute spec follows the top-level NET_SHAPER_A_* enum in
 * <linux/net_shaper.h>.  IFINDEX is the u32 netdev selector that
 * every cmd keys on.  METRIC is a u32 enum (BPS / PPS).  BW_MIN /
 * BW_MAX / BURST are u64 rate/burst-size scalars; PRIORITY / WEIGHT
 * are u32 scheduling scalars.  HANDLE, PARENT, and LEAVES are the
 * three nested attrs.  The kernel recurses into them (HANDLE and
 * PARENT through net_shaper_handle_nl_policy, LEAVES through
 * net_shaper_leaf_info_nl_policy, both NLA_POLICY_NESTED in
 * net/shaper/shaper_nl_gen.c), but the generator has no per-nest
 * table: it fills each container with 1-3 children drawn from this
 * flat one, so each child is checked against the inner policy entry
 * that shares its attribute number.  The inner
 * NET_SHAPER_A_HANDLE_{SCOPE,ID} and NET_SHAPER_A_CAPS_* enums share
 * id 1..N with the top-level namespace; the shim header carries
 * #ifndef-guarded fallbacks for those inner ids for the next reader
 * who extends the grammar to typed nested emission, and CAP_GET's
 * tables above use the CAPS ones.
 */
static const struct nla_attr_spec net_shaper_attrs[] = {
	{ NET_SHAPER_A_HANDLE,		NLA_KIND_NESTED, 0 },
	{ NET_SHAPER_A_METRIC,		NLA_KIND_U32,    4 },
	{ NET_SHAPER_A_BW_MIN,		NLA_KIND_U64,    8 },
	{ NET_SHAPER_A_BW_MAX,		NLA_KIND_U64,    8 },
	{ NET_SHAPER_A_BURST,		NLA_KIND_U64,    8 },
	{ NET_SHAPER_A_PRIORITY,	NLA_KIND_U32,    4 },
	{ NET_SHAPER_A_WEIGHT,		NLA_KIND_U32,    4 },
	{ NET_SHAPER_A_IFINDEX,		NLA_KIND_U32,    4 },
	{ NET_SHAPER_A_PARENT,		NLA_KIND_NESTED, 0 },
	{ NET_SHAPER_A_LEAVES,		NLA_KIND_NESTED, 0 },
};

struct genl_family_grammar fam_net_shaper = {
	.name = NET_SHAPER_FAMILY_NAME,
	.cmds = net_shaper_cmds,
	.n_cmds = ARRAY_SIZE(net_shaper_cmds),
	.attrs = net_shaper_attrs,
	.n_attrs = ARRAY_SIZE(net_shaper_attrs),
	.default_version = NET_SHAPER_FAMILY_VERSION,
};

#endif /* __has_include(<linux/net_shaper.h>) */
