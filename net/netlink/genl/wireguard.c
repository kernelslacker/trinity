/*
 * Genetlink family grammar: wireguard, targeting
 * drivers/net/wireguard/netlink.c and its generated policy in
 * drivers/net/wireguard/generated/netlink.c.  Both ops are
 * GENL_UNS_ADMIN_PERM.  SET_DEVICE walks the nested PEERS / ALLOWEDIPS
 * tree and feeds wg_allowedips_insert_v4 / _v6.
 */

#if __has_include(<linux/wireguard.h>)

#include <sys/socket.h>
#include <linux/wireguard.h>

#include "netlink-genl-families.h"
#include "utils.h"

#include "kernel/wireguard.h"

/*
 * The ops validate strictly, and each nest's policy reuses ids 1 to 4 for
 * other types: WGDEVICE_A_IFINDEX, WGPEER_A_PUBLIC_KEY and
 * WGALLOWEDIP_A_FAMILY are all id 1.  So each level is a table, and PEERS
 * and ALLOWEDIPS, which are NLA_POLICY_NESTED_ARRAY, are arrays of elements
 * that each hold a stream of the next level down.
 *
 * The keys and LAST_HANDSHAKE_TIME are NLA_POLICY_EXACT_LEN.  ENDPOINT and
 * IPADDR are NLA_POLICY_MIN_LEN, but set_peer() takes only a sockaddr_in or
 * sockaddr_in6 of its family (16 or 28 bytes), which ENDPOINT is drawn as,
 * and set_allowedip() only 4 or 16, the triple of family, ipaddr and cidr
 * that feeds wg_allowedips_insert_v4/v6.
 * The FLAGS words are NLA_POLICY_MASK of the flags enums: REPLACE_PEERS for
 * the device, the three peer flags, REMOVE_ME for an allowed ip.
 *
 * set_peer() answers a peer without a PUBLIC_KEY -EINVAL, and
 * set_allowedip() an allowed ip that lacks any of FAMILY, IPADDR and
 * CIDR_MASK, so those are marked required.  It inserts only an AF_INET
 * address of 4 bytes with a mask up to 32 or an AF_INET6 one of 16 with a
 * mask up to 128, and passes over the rest, so the family is one of the two
 * and the mask a byte up to 128; drawn apart, about a quarter of the
 * triples fit.
 *
 * The device lookup wants exactly one of IFINDEX and IFNAME, which a mark
 * cannot say; both ops leave the two to the random draws.  A lane child's
 * netns numbers its devices from lo's 1, so the index is a small one, and a
 * wireguard device that RTM_NEWLINK made there is "wireguard0" or
 * "wireguard1" without IFLA_IFNAME (rtnl_newlink_create() names it
 * "wireguard%d") and one of gen_link_ifname()'s names, lo aside, with it.
 */
static const char *const wireguard_ifnames[] = {
	"wireguard0", "wireguard1", "eth0", "br0", "bond0", "veth0", "dummy0",
	"wlan0", "tun0",
};

static const unsigned int wireguard_families[] = { AF_INET, AF_INET6 };

static const struct nla_attr_spec wireguard_allowedip_attrs[] = {
	{ WGALLOWEDIP_A_FAMILY,		NLA_KIND_U16_ONEOF, 0, 0,
	  .oneof = wireguard_families, .n_oneof = ARRAY_SIZE(wireguard_families),
	  .required = true },
	{ WGALLOWEDIP_A_IPADDR,		NLA_KIND_BINARY_FIXED2, 16, 4,
	  .required = true },
	{ WGALLOWEDIP_A_CIDR_MASK,	NLA_KIND_U8_RANGE, 128, 0, .required = true },
	{ WGALLOWEDIP_A_FLAGS,		NLA_KIND_U32_MASK, WGALLOWEDIP_F_REMOVE_ME },
};

static const struct nla_attr_spec wireguard_peer_attrs[] = {
	{ WGPEER_A_PUBLIC_KEY,		NLA_KIND_BINARY_FIXED2, WG_KEY_LEN, WG_KEY_LEN,
	  .required = true },
	{ WGPEER_A_PRESHARED_KEY,	NLA_KIND_BINARY_FIXED2, WG_KEY_LEN, WG_KEY_LEN },
	{ WGPEER_A_FLAGS,		NLA_KIND_U32_MASK,
	  WGPEER_F_REMOVE_ME | WGPEER_F_REPLACE_ALLOWEDIPS | WGPEER_F_UPDATE_ONLY },
	{ WGPEER_A_ENDPOINT,		NLA_KIND_SOCKADDR, 0, 0 },
	{ WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL, NLA_KIND_U16, 2 },
	{ WGPEER_A_LAST_HANDSHAKE_TIME,	NLA_KIND_BINARY_FIXED2, 16, 16 },
	{ WGPEER_A_RX_BYTES,		NLA_KIND_U64,    8 },
	{ WGPEER_A_TX_BYTES,		NLA_KIND_U64,    8 },
	{ WGPEER_A_ALLOWEDIPS,		NLA_KIND_NESTED_ARRAY, 0, 0,
	  wireguard_allowedip_attrs, ARRAY_SIZE(wireguard_allowedip_attrs) },
	/* set_peer() answers -EPFNOSUPPORT to any version but 1 */
	{ WGPEER_A_PROTOCOL_VERSION,	NLA_KIND_U32_RANGE, 1, 1 },
};

/* IFNAME is an NLA_NUL_STRING of at most IFNAMSIZ - 1 bytes. */
#define WIREGUARD_DEVICE_SPECS \
	{ WGDEVICE_A_IFINDEX,		NLA_KIND_U32_RANGE, 16, 1 }, \
	{ WGDEVICE_A_IFNAME,		NLA_KIND_STRING_ONEOF, 0, 0, \
	  .words = wireguard_ifnames, .n_words = ARRAY_SIZE(wireguard_ifnames) }

static const struct nla_attr_spec wireguard_get_device_attrs[] = {
	WIREGUARD_DEVICE_SPECS,
};

static const struct nla_attr_spec wireguard_set_device_attrs[] = {
	WIREGUARD_DEVICE_SPECS,
	{ WGDEVICE_A_PRIVATE_KEY,	NLA_KIND_BINARY_FIXED2, WG_KEY_LEN, WG_KEY_LEN },
	{ WGDEVICE_A_PUBLIC_KEY,	NLA_KIND_BINARY_FIXED2, WG_KEY_LEN, WG_KEY_LEN },
	{ WGDEVICE_A_FLAGS,		NLA_KIND_U32_MASK, WGDEVICE_F_REPLACE_PEERS },
	{ WGDEVICE_A_LISTEN_PORT,	NLA_KIND_U16,    2 },
	{ WGDEVICE_A_FWMARK,		NLA_KIND_U32,    4 },
	{ WGDEVICE_A_PEERS,		NLA_KIND_NESTED_ARRAY, 0, 0,
	  wireguard_peer_attrs, ARRAY_SIZE(wireguard_peer_attrs) },
};

/*
 * GET_DEVICE is a dump and its policy ends at IFNAME, so the keys and the
 * peers a flat table drew for it were an -EINVAL.
 */
static const struct genl_cmd_grammar wireguard_cmds[] = {
	{ WG_CMD_GET_DEVICE, "WG_CMD_GET_DEVICE",
	  wireguard_get_device_attrs, ARRAY_SIZE(wireguard_get_device_attrs) },
	{ WG_CMD_SET_DEVICE, "WG_CMD_SET_DEVICE",
	  wireguard_set_device_attrs, ARRAY_SIZE(wireguard_set_device_attrs) },
};

struct genl_family_grammar fam_wireguard = {
	.name = WG_GENL_NAME,
	.cmds = wireguard_cmds,
	.n_cmds = ARRAY_SIZE(wireguard_cmds),
	.default_version = WG_GENL_VERSION,
};

#endif /* __has_include(<linux/wireguard.h>) */
