/*
 * Genetlink family grammar: devlink (hardware switch, NIC and bus-device
 * configuration), targeting net/devlink/ and its per-op policies in
 * net/devlink/netlink_gen.c.  The unprivileged *_GET commands and
 * NOTIFY_FILTER_SET are listed, keyed on the BUS_NAME / DEV_NAME pair,
 * with REGION_READ, a dump, and PORT_NEW and PORT_DEL, which are
 * GENL_ADMIN_PERM like the other NEW / SET / DEL writers.
 */

#include <linux/devlink.h>

#include "netlink-genl-families.h"
#include "utils.h"

/*
 * Each op takes the table of its own policy.  The GETs' doits validate
 * liberally, but the dumpits of PORT_GET, SB_GET, PARAM_GET and REGION_GET
 * strictly, refusing an id their policy has no slot for, and those of GET
 * and INFO_GET have no policy, which the genl core makes a reject-all one.
 * A doit's pre_doit answers -EINVAL without both names, PORT_GET's without
 * the port's index, and the handlers of SB_GET, PARAM_GET and REGION_GET
 * without the SB index, the param's name and the region's; a dump without
 * the names walks every instance.  The lookup answers names no instance
 * has -ENODEV (devlink_get_from_attrs_lock()), as it does a random
 * string, but since v7.1 the bus "devlink_index" takes an instance's
 * index, counted from 0, as the device name: seven draws in eight name
 * that bus or netdevsim's, and an index below 4 or one of the first
 * netdevsim devices.  The lookup sees only the requester's netns, so the
 * names meet the host's instances where the children stay in init_net (a
 * non-root run, or --no-startup-isolation), and none in a root run's
 * fresh netns unless netdevsim made one there.  DEVLINK_ATTR_INDEX, which
 * every policy takes too, is an enum value only the newest uapi headers
 * have, so it is left out.
 */
#ifndef DEVLINK_INDEX_BUS_NAME
#define DEVLINK_INDEX_BUS_NAME	"devlink_index"
#endif

static const char *const devlink_bus_names[] = {
	DEVLINK_INDEX_BUS_NAME, "netdevsim",
};

static const char *const devlink_dev_names[] = {
	"0", "1", "2", "3", "netdevsim0", "netdevsim1",
};

/*
 * The lookups behind the names find a port (devlink_port_get_from_attrs()),
 * a shared buffer (devlink_sb_get_from_attrs()), a param or a region that
 * the instance registered, and answer any other -ENODEV, -EINVAL or
 * -EOPNOTSUPP.  Ports and shared buffers are numbered from 0, netdevsim's
 * ports among them, so the indexes are small; the params are the generic
 * ones of devlink_param_generic[] (net/devlink/param.c) and netdevsim's two
 * driver params, and the regions netdevsim's and those that the ice,
 * ixgbe and mlx4 drivers create.
 */
static const char *const devlink_param_names[] = {
	"internal_error_reset", "max_macs", "enable_sriov",
	"region_snapshot_enable", "ignore_ari", "msix_vec_per_pf_max",
	"msix_vec_per_pf_min", "fw_load_policy", "reset_dev_on_drv_probe",
	"enable_roce", "enable_remote_dev_reset", "enable_eth", "enable_rdma",
	"enable_vnet", "enable_iwarp", "io_eq_size", "event_eq_size",
	"enable_phc", "clock_id", "total_vfs", "num_doorbells",
	"max_mac_per_vf", "max_sfs", "test1", "test2",
};

static const char *const devlink_region_names[] = {
	"dummy", "nvm-flash", "shadow-ram", "device-caps", "cr-space",
	"fw-health",
};

#define DEVLINK_NAME_SPECS(...) \
	{ DEVLINK_ATTR_BUS_NAME,	NLA_KIND_STRING_ONEOF, 0, 0, \
	  .words = devlink_bus_names, \
	  .n_words = ARRAY_SIZE(devlink_bus_names), ##__VA_ARGS__ }, \
	{ DEVLINK_ATTR_DEV_NAME,	NLA_KIND_STRING_ONEOF, 0, 0, \
	  .words = devlink_dev_names, \
	  .n_words = ARRAY_SIZE(devlink_dev_names), ##__VA_ARGS__ }

static const struct nla_attr_spec devlink_get_attrs[] = {
	DEVLINK_NAME_SPECS(.required = true),
};

static const struct nla_attr_spec devlink_dump_attrs[] = {
	DEVLINK_NAME_SPECS(),
};

static const struct nla_attr_spec devlink_port_get_attrs[] = {
	DEVLINK_NAME_SPECS(.required = true),
	{ DEVLINK_ATTR_PORT_INDEX,	NLA_KIND_U32_RANGE, 15, 0, .required = true },
};

static const struct nla_attr_spec devlink_sb_get_attrs[] = {
	DEVLINK_NAME_SPECS(.required = true),
	{ DEVLINK_ATTR_SB_INDEX,	NLA_KIND_U32_RANGE, 3, 0, .required = true },
};

static const struct nla_attr_spec devlink_param_get_attrs[] = {
	DEVLINK_NAME_SPECS(.required = true),
	{ DEVLINK_ATTR_PARAM_NAME,	NLA_KIND_STRING_ONEOF, 0, 0,
	  .words = devlink_param_names,
	  .n_words = ARRAY_SIZE(devlink_param_names), .required = true },
};

static const struct nla_attr_spec devlink_region_get_attrs[] = {
	DEVLINK_NAME_SPECS(.required = true),
	{ DEVLINK_ATTR_PORT_INDEX,	NLA_KIND_U32_RANGE, 15, 0 },
	{ DEVLINK_ATTR_REGION_NAME,	NLA_KIND_STRING_ONEOF, 0, 0,
	  .words = devlink_region_names,
	  .n_words = ARRAY_SIZE(devlink_region_names), .required = true },
};

/* NOTIFY_FILTER_SET validates strictly and needs no instance: the filter
 * it builds from whichever of these it gets replaces the socket's. */
static const struct nla_attr_spec devlink_notify_filter_set_attrs[] = {
	DEVLINK_NAME_SPECS(),
	{ DEVLINK_ATTR_PORT_INDEX,	NLA_KIND_U32_RANGE, 15, 0 },
};

/* REGION_READ reads a snapshot, or the region itself under DIRECT, from
 * CHUNK_ADDR for CHUNK_LEN bytes, resuming across dump calls.  It answers
 * -EINVAL without the region's name, or with neither SNAPSHOT_ID nor
 * DIRECT, which a mark cannot say. */
static const struct nla_attr_spec devlink_region_read_attrs[] = {
	DEVLINK_NAME_SPECS(.required = true),
	{ DEVLINK_ATTR_PORT_INDEX,		NLA_KIND_U32_RANGE, 15, 0 },
	{ DEVLINK_ATTR_REGION_NAME,		NLA_KIND_STRING_ONEOF, 0, 0,
	  .words = devlink_region_names,
	  .n_words = ARRAY_SIZE(devlink_region_names), .required = true },
	{ DEVLINK_ATTR_REGION_SNAPSHOT_ID,	NLA_KIND_U32,    4 },
	{ DEVLINK_ATTR_REGION_DIRECT,		NLA_KIND_FLAG,   0 },
	{ DEVLINK_ATTR_REGION_CHUNK_ADDR,	NLA_KIND_U64,    8 },
	{ DEVLINK_ATTR_REGION_CHUNK_LEN,	NLA_KIND_U64,    8 },
};

/* PORT_NEW asks the driver's port_new for a port and answers -EINVAL
 * without the flavour, which its policy holds to PCI_SF at most, or the
 * PCI PF number; it reads the SF number only for a PCI_SF port.  PORT_DEL
 * takes PORT_GET's table, its pre_doit needing the port's index too. */
static const struct nla_attr_spec devlink_port_new_attrs[] = {
	DEVLINK_NAME_SPECS(.required = true),
	{ DEVLINK_ATTR_PORT_INDEX,		NLA_KIND_U32_RANGE, 15, 0 },
	{ DEVLINK_ATTR_PORT_FLAVOUR,		NLA_KIND_U16_RANGE,
	  DEVLINK_PORT_FLAVOUR_PCI_SF, 0, .required = true },
	{ DEVLINK_ATTR_PORT_PCI_PF_NUMBER,	NLA_KIND_U16,    2,
	  .required = true },
	{ DEVLINK_ATTR_PORT_PCI_SF_NUMBER,	NLA_KIND_U32,    4 },
	{ DEVLINK_ATTR_PORT_CONTROLLER_NUMBER,	NLA_KIND_U32,    4 },
};

static const struct genl_cmd_grammar devlink_cmds[] = {
	{ DEVLINK_CMD_GET,        "DEVLINK_CMD_GET",
	  devlink_get_attrs, ARRAY_SIZE(devlink_get_attrs), genl_no_attrs },
	{ DEVLINK_CMD_PORT_GET,   "DEVLINK_CMD_PORT_GET",
	  devlink_port_get_attrs, ARRAY_SIZE(devlink_port_get_attrs),
	  devlink_dump_attrs, ARRAY_SIZE(devlink_dump_attrs) },
	{ DEVLINK_CMD_SB_GET,     "DEVLINK_CMD_SB_GET",
	  devlink_sb_get_attrs, ARRAY_SIZE(devlink_sb_get_attrs),
	  devlink_dump_attrs, ARRAY_SIZE(devlink_dump_attrs) },
	{ DEVLINK_CMD_PARAM_GET,  "DEVLINK_CMD_PARAM_GET",
	  devlink_param_get_attrs, ARRAY_SIZE(devlink_param_get_attrs),
	  devlink_dump_attrs, ARRAY_SIZE(devlink_dump_attrs) },
	{ DEVLINK_CMD_REGION_GET, "DEVLINK_CMD_REGION_GET",
	  devlink_region_get_attrs, ARRAY_SIZE(devlink_region_get_attrs),
	  devlink_dump_attrs, ARRAY_SIZE(devlink_dump_attrs) },
	{ DEVLINK_CMD_INFO_GET,   "DEVLINK_CMD_INFO_GET",
	  devlink_get_attrs, ARRAY_SIZE(devlink_get_attrs), genl_no_attrs },
	{ DEVLINK_CMD_NOTIFY_FILTER_SET, "DEVLINK_CMD_NOTIFY_FILTER_SET",
	  devlink_notify_filter_set_attrs,
	  ARRAY_SIZE(devlink_notify_filter_set_attrs) },
	{ DEVLINK_CMD_REGION_READ, "DEVLINK_CMD_REGION_READ",
	  devlink_region_read_attrs, ARRAY_SIZE(devlink_region_read_attrs) },
	{ DEVLINK_CMD_PORT_NEW,   "DEVLINK_CMD_PORT_NEW",
	  devlink_port_new_attrs, ARRAY_SIZE(devlink_port_new_attrs) },
	{ DEVLINK_CMD_PORT_DEL,   "DEVLINK_CMD_PORT_DEL",
	  devlink_port_get_attrs, ARRAY_SIZE(devlink_port_get_attrs) },
};

struct genl_family_grammar fam_devlink = {
	.name = DEVLINK_GENL_NAME,
	.cmds = devlink_cmds,
	.n_cmds = ARRAY_SIZE(devlink_cmds),
	.default_version = DEVLINK_GENL_VERSION,
};
