/*
 * Genetlink family grammar: thermal (kernel thermal subsystem), targeting
 * thermal_genl_policy and the handlers in drivers/thermal/thermal_netlink.c.
 * None of its nine ops is GENL_ADMIN_PERM, but the THRESHOLD_ADD, _DELETE
 * and _FLUSH handlers test capable(CAP_SYS_ADMIN) first.  The six nested
 * containers are output-only; the input ids are read flat from the top
 * level.
 */

#if __has_include(<linux/thermal.h>)

#include "kernel/thermal.h"
#include "netlink-genl-families.h"
#include "utils.h"

/*
 * Every op parses thermal_genl_policy liberally, and the handlers read
 * three of its ids, so each op takes a table of what its handler reads.
 * TZ_GET_TRIP, TZ_GET_TEMP, TZ_GET_GOV, THRESHOLD_GET and THRESHOLD_FLUSH
 * answer -EINVAL without TZ_ID, and THRESHOLD_ADD and THRESHOLD_DELETE
 * without TZ_ID, THRESHOLD_TEMP or THRESHOLD_DIRECTION; a table of one
 * needs no mark.  thermal_zone_get_by_id() answers an id no zone has
 * -EINVAL, and zone ids are ida numbers from 0, so TZ_ID is drawn from 0 to
 * 15.  The dumpits of TZ_GET_ID and CDEV_GET read no attribute and are
 * GENL_DONT_VALIDATE_DUMP, so the genl core parses none, and they take
 * none.  TZ_GET_MODE is in the uapi enum but thermal_genl_ops[] registers
 * no op for it; the THERMAL_GENL_EVENT_* ids are the kernel-to-userspace
 * notification channel.
 */
static const struct nla_attr_spec thermal_tz_attrs[] = {
	{ THERMAL_GENL_ATTR_TZ_ID,		NLA_KIND_U32_RANGE, 15, 0 },
};

static const struct nla_attr_spec thermal_threshold_attrs[] = {
	{ THERMAL_GENL_ATTR_TZ_ID,		NLA_KIND_U32_RANGE, 15, 0,
	  .required = true },
	{ THERMAL_GENL_ATTR_THRESHOLD_TEMP,	NLA_KIND_U32,    4,
	  .required = true },
	{ THERMAL_GENL_ATTR_THRESHOLD_DIRECTION, NLA_KIND_U32,   4,
	  .required = true },
};

static const struct genl_cmd_grammar thermal_cmds[] = {
	{ THERMAL_GENL_CMD_TZ_GET_ID,		"THERMAL_GENL_CMD_TZ_GET_ID",
	  genl_no_attrs },
	{ THERMAL_GENL_CMD_TZ_GET_TRIP,		"THERMAL_GENL_CMD_TZ_GET_TRIP",
	  thermal_tz_attrs, ARRAY_SIZE(thermal_tz_attrs) },
	{ THERMAL_GENL_CMD_TZ_GET_TEMP,		"THERMAL_GENL_CMD_TZ_GET_TEMP",
	  thermal_tz_attrs, ARRAY_SIZE(thermal_tz_attrs) },
	{ THERMAL_GENL_CMD_TZ_GET_GOV,		"THERMAL_GENL_CMD_TZ_GET_GOV",
	  thermal_tz_attrs, ARRAY_SIZE(thermal_tz_attrs) },
	{ THERMAL_GENL_CMD_CDEV_GET,		"THERMAL_GENL_CMD_CDEV_GET",
	  genl_no_attrs },
	{ THERMAL_GENL_CMD_THRESHOLD_GET,	"THERMAL_GENL_CMD_THRESHOLD_GET",
	  thermal_tz_attrs, ARRAY_SIZE(thermal_tz_attrs) },
	{ THERMAL_GENL_CMD_THRESHOLD_ADD,	"THERMAL_GENL_CMD_THRESHOLD_ADD",
	  thermal_threshold_attrs, ARRAY_SIZE(thermal_threshold_attrs) },
	{ THERMAL_GENL_CMD_THRESHOLD_DELETE,	"THERMAL_GENL_CMD_THRESHOLD_DELETE",
	  thermal_threshold_attrs, ARRAY_SIZE(thermal_threshold_attrs) },
	{ THERMAL_GENL_CMD_THRESHOLD_FLUSH,	"THERMAL_GENL_CMD_THRESHOLD_FLUSH",
	  thermal_tz_attrs, ARRAY_SIZE(thermal_tz_attrs) },
};

struct genl_family_grammar fam_thermal = {
	.name = "thermal",
	.cmds = thermal_cmds,
	.n_cmds = ARRAY_SIZE(thermal_cmds),
};

#endif /* __has_include(<linux/thermal.h>) */
