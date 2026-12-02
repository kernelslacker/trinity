#pragma once

/* The tc action builders (net/netlink/tc/act.c), shared with the qdisc,
 * filter and stats payloads in net/netlink/msg-rtnl-tc.c. */

#include <stddef.h>

size_t build_tca_root_tab_nested(unsigned char *p, size_t avail);
