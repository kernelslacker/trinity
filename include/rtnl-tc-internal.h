#pragma once

/* The tc action builders (net/netlink/tc/act.c), shared with the filter
 * shape in net/netlink/tc/cls.c and the action payloads in
 * net/netlink/msg-rtnl-tc.c. */

#include <stddef.h>

struct sock_filter;

size_t build_tca_root_tab_nested(unsigned char *p, size_t avail);
/* A police action's options; a classifier's legacy police too. */
size_t build_police_options(unsigned char *p, size_t avail);
/* Writes up to four instructions; returns how many. */
unsigned int build_act_bpf_classic(struct sock_filter *insns);
