#pragma once

#include <linux/xfrm.h>

/*
 * The newer XFRMA_* request attributes, which older system headers lack;
 * configure probes each, as enum members have no #define of their own.
 */
#ifndef HAVE_XFRMA_NAT_KEEPALIVE_INTERVAL
#define XFRMA_NAT_KEEPALIVE_INTERVAL	34
#endif
#ifndef HAVE_XFRMA_SA_PCPU
#define XFRMA_SA_PCPU			35
#endif
#ifndef HAVE_XFRMA_IPTFS_DROP_TIME
#define XFRMA_IPTFS_DROP_TIME		36
#endif
#ifndef HAVE_XFRMA_IPTFS_REORDER_WINDOW
#define XFRMA_IPTFS_REORDER_WINDOW	37
#endif
#ifndef HAVE_XFRMA_IPTFS_DONT_FRAG
#define XFRMA_IPTFS_DONT_FRAG		38
#endif
#ifndef HAVE_XFRMA_IPTFS_INIT_DELAY
#define XFRMA_IPTFS_INIT_DELAY		39
#endif
#ifndef HAVE_XFRMA_IPTFS_MAX_QSIZE
#define XFRMA_IPTFS_MAX_QSIZE		40
#endif
#ifndef HAVE_XFRMA_IPTFS_PKT_SIZE
#define XFRMA_IPTFS_PKT_SIZE		41
#endif
