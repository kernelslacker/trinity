#pragma once

/*
 * Wrapper around <linux/l2tp.h> that ships #ifndef-guarded fallbacks
 * for the L2TP UAPI values used by net/netlink/genl/l2tp.c.  The real
 * header is pulled in behind __has_include so stripped sysroots that
 * don't ship <linux/l2tp.h> still compile; per-symbol #ifndef fallbacks
 * then supply any missing values.  The numbering below matches
 * include/uapi/linux/l2tp.h and is stable UAPI.
 */
#if __has_include(<linux/l2tp.h>)
#include <linux/l2tp.h>
#endif

#ifndef L2TP_GENL_NAME
#define L2TP_GENL_NAME			"l2tp"
#endif

#ifndef HAVE_L2TP_CMD_TUNNEL_CREATE
#define L2TP_CMD_TUNNEL_CREATE		1
#endif
#ifndef HAVE_L2TP_CMD_TUNNEL_DELETE
#define L2TP_CMD_TUNNEL_DELETE		2
#endif
#ifndef HAVE_L2TP_CMD_TUNNEL_MODIFY
#define L2TP_CMD_TUNNEL_MODIFY		3
#endif
#ifndef HAVE_L2TP_CMD_TUNNEL_GET
#define L2TP_CMD_TUNNEL_GET		4
#endif
#ifndef HAVE_L2TP_CMD_SESSION_CREATE
#define L2TP_CMD_SESSION_CREATE		5
#endif
#ifndef HAVE_L2TP_CMD_SESSION_DELETE
#define L2TP_CMD_SESSION_DELETE		6
#endif
#ifndef HAVE_L2TP_CMD_SESSION_MODIFY
#define L2TP_CMD_SESSION_MODIFY		7
#endif
#ifndef HAVE_L2TP_CMD_SESSION_GET
#define L2TP_CMD_SESSION_GET		8
#endif

#ifndef HAVE_L2TP_ATTR_PW_TYPE
#define L2TP_ATTR_PW_TYPE		1
#endif
#ifndef HAVE_L2TP_ATTR_ENCAP_TYPE
#define L2TP_ATTR_ENCAP_TYPE		2
#endif
#ifndef HAVE_L2TP_ATTR_PROTO_VERSION
#define L2TP_ATTR_PROTO_VERSION		7
#endif
#ifndef HAVE_L2TP_ATTR_IFNAME
#define L2TP_ATTR_IFNAME		8
#endif
#ifndef HAVE_L2TP_ATTR_CONN_ID
#define L2TP_ATTR_CONN_ID		9
#endif
#ifndef HAVE_L2TP_ATTR_PEER_CONN_ID
#define L2TP_ATTR_PEER_CONN_ID		10
#endif
#ifndef HAVE_L2TP_ATTR_SESSION_ID
#define L2TP_ATTR_SESSION_ID		11
#endif
#ifndef HAVE_L2TP_ATTR_PEER_SESSION_ID
#define L2TP_ATTR_PEER_SESSION_ID	12
#endif
#ifndef HAVE_L2TP_ATTR_FD
#define L2TP_ATTR_FD			23
#endif
#ifndef HAVE_L2TP_ATTR_IP_SADDR
#define L2TP_ATTR_IP_SADDR		24
#endif
#ifndef HAVE_L2TP_ATTR_IP_DADDR
#define L2TP_ATTR_IP_DADDR		25
#endif
#ifndef HAVE_L2TP_ATTR_UDP_SPORT
#define L2TP_ATTR_UDP_SPORT		26
#endif
#ifndef HAVE_L2TP_ATTR_UDP_DPORT
#define L2TP_ATTR_UDP_DPORT		27
#endif

#ifndef HAVE_L2TP_PWTYPE_ETH
#define L2TP_PWTYPE_ETH			0x0005
#endif

#ifndef HAVE_L2TP_ENCAPTYPE_UDP
#define L2TP_ENCAPTYPE_UDP		0
#endif
#ifndef HAVE_L2TP_ENCAPTYPE_IP
#define L2TP_ENCAPTYPE_IP		1
#endif

#ifndef HAVE_L2TP_ATTR_IP6_SADDR
#define L2TP_ATTR_IP6_SADDR		31
#endif
#ifndef HAVE_L2TP_ATTR_IP6_DADDR
#define L2TP_ATTR_IP6_DADDR		32
#endif
#ifndef HAVE_L2TP_ATTR_UDP_ZERO_CSUM6_TX
#define L2TP_ATTR_UDP_ZERO_CSUM6_TX	33
#endif
#ifndef HAVE_L2TP_ATTR_UDP_ZERO_CSUM6_RX
#define L2TP_ATTR_UDP_ZERO_CSUM6_RX	34
#endif
#ifndef HAVE_L2TP_ATTR_PAD
#define L2TP_ATTR_PAD			35
#endif
#ifndef HAVE_L2TP_ATTR_RX_COOKIE_DISCARDS
#define L2TP_ATTR_RX_COOKIE_DISCARDS	10
#endif
#ifndef HAVE_L2TP_ATTR_RX_INVALID
#define L2TP_ATTR_RX_INVALID		11
#endif

