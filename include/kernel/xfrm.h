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

/*
 * XFRM_MSG_MIGRATE_STATE moves one SA, keyed by its id, to new addresses
 * (xfrm_do_migrate_state()).  The type has a #define of its own; its
 * header struct does not, so trinity carries its own copy of the layout
 * under another name, which is all the kernel's copy of the header needs.
 */
#ifndef XFRM_MSG_MIGRATE_STATE
#define XFRM_MSG_MIGRATE_STATE	0x29
#endif

struct trinity_xfrm_user_migrate_state {
	struct xfrm_usersa_id	id;
	xfrm_address_t		new_daddr;
	xfrm_address_t		new_saddr;
	struct xfrm_mark	old_mark;
	struct xfrm_selector	new_sel;
	__u32			new_reqid;
	__u32			flags;
	__u16			new_family;
	__u16			reserved;
};

/* XFRM_MIGRATE_STATE_CLEAR_OFFLOAD | XFRM_MIGRATE_STATE_UPDATE_H2H_SEL,
 * the flags the header may carry; enum members, so no #ifndef finds them. */
#define TRINITY_XFRM_MIGRATE_STATE_FLAGS	0x3

/*
 * include/net/xfrm.h's cap, not uapi, on the templates a policy holds and
 * the SAs one MIGRATE moves: copy_from_user_tmpl() and
 * copy_from_user_migrate() refuse an XFRMA_TMPL or XFRMA_MIGRATE holding
 * more.
 */
#ifndef XFRM_MAX_DEPTH
#define XFRM_MAX_DEPTH	6
#endif
