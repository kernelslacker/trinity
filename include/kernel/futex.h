#pragma once

/*
 * Wrapper around <linux/futex.h> that ships #ifndef-guarded fallbacks for
 * FUTEX_32 (an alias for the FUTEX2 size-U32 encoding) and FUTEX_NO_NODE
 * (the "no NUMA node preference" sentinel used in FUTEX2_MPOL waiters),
 * and for the robust-unlock modifiers and the ops built from them.
 * Defined locally so trinity builds against older kernel headers that
 * predate those UAPI additions.
 */
#include <linux/futex.h>

#ifndef FUTEX_32
#define FUTEX_32		FUTEX2_SIZE_U32
#endif

/* Sentinel for "no NUMA node preference" in FUTEX2_MPOL waiters. */
#ifndef FUTEX_NO_NODE
#define FUTEX_NO_NODE		(-1)
#endif

#ifndef FUTEX2_SIZE_U8
#define FUTEX2_SIZE_U8		0x00
#endif
#ifndef FUTEX2_SIZE_U16
#define FUTEX2_SIZE_U16		0x01
#endif
#ifndef FUTEX2_SIZE_U32
#define FUTEX2_SIZE_U32		0x02
#endif
#ifndef FUTEX2_SIZE_U64
#define FUTEX2_SIZE_U64		0x03
#endif
#ifndef FUTEX2_NUMA
#define FUTEX2_NUMA		0x04
#endif
#ifndef FUTEX2_MPOL
#define FUTEX2_MPOL		0x08
#endif
#ifndef FUTEX2_PRIVATE
#define FUTEX2_PRIVATE		0x80
#endif

#ifndef FUTEX_ROBUST_UNLOCK
#define FUTEX_ROBUST_UNLOCK	512
#endif

#ifndef FUTEX_ROBUST_LIST32
#define FUTEX_ROBUST_LIST32	1024
#endif

/*
 * Composite robust-unlock ops: a real base cmd OR'd with the robust-unlock
 * (and optionally the LIST32) modifier bit.  The modifier bits are in the
 * FUTEX_CMD_MASK exclusion set, so feeding them bare to the op pool masks
 * down to cmd 0 (FUTEX_WAIT) and the robust-unlock dispatch is never
 * reached.  Mirror the uapi composite definitions instead.
 */
#ifndef FUTEX_UNLOCK_PI_LIST64
#define FUTEX_UNLOCK_PI_LIST64		(FUTEX_UNLOCK_PI | FUTEX_ROBUST_UNLOCK)
#endif
#ifndef FUTEX_UNLOCK_PI_LIST64_PRIVATE
#define FUTEX_UNLOCK_PI_LIST64_PRIVATE	(FUTEX_UNLOCK_PI_LIST64 | FUTEX_PRIVATE_FLAG)
#endif
#ifndef FUTEX_UNLOCK_PI_LIST32
#define FUTEX_UNLOCK_PI_LIST32		(FUTEX_UNLOCK_PI | FUTEX_ROBUST_UNLOCK | \
					 FUTEX_ROBUST_LIST32)
#endif
#ifndef FUTEX_UNLOCK_PI_LIST32_PRIVATE
#define FUTEX_UNLOCK_PI_LIST32_PRIVATE	(FUTEX_UNLOCK_PI_LIST32 | FUTEX_PRIVATE_FLAG)
#endif

#ifndef FUTEX_UNLOCK_WAKE_LIST64
#define FUTEX_UNLOCK_WAKE_LIST64	(FUTEX_WAKE | FUTEX_ROBUST_UNLOCK)
#endif
#ifndef FUTEX_UNLOCK_WAKE_LIST64_PRIVATE
#define FUTEX_UNLOCK_WAKE_LIST64_PRIVATE (FUTEX_UNLOCK_WAKE_LIST64 | FUTEX_PRIVATE_FLAG)
#endif
#ifndef FUTEX_UNLOCK_WAKE_LIST32
#define FUTEX_UNLOCK_WAKE_LIST32	(FUTEX_WAKE | FUTEX_ROBUST_UNLOCK | \
					 FUTEX_ROBUST_LIST32)
#endif
#ifndef FUTEX_UNLOCK_WAKE_LIST32_PRIVATE
#define FUTEX_UNLOCK_WAKE_LIST32_PRIVATE (FUTEX_UNLOCK_WAKE_LIST32 | FUTEX_PRIVATE_FLAG)
#endif

#ifndef FUTEX_UNLOCK_BITSET_LIST64
#define FUTEX_UNLOCK_BITSET_LIST64	(FUTEX_WAKE_BITSET | FUTEX_ROBUST_UNLOCK)
#endif
#ifndef FUTEX_UNLOCK_BITSET_LIST64_PRIVATE
#define FUTEX_UNLOCK_BITSET_LIST64_PRIVATE (FUTEX_UNLOCK_BITSET_LIST64 | FUTEX_PRIVATE_FLAG)
#endif
#ifndef FUTEX_UNLOCK_BITSET_LIST32
#define FUTEX_UNLOCK_BITSET_LIST32	(FUTEX_WAKE_BITSET | FUTEX_ROBUST_UNLOCK | \
					 FUTEX_ROBUST_LIST32)
#endif
#ifndef FUTEX_UNLOCK_BITSET_LIST32_PRIVATE
#define FUTEX_UNLOCK_BITSET_LIST32_PRIVATE (FUTEX_UNLOCK_BITSET_LIST32 | FUTEX_PRIVATE_FLAG)
#endif
