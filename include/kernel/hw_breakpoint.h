#pragma once

/*
 * HW_BREAKPOINT_LEN_* are enum members of <linux/hw_breakpoint.h>, not
 * macros, so configure compile-tests each and emits HAVE_<SYMBOL>; a
 * fallback below exists only where the header lacks the member.  The header
 * is pulled in first so its enum is parsed ahead of any fallback.
 */
#if __has_include(<linux/hw_breakpoint.h>)
#include <linux/hw_breakpoint.h>
#endif

#ifndef HAVE_HW_BREAKPOINT_LEN_1
#define HW_BREAKPOINT_LEN_1 1
#endif
#ifndef HAVE_HW_BREAKPOINT_LEN_2
#define HW_BREAKPOINT_LEN_2 2
#endif
#ifndef HAVE_HW_BREAKPOINT_LEN_3
#define HW_BREAKPOINT_LEN_3 3
#endif
#ifndef HAVE_HW_BREAKPOINT_LEN_4
#define HW_BREAKPOINT_LEN_4 4
#endif
#ifndef HAVE_HW_BREAKPOINT_LEN_5
#define HW_BREAKPOINT_LEN_5 5
#endif
#ifndef HAVE_HW_BREAKPOINT_LEN_6
#define HW_BREAKPOINT_LEN_6 6
#endif
#ifndef HAVE_HW_BREAKPOINT_LEN_7
#define HW_BREAKPOINT_LEN_7 7
#endif
#ifndef HAVE_HW_BREAKPOINT_LEN_8
#define HW_BREAKPOINT_LEN_8 8
#endif

#ifndef _LINUX_HW_BREAKPOINT_H
enum {
        HW_BREAKPOINT_EMPTY     = 0,
        HW_BREAKPOINT_R         = 1,
        HW_BREAKPOINT_W         = 2,
        HW_BREAKPOINT_RW        = HW_BREAKPOINT_R | HW_BREAKPOINT_W,
        HW_BREAKPOINT_X         = 4,
        HW_BREAKPOINT_INVALID   = HW_BREAKPOINT_RW | HW_BREAKPOINT_X,
};
#endif
