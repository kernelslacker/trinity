#pragma once

#include <linux/prctl.h>

#ifndef PR_MCE_KILL_CLEAR
#define PR_MCE_KILL_CLEAR	0
#define PR_MCE_KILL_SET		1
#define PR_MCE_KILL_LATE	0
#define PR_MCE_KILL_EARLY	1
#define PR_MCE_KILL_DEFAULT	2
#endif
#ifndef PR_MCE_KILL_GET
#define PR_MCE_KILL_GET 34
#endif

/* Yama's: security/yama/yama_lsm.c. */
#ifndef PR_SET_PTRACER
#define PR_SET_PTRACER		0x59616d61
#endif
#ifndef PR_SET_PTRACER_ANY
#define PR_SET_PTRACER_ANY	((unsigned long)-1)
#endif

#ifndef PR_SET_MM
#define PR_SET_MM               35
#endif
#ifndef PR_SET_MM_START_CODE
#define PR_SET_MM_START_CODE		1
#define PR_SET_MM_END_CODE		2
#define PR_SET_MM_START_DATA		3
#define PR_SET_MM_END_DATA		4
#define PR_SET_MM_START_STACK		5
#define PR_SET_MM_START_BRK		6
#define PR_SET_MM_BRK			7
#define PR_SET_MM_ARG_START		8
#define PR_SET_MM_ARG_END		9
#define PR_SET_MM_ENV_START		10
#define PR_SET_MM_ENV_END		11
#define PR_SET_MM_AUXV			12
#define PR_SET_MM_EXE_FILE		13
#endif
#ifndef PR_SET_MM_MAP
#define PR_SET_MM_MAP			14
#define PR_SET_MM_MAP_SIZE		15
#endif

#ifndef PR_SET_CHILD_SUBREAPER
#define PR_SET_CHILD_SUBREAPER  36
#define PR_GET_CHILD_SUBREAPER  37
#endif

#ifndef PR_SET_NO_NEW_PRIVS
#define PR_SET_NO_NEW_PRIVS     38
#define PR_GET_NO_NEW_PRIVS     39
#endif

#ifndef PR_GET_TID_ADDRESS
#define PR_GET_TID_ADDRESS      40
#endif

#ifndef PR_SET_THP_DISABLE
#define PR_SET_THP_DISABLE      41
#define PR_GET_THP_DISABLE      42
#endif

#ifndef PR_CAP_AMBIENT
#define PR_CAP_AMBIENT		47
#endif
#ifndef PR_CAP_AMBIENT_IS_SET
#define PR_CAP_AMBIENT_IS_SET		1
#define PR_CAP_AMBIENT_RAISE		2
#define PR_CAP_AMBIENT_LOWER		3
#define PR_CAP_AMBIENT_CLEAR_ALL	4
#endif

#ifndef PR_SVE_SET_VL
#define PR_SVE_SET_VL		50 
#define PR_SVE_GET_VL           51
#endif

#ifndef PR_GET_SPECULATION_CTRL
#define PR_GET_SPECULATION_CTRL         52
#define PR_SET_SPECULATION_CTRL         53
#endif

#ifndef PR_PAC_RESET_KEYS
#define PR_PAC_RESET_KEYS               54
#endif
#ifndef PR_SET_TAGGED_ADDR_CTRL
#define PR_SET_TAGGED_ADDR_CTRL		55
#define PR_GET_TAGGED_ADDR_CTRL		56
#endif
#ifndef PR_SET_IO_FLUSHER
#define PR_SET_IO_FLUSHER		57
#define PR_GET_IO_FLUSHER		58
#endif
#ifndef PR_SET_SYSCALL_USER_DISPATCH
#define PR_SET_SYSCALL_USER_DISPATCH	59
#endif
#ifndef PR_SCHED_CORE
#define PR_SCHED_CORE			62
#endif
#ifndef PR_SET_MDWE
#define PR_SET_MDWE			65
#define PR_GET_MDWE			66
#endif
#ifndef PR_SET_MEMORY_MERGE
#define PR_SET_MEMORY_MERGE		67
#define PR_GET_MEMORY_MERGE		68
#endif
#ifndef PR_GET_SHADOW_STACK_STATUS
#define PR_GET_SHADOW_STACK_STATUS	74
#define PR_SET_SHADOW_STACK_STATUS	75
#define PR_LOCK_SHADOW_STACK_STATUS	76
#endif
#ifndef PR_TIMER_CREATE_RESTORE_IDS
#define PR_TIMER_CREATE_RESTORE_IDS	77
# define PR_TIMER_CREATE_RESTORE_IDS_OFF	0
# define PR_TIMER_CREATE_RESTORE_IDS_ON		1
# define PR_TIMER_CREATE_RESTORE_IDS_GET	2
#endif
#ifndef PR_FUTEX_HASH
#define PR_FUTEX_HASH			78
#define PR_FUTEX_HASH_SET_SLOTS		1
#define PR_FUTEX_HASH_GET_SLOTS		2
#endif
#ifndef PR_RSEQ_SLICE_EXTENSION
#define PR_RSEQ_SLICE_EXTENSION		79
#endif
#ifndef PR_RSEQ_SLICE_EXTENSION_GET
#define PR_RSEQ_SLICE_EXTENSION_GET	1
#endif
#ifndef PR_RSEQ_SLICE_EXTENSION_SET
#define PR_RSEQ_SLICE_EXTENSION_SET	2
#endif
#ifndef PR_RSEQ_SLICE_EXT_ENABLE
#define PR_RSEQ_SLICE_EXT_ENABLE	0x01
#endif
#ifndef PR_GET_CFI
#define PR_GET_CFI			80
#define PR_SET_CFI			81
#define PR_CFI_BRANCH_LANDING_PADS	0
#define PR_CFI_ENABLE			(1U << 0)
#define PR_CFI_DISABLE			(1U << 1)
#define PR_CFI_LOCK			(1U << 2)
#endif
#ifndef PR_THP_DISABLE_EXCEPT_ADVISED
/* Kernel 6.16+: keep THP enabled only for madvise(MADV_HUGEPAGE) regions. */
#define PR_THP_DISABLE_EXCEPT_ADVISED	(1 << 1)
#endif
#ifndef PR_SET_VMA
#define PR_SET_VMA			0x53564d41
#endif
#ifndef PR_SET_VMA_ANON_NAME
#define PR_SET_VMA_ANON_NAME		0
#endif
#ifndef PR_GET_AUXV
#define PR_GET_AUXV			0x41555856
#endif
/* ARM pointer authentication (added in 5.8) */
#ifndef PR_PAC_SET_ENABLED_KEYS
#define PR_PAC_SET_ENABLED_KEYS		60
#define PR_PAC_GET_ENABLED_KEYS		61
#endif
/* ARM SME vector length (added in 5.18) */
#ifndef PR_SME_SET_VL
#define PR_SME_SET_VL			63
#define PR_SME_GET_VL			64
#endif
