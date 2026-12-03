#pragma once

/* Sub-struct of struct kcov_shared, embedded as .pc_ctx.
 * Layout is offset-sensitive; do not reorder fields. */

struct kcov_pc_ctx {
/* [nr][do32 ? 1 : 0]: a biarch build's two tables give one number to
 * different syscalls, and each keeps its own local and remote yield. */
unsigned long local_pc_calls[MAX_NR_SYSCALL][2];
unsigned long remote_pc_calls[MAX_NR_SYSCALL][2];
unsigned long local_pc_edge_calls[MAX_NR_SYSCALL][2];
unsigned long remote_pc_edge_calls[MAX_NR_SYSCALL][2];
unsigned long local_pc_edge_count[MAX_NR_SYSCALL][2];
unsigned long remote_pc_edge_count[MAX_NR_SYSCALL][2];
/* Per-childop mirror of the local/remote PC split above, sized
 * to KCOV_CHILDOP_NR_MAX and indexed by op = nr -
 * CHILDOP_KCOV_NR_BASE inside kcov_collect().  Same semantics as
 * the per-syscall arrays; same bump keyed on kc->remote_mode. */
unsigned long childop_local_pc_calls[KCOV_CHILDOP_NR_MAX];
unsigned long childop_remote_pc_calls[KCOV_CHILDOP_NR_MAX];
unsigned long childop_local_pc_edge_calls[KCOV_CHILDOP_NR_MAX];
unsigned long childop_remote_pc_edge_calls[KCOV_CHILDOP_NR_MAX];
unsigned long childop_local_pc_edge_count[KCOV_CHILDOP_NR_MAX];
unsigned long childop_remote_pc_edge_count[KCOV_CHILDOP_NR_MAX];
};
