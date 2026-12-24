#pragma once

/* Sub-struct of struct kcov_shared, embedded as .reexec_pending_hist.
 * Layout is offset-sensitive; do not reorder fields. */

struct kcov_reexec_pending_hist {
/* [nr][do32 ? 1 : 0]: a biarch build's two tables give one number to
 * different syscalls. */
unsigned long reexec_attempts_by_syscall[MAX_NR_SYSCALL][2];
unsigned long reexec_ambiguous_by_syscall[MAX_NR_SYSCALL][2];
unsigned long reexec_attribution_slot_hist[CMP_REDQUEEN_SLOT_HIST_NR];
unsigned long reexec_success_by_slot[CMP_REDQUEEN_SLOT_HIST_NR];
unsigned long typed_inject_fill_slot_hist[CMP_REDQUEEN_SLOT_HIST_NR];
unsigned long reexec_pending_dropped;
unsigned long reexec_pending_pick_success[REEXEC_PENDING_PICK_HIST_NR];
};
