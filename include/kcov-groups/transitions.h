#pragma once

/* Sub-struct of struct kcov_shared, embedded as .transitions.
 * Layout is offset-sensitive; do not reorder fields. */

struct kcov_transitions {
unsigned long transition_edges_found;
unsigned long transition_distinct_edges;
/* The per-syscall arrays are [nr][do32 ? 1 : 0]: a biarch build's two
 * tables give one number to different syscalls, and each counts its
 * own new transitions. */
unsigned long per_syscall_transition_edges[MAX_NR_SYSCALL][2];
unsigned long per_syscall_transition_edges_previous[MAX_NR_SYSCALL][2];
unsigned long per_syscall_transition_edges_real[MAX_NR_SYSCALL][2];
unsigned long per_syscall_transition_edges_real_local[MAX_NR_SYSCALL][2];
unsigned char transition_seen[KCOV_NUM_TRANSITIONS];
};
