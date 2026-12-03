#pragma once

#include "picker-context.h"	/* PICKER_NCTX */

/* Sub-struct of struct kcov_shared, embedded as .errno_state.
 * Layout is offset-sensitive; do not reorder fields. */

struct kcov_errno_state {
/* [nr][picker_context][do32 ? 1 : 0][ERRNO_BUCKET_NR] -- the context
 * dim splits INIT-user picks from other caller-context picks (e.g. a
 * future user-namespace helper) so a context that produces an atypical
 * errno distribution cannot poison the INIT-slice attribution the picker
 * consumes.  Baseline runs use PICKER_CTX_INIT exclusively.  The ABI dim
 * keeps apart the two syscalls a biarch build's tables give one
 * number, as per_syscall_calls does. */
unsigned long per_syscall_errno[MAX_NR_SYSCALL][PICKER_NCTX][2][ERRNO_BUCKET_NR];
/* Per-syscall errno-bucket "seen at least once in this run" bitmask,
 * [nr][do32 ? 1 : 0].  Bit `bucket` set iff a call with errno bucket
 * `bucket` has been classified for that ABI's syscall nr.  Set via
 * __atomic_fetch_or by the errno-gradient-save trigger in
 * handle_syscall_ret() to detect "first non-EFAULT bucket per syscall
 * per window" events; the EFAULT bit is deliberately never set (the
 * trigger excludes EFAULT, the userspace-pointer noise floor, so its
 * seen-state is uninteresting).
 * SHADOW-ONLY: no live selection or scoring code consumes this; only
 * the errno-gradient save predicate reads it.  RELAXED atomics --
 * concurrent writers across children can race a bit-set with no harm
 * (the loser's first-seen test fails, the winner's succeeds; either
 * way the bit lands set). */
unsigned int errno_bucket_seen[MAX_NR_SYSCALL][2];
};
