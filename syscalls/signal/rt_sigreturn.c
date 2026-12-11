/*
 * SYSCALL_DEFINE0(rt_sigreturn)
 *
 * The signal frame is read off the user stack.  Where the kernel's C
 * function takes a struct pt_regs * (arm), the entry stub builds it, so
 * the call has no argument to fill.
 */
#include "sanitise.h"

struct syscallentry syscall_rt_sigreturn = {
	.name = "rt_sigreturn",
	.group = GROUP_SIGNAL,
	.num_args = 0,
	.flags = AVOID_SYSCALL, // Confuses the signal state and causes the fuzzer to hang with timeout not firing
	.rettype = RET_NONE,
};
