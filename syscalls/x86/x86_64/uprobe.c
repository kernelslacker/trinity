/*
 * SYSCALL_DEFINE0(uprobe)
 *
 * The entry the kernel's uprobe trampolines call.  From anywhere else it
 * returns -EPROTO at its in_uprobe_trampoline() check, which walks the
 * mm's trampoline list, and that check is all a raw call reaches.  Unlike
 * uretprobe it does not SIGILL a caller outside a trampoline.
 */
#include "sanitise.h"

struct syscallentry syscall_uprobe = {
	.name = "uprobe",
	.num_args = 0,
	.group = GROUP_PROCESS,
	.rettype = RET_BORING,
};
