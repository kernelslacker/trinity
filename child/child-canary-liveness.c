/*
 * Slot teardown for the dormant-childop canary queue:
 * kill_canary_slot_children() flushes the canary slot children when a
 * new op is staged or the slots are parked.
 */
#include <sys/types.h>

#include "child-canary-internal.h"
#include "params.h"
#include "pids.h"
#include "trinity.h"
#include "utils-proc.h"

/*
 * SIGKILL each canary slot child, through kill_pid() for its mainpid,
 * pid_is_valid() and dontkillme guards; the next respawn of the slot
 * commits the staged op, or finds the slots parked.  A SIGTERM first
 * would be no gentler: a child's sighandler re-raises it at SIG_DFL, and
 * one that has not reached mask_signals_child() ignores it.  Nor is
 * there anything to wait for: this runs in the parent, which also does
 * the reaping, so a slot child that dies stays a zombie until the
 * reaper's next pass.
 */
void kill_canary_slot_children(void)
{
	unsigned int i;
	unsigned int n = canary_slots;

	if (n > max_children)
		n = max_children;

	for (i = 0; i < n; i++) {
		pid_t pid = __atomic_load_n(&pids[i], __ATOMIC_ACQUIRE);

		if (pid > 0)
			kill_pid(pid);
	}
}
