/*
 * Self-check for kill_pid() (utils/utils.c): kill() reads a pid below -1
 * as a process group, which for a root parent can be anyone's, and only
 * a stray write can leave one in pids[], so kill_pid() must refuse it
 * rather than pass it on.  The test binary's kill() never sends such a
 * signal; it counts it.
 */

#include <sys/types.h>

#include "debug.h"		/* BUG, show_backtrace, syslogf */
#include "fake_parent.h"	/* fake_group_kills, fake_parent_reset */
#include "pids.h"		/* dump_pids_page_state */

void __real_kill_pid(pid_t pid);

/* What kill_pid() reports a refusal with: nothing to say in a test. */
void show_backtrace(void)
{
}

void syslogf(const char *fmt, ...)
{
	(void) fmt;
}

void dump_pids_page_state(void)
{
}

void kill_pid_self_check(void);
void kill_pid_self_check(void)
{
	fake_parent_reset();
	__real_kill_pid(-4242);
	if (fake_group_kills != 0)
		BUG("kill_pid: a pid below -1 reached kill() as a process group");
}
