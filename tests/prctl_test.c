/*
 * Self-check for prctl's sanitiser: the arms that build an option's sub-op
 * and its arguments, held to models of what the kernel takes
 * (kernel/sys.c).  Each draw starts from junk in arg2 to arg5, as the
 * generic fill leaves them, so an arm that leaves a slot alone shows.
 */

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>

#include "debug.h"		/* BUG */
#include "kernel/prctl.h"
#include "prctl_seccomp.h"	/* free_prctl_seccomp_program */
#include "syscall.h"		/* struct syscallrecord */
#include "syscalls/syscalls.h"	/* syscall_prctl */

extern bool fake_pid_draws;	/* dup_pool_test.c */

#define JUNK	0x5a5a5a5a5a5aUL

/* Draws of each option to judge its arm by. */
#define DRAWS	256

/* Run prctl's sanitiser until it draws @option. */
static void draw(struct syscallrecord *rec, int option)
{
	unsigned int tries;

	for (tries = 0; tries < (1u << 20); tries++) {
		memset(rec, 0, sizeof(*rec));
		rec->entry = &syscall_prctl;
		rec->a2 = rec->a3 = rec->a4 = rec->a5 = JUNK;
		syscall_prctl.sanitise(rec);
		if (rec->a1 == (unsigned long) option)
			return;
		free_prctl_seccomp_program(rec);
		free((void *) rec->post_state);
	}
	BUG("prctl: the sanitiser never drew the option");
}

/* PR_MCE_KILL's checks: arg4 and arg5 0, and CLEAR with arg3 0 or SET
 * with one of the three policies. */
static bool mce_kill_takes(const struct syscallrecord *rec)
{
	if (rec->a4 != 0 || rec->a5 != 0)
		return false;
	switch (rec->a2) {
	case PR_MCE_KILL_CLEAR:
		return rec->a3 == 0;
	case PR_MCE_KILL_SET:
		return rec->a3 == PR_MCE_KILL_LATE ||
		       rec->a3 == PR_MCE_KILL_EARLY ||
		       rec->a3 == PR_MCE_KILL_DEFAULT;
	default:
		return false;
	}
}

/* Every draw is one the kernel takes, or one it refuses for an
 * out-of-range command alone, and both commands get through. */
static void mce_kill_cases(void)
{
	static struct syscallrecord rec;
	unsigned int i, cleared = 0, set = 0;

	for (i = 0; i < DRAWS; i++) {
		draw(&rec, PR_MCE_KILL);
		if (mce_kill_takes(&rec)) {
			if (rec.a2 == PR_MCE_KILL_CLEAR)
				cleared++;
			else
				set++;
		} else if (rec.a2 == PR_MCE_KILL_CLEAR ||
			   rec.a2 == PR_MCE_KILL_SET ||
			   rec.a3 != 0 || rec.a4 != 0 || rec.a5 != 0) {
			BUG("prctl: a PR_MCE_KILL draw the kernel refuses for more than its command");
		}
		free((void *) rec.post_state);
	}
	if (cleared == 0 || set == 0)
		BUG("prctl: PR_MCE_KILL never sent a CLEAR or a SET the kernel takes");
}

void prctl_self_check(void);
void prctl_self_check(void)
{
	/* PR_SET_PTRACER, drawn on the way, names a pid. */
	fake_pid_draws = true;
	mce_kill_cases();
	fake_pid_draws = false;
}
