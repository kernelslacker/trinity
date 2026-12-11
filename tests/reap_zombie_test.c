/*
 * Self-check for the line register_zombie_slot() logs when it parks a slot
 * (main/reap-zombie.c).  The task has not left the kernel, so its syscall
 * record can be mid-publish, as a child that died or stopped between
 * srec_publish_begin() and srec_publish_end() leaves it with an odd
 * sequence number for good: the line takes the syscall number from a
 * snapshot of the record, and names none when no coherent one can be read,
 * counting the give-up.
 */

#include <signal.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#include "child.h"		/* struct childdata */
#include "debug.h"		/* BUG */
#include "main-internal.h"
#include "shm.h"		/* children */
#include "stats_ring.h"		/* parent_stats */
#include "utils.h"		/* waitpid_eintr */

#include "fake_parent.h"

#define SLOT		5
#define NR		123

/* Park SLOT, whose record carries NR under sequence number @seq. */
static void park_with_seq(unsigned int seq)
{
	struct syscallrecord *rec;
	pid_t pid;

	fake_parent_reset();
	rec = &children[SLOT]->syscall;
	rec->nr = NR;
	rec->do32bit = false;
	rec->seq = seq;

	pid = fake_hold_task(0);
	register_zombie_slot(SLOT, pid, "unkillable (D-state)");
	if (zombie_pids[SLOT] != pid)
		BUG("reap zombie: register_zombie_slot did not park the slot");

	if (kill(pid, SIGKILL) != 0 || waitpid_eintr(pid, NULL, 0) != pid)
		BUG("reap zombie: cannot end the held task");
}

/* A record nobody is publishing names its syscall number. */
static void settled_record_is_named(void)
{
	unsigned long giveups = parent_stats.srec_snapshot_giveups;

	park_with_seq(2);

	if (strstr(fake_output_log, "in nr=123 (") == NULL)
		BUG("reap zombie: a settled record's syscall number was not logged");
	if (parent_stats.srec_snapshot_giveups != giveups)
		BUG("reap zombie: a settled record counted as a snapshot give-up");
}

/* A record caught mid-publish names no number at all, not the stale one
 * it holds, and the give-up is counted. */
static void mid_publish_record_is_not_named(void)
{
	unsigned long giveups = parent_stats.srec_snapshot_giveups;

	park_with_seq(3);

	if (strstr(fake_output_log, "in nr=? (") == NULL)
		BUG("reap zombie: a record caught mid-publish was not logged as unreadable");
	if (strstr(fake_output_log, "nr=123") != NULL)
		BUG("reap zombie: a record caught mid-publish had its number logged");
	if (parent_stats.srec_snapshot_giveups != giveups + 1)
		BUG("reap zombie: a snapshot give-up was not counted");
}

void reap_zombie_self_check(void);
void reap_zombie_self_check(void)
{
	settled_record_is_named();
	mid_publish_record_is_not_named();

	/* Later suites start from a clean parent. */
	fake_parent_reset();
}
