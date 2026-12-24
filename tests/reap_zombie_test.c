/*
 * Self-check for the lines the zombie reaper logs (main/reap-zombie.c).
 * The line register_zombie_slot() logs when it parks a slot: the task has
 * not left the kernel, so its syscall record can be mid-publish, as a
 * child that died or stopped between srec_publish_begin() and
 * srec_publish_end() leaves it with an odd sequence number for good: the
 * line takes the syscall number from a snapshot of the record, and names
 * none when no coherent one can be read, counting the give-up.  The line
 * process_zombie_pending() logs when a parked child that hit a BUG outlives
 * the timeout prints nothing the child wrote: the strings in childdata are
 * pointers the child, or a stray write, can set to anything.  And the
 * scratch dirs of a parked child, which the task can still make files in
 * after the sweep at the deferral, are swept again once its death is
 * confirmed.
 */

#include <fcntl.h>
#include <ftw.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "child.h"		/* struct childdata */
#include "debug.h"		/* BUG */
#include "main-internal.h"
#include "pids.h"		/* EMPTY_PIDSLOT */
#include "shm.h"		/* children */
#include "stats_ring.h"		/* parent_stats */
#include "tmpdir.h"
#include "uid.h"		/* orig_uid, nobody_uid */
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

/* A parked child that hit a BUG and is still in the kernel when the zombie
 * timeout runs out: the line says so, and prints no string from childdata. */
static void timed_out_bug_line_prints_no_child_string(void)
{
	struct childdata *child;
	char *text = strdup("scribbled-bug-text");
	char *file = strdup("scribbled_bug_file.c");
	char *func = strdup("scribbled_bug_func");
	pid_t pid;

	if (text == NULL || file == NULL || func == NULL)
		BUG("reap zombie: out of memory");

	fake_parent_reset();
	child = children[SLOT];
	pid = fake_hold_task(0);
	register_zombie_slot(SLOT, pid, "unkillable (D-state)");
	if (zombie_pids[SLOT] != pid)
		BUG("reap zombie: register_zombie_slot did not park the slot");

	child->bug_text = text;
	child->bug_file = file;
	child->bug_func = func;
	child->bug_lineno = 4242;
	__atomic_store_n(&child->hit_bug, true, __ATOMIC_RELEASE);

	zombie_since[SLOT] -= 86400;
	process_zombie_pending();

	if (strstr(fake_output_log, "child hit __BUG()") == NULL)
		BUG("reap zombie: a timed-out slot of a child that hit a BUG was not attributed to it");
	if (strstr(fake_output_log, "scribbled") != NULL)
		BUG("reap zombie: the timed-out line printed a string from childdata");
	if (!zombie_quarantined[SLOT])
		BUG("reap zombie: an expired slot was not quarantined");

	__atomic_store_n(&child->hit_bug, false, __ATOMIC_RELEASE);
	child->bug_text = NULL;
	child->bug_file = NULL;
	child->bug_func = NULL;
	child->bug_lineno = 0;
	if (kill(pid, SIGKILL) != 0 || waitpid_eintr(pid, NULL, 0) != pid)
		BUG("reap zombie: cannot end the held task");
	free(text);
	free(file);
	free(func);
}

static int remove_entry(const char *path, const struct stat *sb, int type,
			struct FTW *ftw)
{
	(void)sb;
	(void)type;
	(void)ftw;
	return remove(path);
}

/* A parked task is still running when reap_child() sweeps its scratch dirs
 * at the deferral, and makes a dir of each kind after that.  Once its death
 * is confirmed, nothing is left to make files in them, and they go. */
static void confirmed_death_sweeps_scratch_dirs(void)
{
	char base[] = "/tmp/trinity-zombie-test.XXXXXX";
	uid_t saved_uid = orig_uid, saved_nobody_uid = nobody_uid;
	char inodes[40], iouring[40], file[64];
	siginfo_t si;
	pid_t pid;
	int cwd, tmpfd;

	cwd = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (cwd < 0 || mkdtemp(base) == NULL || chdir(base) != 0 ||
	    mkdir("tmp", 0700) != 0)
		BUG("reap zombie: cannot set up the test tree");
	change_tmp_dir();
	tmpfd = open(trinity_tmpdir_abs(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (tmpfd < 0)
		BUG("reap zombie: cannot open the test tmp/");

	/* A root run's children are nobody, any other run's its own uid:
	 * here, either way, us. */
	orig_uid = geteuid();
	nobody_uid = geteuid();

	fake_parent_reset();
	pid = fake_hold_task(0);
	register_zombie_slot(SLOT, pid, "unkillable (D-state)");
	if (zombie_pids[SLOT] != pid)
		BUG("reap zombie: register_zombie_slot did not park the slot");

	snprintf(inodes, sizeof(inodes), "trinity-inodes-%d", (int) pid);
	snprintf(iouring, sizeof(iouring), "trinity-iouring-%d", (int) pid);
	snprintf(file, sizeof(file), "%s/f", inodes);
	if (mkdirat(tmpfd, inodes, 0700) != 0 ||
	    mknodat(tmpfd, file, S_IFREG | 0600, 0) != 0)
		BUG("reap zombie: cannot make an inode spewer dir");
	snprintf(file, sizeof(file), "%s/f", iouring);
	if (mkdirat(tmpfd, iouring, 0700) != 0 ||
	    mknodat(tmpfd, file, S_IFREG | 0600, 0) != 0)
		BUG("reap zombie: cannot make an io_uring churn dir");

	/* Exit without being reaped: process_zombie_pending() reaps it. */
	if (kill(pid, SIGKILL) != 0 ||
	    waitid(P_PID, pid, &si, WEXITED | WNOWAIT) != 0)
		BUG("reap zombie: cannot end the held task");
	process_zombie_pending();

	if (zombie_pids[SLOT] != EMPTY_PIDSLOT)
		BUG("reap zombie: a confirmed death did not release the slot");
	if (faccessat(tmpfd, inodes, F_OK, AT_SYMLINK_NOFOLLOW) == 0)
		BUG("reap zombie: a confirmed death left the inode spewer dir behind");
	if (faccessat(tmpfd, iouring, F_OK, AT_SYMLINK_NOFOLLOW) == 0)
		BUG("reap zombie: a confirmed death left the io_uring churn dir behind");

	orig_uid = saved_uid;
	nobody_uid = saved_nobody_uid;
	close(tmpfd);
	if (fchdir(cwd) != 0)
		BUG("reap zombie: cannot return to the starting directory");
	close(cwd);
	if (nftw(base, remove_entry, 16, FTW_DEPTH | FTW_PHYS) != 0)
		BUG("reap zombie: cannot remove the test tree");
}

void reap_zombie_self_check(void);
void reap_zombie_self_check(void)
{
	settled_record_is_named();
	mid_publish_record_is_not_named();
	timed_out_bug_line_prints_no_child_string();
	confirmed_death_sweeps_scratch_dirs();

	/* Later suites start from a clean parent. */
	fake_parent_reset();
}
