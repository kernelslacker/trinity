/*
 * Self-check for procfs_writer's discovery.  The table holds a bounded
 * number of nodes and a root run admits every node of debugfs, thousands of
 * them, so what is walked first claims the slots: the per-task files and the
 * sysctls the op exists for go before debugfs, which is walked once, last,
 * and not again inside the /sys/kernel walk.  access() answers as a root
 * run's does, or admits only the per-task files so that every walk runs to
 * its end, and records the paths it is asked about.  The walks read the
 * host's /proc and /sys, where debugfs may be out of the test user's reach,
 * and nothing is written.  Each case runs in a child, as the table is built
 * once per process.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "child-api.h"		/* procfs_writer_init */
#include "debug.h"		/* BUG */
#include "utils.h"		/* waitpid_eintr */

#define DEBUGFS		"/sys/kernel/debug/"
#define PER_TASK	"/proc/self/"

/* How the access() stand-in answers while it records: yes to every path,
 * as a root run's access(W_OK) does for a regular file, or only to the
 * per-task files. */
enum access_policy {
	ACCESS_REAL,
	ACCESS_ROOT,
	ACCESS_PER_TASK_ONLY,
};

static enum access_policy policy = ACCESS_REAL;
static char **probed;
static unsigned int nr_probed, probed_cap;

static bool under(const char *path, const char *prefix)
{
	return strncmp(path, prefix, strlen(prefix)) == 0;
}

int __real_access(const char *path, int mode);
int __wrap_access(const char *path, int mode);
int __wrap_access(const char *path, int mode)
{
	if (policy == ACCESS_REAL)
		return __real_access(path, mode);

	if (nr_probed == probed_cap) {
		probed_cap = probed_cap ? 2 * probed_cap : 4096;
		probed = realloc(probed, probed_cap * sizeof(*probed));
		if (probed == NULL)
			BUG("procfs_writer: out of memory");
	}
	probed[nr_probed] = strdup(path);
	if (probed[nr_probed++] == NULL)
		BUG("procfs_writer: out of memory");

	if (policy == ACCESS_ROOT || under(path, PER_TASK))
		return 0;
	errno = EACCES;
	return -1;
}

static bool was_probed(const char *path)
{
	unsigned int i;

	for (i = 0; i < nr_probed; i++)
		if (strcmp(probed[i], path) == 0)
			return true;
	return false;
}

static unsigned int probed_under(const char *prefix)
{
	unsigned int i, n = 0;

	for (i = 0; i < nr_probed; i++)
		if (under(probed[i], prefix))
			n++;
	return n;
}

static int compare_paths(const void *a, const void *b)
{
	return strcmp(*(char * const *) a, *(char * const *) b);
}

/* A root run admits every path, and debugfs can fill the table alone: the
 * per-task files and the sysctls get a slot all the same. */
static void root_run_keeps_the_families(void)
{
	policy = ACCESS_ROOT;
	procfs_writer_init();

	if (!was_probed(PER_TASK "comm"))
		BUG("procfs_writer: the per-task files did not get into a full table");
	if (probed_under("/proc/sys/") == 0)
		BUG("procfs_writer: the sysctls did not get into a full table");
}

/* Every walk to its end: debugfs comes after everything else, and no path
 * is walked twice, which the /sys/kernel walk did to debugfs. */
static void debugfs_is_walked_once_and_last(void)
{
	unsigned int i, first_debugfs = 0, last_other = 0;
	bool any_debugfs = false;

	policy = ACCESS_PER_TASK_ONLY;
	procfs_writer_init();

	for (i = 0; i < nr_probed; i++) {
		if (under(probed[i], DEBUGFS)) {
			if (!any_debugfs)
				first_debugfs = i;
			any_debugfs = true;
		} else {
			last_other = i;
		}
	}
	if (any_debugfs && first_debugfs < last_other)
		BUG("procfs_writer: a path was walked after debugfs");

	qsort(probed, nr_probed, sizeof(*probed), compare_paths);
	for (i = 1; i < nr_probed; i++)
		if (strcmp(probed[i - 1], probed[i]) == 0)
			BUG("procfs_writer: a path was walked twice");
}

/* The check runs in a child of its own: the table is built once per
 * process. */
static void in_a_child(void (*check)(void), const char *failure)
{
	int status;
	pid_t pid;

	pid = fork();
	if (pid < 0)
		BUG("procfs_writer: fork failed");
	if (pid == 0) {
		check();
		_exit(0);
	}
	if (waitpid_eintr(pid, &status, 0) != pid)
		BUG("procfs_writer: cannot reap the check's child");
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
		BUG(failure);
}

void procfs_writer_self_check(void);
void procfs_writer_self_check(void)
{
	in_a_child(root_run_keeps_the_families,
		   "procfs_writer: a root run's debugfs crowded the sysctls out of the table");
	in_a_child(debugfs_is_walked_once_and_last,
		   "procfs_writer: debugfs was not walked once, after the other roots");
}
