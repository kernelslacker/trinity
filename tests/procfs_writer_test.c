/*
 * Self-check for procfs_writer's discovery.  The table holds a bounded
 * number of nodes and an access() that passes every node admits all of
 * debugfs, thousands of them, so what is walked first claims the slots: the
 * per-task files and the sysctls the op exists for go before debugfs, which
 * is walked once, last, and not again inside the /sys/kernel walk.  A root
 * run, whose access() passes nearly every node, admits only what its
 * children, dropped to nobody, could write.  access() answers yes to every
 * path, or admits only the per-task files so that every walk runs to its
 * end, and records the paths it is asked about.  The walks read the host's
 * /proc and /sys, where debugfs may be out of the test user's reach, and
 * nothing is written.  Each case runs in a child, as the table is built once
 * per process.  /sys/class holds a link to each device's directory, and the
 * walk goes into those links and no others.  No file that sets something
 * for a whole cgroup subtree is admitted, wherever in cgroupfs it lies.  A
 * node or device that goes away while a case runs, as on a /sys other
 * processes change, is not held against the walk.
 */

#include <dirent.h>
#include <errno.h>
#include <glob.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "child-api.h"		/* procfs_writer_init */
#include "debug.h"		/* BUG */
#include "uid.h"		/* orig_uid, nobody_uid, nobody_gid */
#include "utils.h"		/* waitpid_eintr */
#include "utils-macros.h"	/* ARRAY_SIZE */

#define DEBUGFS		"/sys/kernel/debug/"
#define PER_TASK	"/proc/self/"
#define SYSCLASS	"/sys/class/"
#define NET_SYSCTL	"/proc/sys/net/"
#define ROOT_SYSCTL	"/proc/sys/kernel/hostname"
#define CGROUPFS	"/sys/fs/cgroup/"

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

/* With every path admitted, debugfs can fill the table alone: the per-task
 * files and the sysctls get a slot all the same. */
static void root_run_keeps_the_families(void)
{
	policy = ACCESS_ROOT;
	procfs_writer_init();

	if (!was_probed(PER_TASK "comm"))
		BUG("procfs_writer: the per-task files did not get into a full table");
	if (probed_under("/proc/sys/") == 0)
		BUG("procfs_writer: the sysctls did not get into a full table");
}

/* Whether the node at @path is one a root run admitted wrongly: a child
 * dropped to nobody, with no groups and no capabilities, could not write it
 * by its mode bits.  A node that has gone since the walk, as on a /sys other
 * processes change, was not admitted wrongly. */
static bool admitted_but_not_writable(const char *path)
{
	struct stat st;

	if (stat(path, &st) != 0)
		return errno != ENOENT;
	if (st.st_uid == nobody_uid)
		return !(st.st_mode & S_IWUSR);
	if (st.st_gid == nobody_gid)
		return !(st.st_mode & S_IWGRP);
	return !(st.st_mode & S_IWOTH);
}

/* Who nobody is for root_run_admits_what_nobody_may_write(), which runs in
 * a child of its own. */
static uid_t as_nobody_uid;
static gid_t as_nobody_gid;

/* A root run's children drop to nobody before they write, and the root
 * parent's access() passes nearly every node, so the walks admit only what
 * nobody could write by its mode bits, besides the per-task files, which
 * are the child's own, and the net sysctls, which a userns-lane child
 * writes in its own netns.  Unless nobody owns it, a root-owned sysctl is
 * out. */
static void root_run_admits_what_nobody_may_write(void)
{
	unsigned int i;

	nobody_uid = as_nobody_uid;
	nobody_gid = as_nobody_gid;
	orig_uid = 0;
	policy = ACCESS_ROOT;
	procfs_writer_init();

	/* A node the walk admitted and that has gone by the time it is judged,
	 * as on a /sys other processes change, is none it admitted wrongly. */
	__wrap_access(SYSCLASS "gone0/uevent", W_OK);

	if (!was_probed(PER_TASK "comm"))
		BUG("procfs_writer: a root run left out the per-task files");
	if (probed_under(NET_SYSCTL) == 0)
		BUG("procfs_writer: a root run left out the net sysctls");
	if (nobody_uid != 0 && was_probed(ROOT_SYSCTL))
		BUG("procfs_writer: a root run admitted a sysctl only root can write");
	for (i = 0; i < nr_probed; i++) {
		if (under(probed[i], PER_TASK) || under(probed[i], NET_SYSCTL))
			continue;
		if (admitted_but_not_writable(probed[i])) {
			fprintf(stderr, "procfs_writer: %s\n", probed[i]);
			BUG("procfs_writer: a root run admitted a node nobody can write");
		}
	}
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

/* The real path of the uevent file of each class device of the host: of
 * each link in a class's directory to a directory the test user can read
 * that has one, as every device directory does.  The file names its device
 * however many links reach it. */
static unsigned int host_class_devices(char ***devices)
{
	unsigned int i, nr = 0;
	struct stat st;
	glob_t found;

	*devices = NULL;
	if (glob(SYSCLASS "*/*", GLOB_NOSORT, NULL, &found) != 0)
		return 0;
	*devices = calloc(found.gl_pathc, sizeof(**devices));
	if (*devices == NULL)
		BUG("procfs_writer: out of memory");

	for (i = 0; i < found.gl_pathc; i++) {
		char path[PATH_MAX];
		DIR *dir;

		if (lstat(found.gl_pathv[i], &st) != 0 || !S_ISLNK(st.st_mode))
			continue;
		dir = opendir(found.gl_pathv[i]);
		if (dir == NULL)
			continue;
		closedir(dir);
		snprintf(path, sizeof(path), "%s/uevent", found.gl_pathv[i]);
		(*devices)[nr] = realpath(path, NULL);
		if ((*devices)[nr] != NULL)
			nr++;
	}
	globfree(&found);
	return nr;
}

/* Where a path the walk probed is out of bounds, or NULL.  No root has more
 * than three components, so below them a link is one the walk followed, and
 * the only one it may have is a class device's, the fourth component of a
 * path under /sys/class.  A path there is no deeper than the cap lets it
 * be: /sys/class/<class>/<device>/<dir>/<file>. */
static const char *out_of_bounds(const char *path)
{
	unsigned int depth = 0;
	char prefix[PATH_MAX];
	const char *slash;
	struct stat st;

	for (slash = strchr(path + 1, '/'); slash != NULL;
	     slash = strchr(slash + 1, '/')) {
		depth++;
		if (depth < 4 || (depth == 4 && under(path, SYSCLASS)))
			continue;
		memcpy(prefix, path, slash - path);
		prefix[slash - path] = '\0';
		if (lstat(prefix, &st) == 0 && S_ISLNK(st.st_mode))
			return "goes through a link below a device or a root";
	}
	if (under(path, SYSCLASS) && depth > 5)
		return "is past the depth cap";
	return NULL;
}

/* /sys/class holds a link to each device's directory and nothing a walk that
 * refuses links can reach.  With every walk run to its end, each of the
 * host's class devices is walked, once however many links reach it and
 * though a partition's directory lies inside its disk's, no deeper than the
 * cap, and no link is followed but the devices': those inside a device
 * (subsystem, device, driver) lead out of /sys/class and back into it, and
 * the other roots hold links of their own.  A device's uevent file tells it
 * from another. */
static void class_devices_are_walked_once(void)
{
	unsigned int nr_devices, nr_after, nr_uevents = 0, i;
	char **devices, **after, **uevents;

	nr_devices = host_class_devices(&devices);
	if (nr_devices == 0) {
		fprintf(stderr, "(no class devices, skipping) ");
		return;
	}

	/* A device the host loses while the walk runs, as a /sys other
	 * processes change does, is in this listing and not in the second one
	 * below.  This one stands for such a device, and is none the walk
	 * can reach. */
	devices = realloc(devices, (nr_devices + 1) * sizeof(*devices));
	if (devices == NULL)
		BUG("procfs_writer: out of memory");
	devices[nr_devices] = strdup(SYSCLASS "gone0/uevent");
	if (devices[nr_devices] == NULL)
		BUG("procfs_writer: out of memory");
	nr_devices++;

	policy = ACCESS_PER_TASK_ONLY;
	procfs_writer_init();

	uevents = calloc(nr_probed + 1, sizeof(*uevents));
	if (uevents == NULL)
		BUG("procfs_writer: out of memory");
	for (i = 0; i < nr_probed; i++) {
		size_t len = strlen(probed[i]);
		const char *why = out_of_bounds(probed[i]);

		if (why != NULL) {
			fprintf(stderr, "procfs_writer: %s %s\n", probed[i], why);
			BUG("procfs_writer: a walk left its bounds");
		}
		if (under(probed[i], SYSCLASS) && len >= 7 &&
		    strcmp(probed[i] + len - 7, "/uevent") == 0) {
			uevents[nr_uevents] = realpath(probed[i], NULL);
			if (uevents[nr_uevents] != NULL)
				nr_uevents++;
		}
	}

	qsort(uevents, nr_uevents, sizeof(*uevents), compare_paths);
	for (i = 1; i < nr_uevents; i++)
		if (strcmp(uevents[i - 1], uevents[i]) == 0)
			BUG("procfs_writer: a class device was walked twice");

	/* Only a device the host had before the walk and has after it is
	 * required of the walk: one that came or went in between may or may
	 * not have been there when the walk passed. */
	nr_after = host_class_devices(&after);
	qsort(after, nr_after, sizeof(*after), compare_paths);
	for (i = 0; i < nr_devices; i++) {
		if (bsearch(&devices[i], after, nr_after, sizeof(*after),
			    compare_paths) == NULL)
			continue;
		if (bsearch(&devices[i], uevents, nr_uevents, sizeof(*uevents),
			    compare_paths) == NULL)
			BUG("procfs_writer: a class device was not walked");
	}
}

/* The files by which a cgroup's owner sets something for its whole
 * subtree: who is in it, its type and children, whether it runs, OOM kills
 * and PSI accounting across it, reclaim, and every controller's limits,
 * protections and weights. */
static const char *const cgroup_subtree_controls[] = {
	"cgroup.subtree_control", "cgroup.procs", "cgroup.threads",
	"cgroup.max.depth", "cgroup.max.descendants", "cgroup.freeze",
	"cgroup.kill", "cgroup.type", "cgroup.pressure",
	"memory.oom.group", "memory.reclaim", "memory.min", "memory.low",
	"memory.high", "memory.max", "memory.swap.high", "memory.swap.max",
	"memory.zswap.max", "memory.zswap.writeback",
	"cpu.weight", "cpu.weight.nice", "cpu.max", "cpu.max.burst",
	"cpu.idle", "cpu.uclamp.min", "cpu.uclamp.max",
	"cpuset.cpus", "cpuset.mems", "cpuset.cpus.exclusive",
	"cpuset.cpus.partition",
	"io.weight", "io.max", "io.latency", "io.prio.class", "io.bfq.weight",
	"io.cost.qos", "io.cost.model",
	"pids.max", "rdma.max", "misc.max", "dmem.max", "dmem.min", "dmem.low",
};

/* A non-root run's children keep its uid, so the walk admits what that uid
 * may write, and systemd delegates memory.oom.group and memory.reclaim of
 * user@UID.service, three levels into cgroupfs, to it.  With every walk run
 * to its end, none of the subtree controls is admitted from any cgroup the
 * walk reaches, and the rest of cgroupfs still is. */
static void cgroup_subtree_controls_denied(void)
{
	unsigned int i, j, cgroup_files = 0;
	struct stat st;

	if (stat(CGROUPFS "cgroup.controllers", &st) != 0) {
		fprintf(stderr, "(no cgroup2 mount, skipping) ");
		return;
	}

	orig_uid = 1;
	policy = ACCESS_PER_TASK_ONLY;
	procfs_writer_init();

	for (i = 0; i < nr_probed; i++) {
		const char *name;

		if (!under(probed[i], CGROUPFS))
			continue;
		cgroup_files++;
		name = strrchr(probed[i], '/') + 1;
		for (j = 0; j < ARRAY_SIZE(cgroup_subtree_controls); j++) {
			if (strcmp(name, cgroup_subtree_controls[j]) != 0)
				continue;
			fprintf(stderr, "procfs_writer: %s\n", probed[i]);
			BUG("procfs_writer: a non-root run admitted a cgroup subtree control");
		}
	}
	if (cgroup_files == 0)
		BUG("procfs_writer: a non-root run admitted nothing in cgroupfs");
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
	/* Nobody as the test user, whose own nodes the walks may find, then as
	 * root's uid and as its gid, which own nearly every node: the owner's
	 * bits decide each node, then the group's. */
	const uid_t uids[] = { getuid() != 0 ? getuid() : 65534, 0, 65534 };
	const gid_t gids[] = { getuid() != 0 ? getgid() : 65534, 65534, 0 };
	unsigned int i;

	in_a_child(root_run_keeps_the_families,
		   "procfs_writer: debugfs crowded the sysctls out of a table that admits every path");
	for (i = 0; i < ARRAY_SIZE(uids); i++) {
		as_nobody_uid = uids[i];
		as_nobody_gid = gids[i];
		in_a_child(root_run_admits_what_nobody_may_write,
			   "procfs_writer: a root run admitted nodes its children, dropped to nobody, cannot write");
	}
	in_a_child(debugfs_is_walked_once_and_last,
		   "procfs_writer: debugfs was not walked once, after the other roots");
	in_a_child(class_devices_are_walked_once,
		   "procfs_writer: the /sys/class devices were not each walked once, by their links alone");
	in_a_child(cgroup_subtree_controls_denied,
		   "procfs_writer: a non-root run admitted a file that sets something for a whole cgroup subtree");
}
