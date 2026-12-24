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
 * for a whole cgroup subtree is admitted, wherever in cgroupfs it lies, on
 * the host's cgroupfs and on a cgroup v1 one the walk reads from a fake
 * tree.  A node or device that goes away while a case runs, as on a /sys
 * other processes change, is not held against the walk.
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

/*
 * A tree the walk reads in place of the host's while fake_tree is set:
 * each node a directory or a file, every other path absent.  A file says
 * whether the policy admits it.  opendir(), readdir(), closedir() and
 * lstat() answer from it; unset, they are the real calls.
 */
enum fake_kind {
	FAKE_DIR,
	FAKE_ADMITTED,
	FAKE_DENIED,
};

struct fake_node {
	const char *path;
	enum fake_kind kind;
};

static const struct fake_node *fake_tree;
static unsigned int fake_tree_len;

/* A directory of the fake tree being read, and where in the tree to look
 * for its next child. */
struct fake_dir {
	const char *path;
	unsigned int next;
	struct dirent de;
};

static const struct fake_node *fake_node_at(const char *path)
{
	unsigned int i;

	for (i = 0; i < fake_tree_len; i++)
		if (strcmp(fake_tree[i].path, path) == 0)
			return &fake_tree[i];
	return NULL;
}

int __real_lstat(const char *path, struct stat *st);
int __wrap_lstat(const char *path, struct stat *st);
int __wrap_lstat(const char *path, struct stat *st)
{
	const struct fake_node *node;

	if (fake_tree == NULL)
		return __real_lstat(path, st);
	node = fake_node_at(path);
	if (node == NULL) {
		errno = ENOENT;
		return -1;
	}
	memset(st, 0, sizeof(*st));
	st->st_mode = node->kind == FAKE_DIR ? S_IFDIR | 0755 : S_IFREG | 0644;
	return 0;
}

DIR *__real_opendir(const char *path);
DIR *__wrap_opendir(const char *path);
DIR *__wrap_opendir(const char *path)
{
	const struct fake_node *node;
	struct fake_dir *dir;

	if (fake_tree == NULL)
		return __real_opendir(path);
	node = fake_node_at(path);
	if (node == NULL || node->kind != FAKE_DIR) {
		errno = ENOENT;
		return NULL;
	}
	dir = calloc(1, sizeof(*dir));
	if (dir == NULL)
		BUG("procfs_writer: out of memory");
	dir->path = node->path;
	return (DIR *) dir;
}

struct dirent *__real_readdir(DIR *dirp);
struct dirent *__wrap_readdir(DIR *dirp);
struct dirent *__wrap_readdir(DIR *dirp)
{
	struct fake_dir *dir = (struct fake_dir *) dirp;
	size_t len;

	if (fake_tree == NULL)
		return __real_readdir(dirp);
	len = strlen(dir->path);
	while (dir->next < fake_tree_len) {
		const char *path = fake_tree[dir->next++].path;

		if (strncmp(path, dir->path, len) != 0 || path[len] != '/' ||
		    strchr(path + len + 1, '/') != NULL)
			continue;
		snprintf(dir->de.d_name, sizeof(dir->de.d_name), "%s",
			 path + len + 1);
		return &dir->de;
	}
	return NULL;
}

int __real_closedir(DIR *dirp);
int __wrap_closedir(DIR *dirp);
int __wrap_closedir(DIR *dirp)
{
	if (fake_tree == NULL)
		return __real_closedir(dirp);
	free(dirp);
	return 0;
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

/*
 * A cgroup v1 host's hierarchies, and a cgroup v2 one with hugetlb on, as
 * a non-root run's walk finds them three levels into cgroupfs.  hugetlb's
 * limits, of whatever huge page size, and v1's control files are refused;
 * beside them, the event registration, the counter resets of memory and
 * cpuacct and the PSI triggers are admitted, and outside cgroupfs a node
 * by any of the refused names is admitted too.
 */
static const struct fake_node cgroup_tree[] = {
	{ "/sys/fs/cgroup", FAKE_DIR },
	{ "/sys/fs/cgroup/memory", FAKE_DIR },
	{ "/sys/fs/cgroup/memory/tasks", FAKE_DENIED },
	{ "/sys/fs/cgroup/memory/cgroup.procs", FAKE_DENIED },
	{ "/sys/fs/cgroup/memory/release_agent", FAKE_DENIED },
	{ "/sys/fs/cgroup/memory/notify_on_release", FAKE_DENIED },
	{ "/sys/fs/cgroup/memory/cgroup.clone_children", FAKE_DENIED },
	{ "/sys/fs/cgroup/memory/cgroup.event_control", FAKE_ADMITTED },
	{ "/sys/fs/cgroup/memory/user.slice", FAKE_DIR },
	{ "/sys/fs/cgroup/memory/user.slice/tasks", FAKE_DENIED },
	{ "/sys/fs/cgroup/memory/user.slice/memory.limit_in_bytes", FAKE_DENIED },
	{ "/sys/fs/cgroup/memory/user.slice/memory.soft_limit_in_bytes", FAKE_DENIED },
	{ "/sys/fs/cgroup/memory/user.slice/memory.memsw.limit_in_bytes", FAKE_DENIED },
	{ "/sys/fs/cgroup/memory/user.slice/memory.kmem.limit_in_bytes", FAKE_DENIED },
	{ "/sys/fs/cgroup/memory/user.slice/memory.kmem.tcp.limit_in_bytes", FAKE_DENIED },
	{ "/sys/fs/cgroup/memory/user.slice/memory.swappiness", FAKE_DENIED },
	{ "/sys/fs/cgroup/memory/user.slice/memory.oom_control", FAKE_DENIED },
	{ "/sys/fs/cgroup/memory/user.slice/memory.move_charge_at_immigrate", FAKE_DENIED },
	{ "/sys/fs/cgroup/memory/user.slice/memory.force_empty", FAKE_DENIED },
	{ "/sys/fs/cgroup/memory/user.slice/memory.use_hierarchy", FAKE_DENIED },
	{ "/sys/fs/cgroup/memory/user.slice/memory.max_usage_in_bytes", FAKE_ADMITTED },
	{ "/sys/fs/cgroup/memory/user.slice/memory.failcnt", FAKE_ADMITTED },
	{ "/sys/fs/cgroup/cpu,cpuacct", FAKE_DIR },
	{ "/sys/fs/cgroup/cpu,cpuacct/cpu.shares", FAKE_DENIED },
	{ "/sys/fs/cgroup/cpu,cpuacct/cpu.cfs_quota_us", FAKE_DENIED },
	{ "/sys/fs/cgroup/cpu,cpuacct/cpu.cfs_period_us", FAKE_DENIED },
	{ "/sys/fs/cgroup/cpu,cpuacct/cpu.cfs_burst_us", FAKE_DENIED },
	{ "/sys/fs/cgroup/cpu,cpuacct/cpu.rt_runtime_us", FAKE_DENIED },
	{ "/sys/fs/cgroup/cpu,cpuacct/cpu.rt_period_us", FAKE_DENIED },
	{ "/sys/fs/cgroup/cpu,cpuacct/cpu.idle", FAKE_DENIED },
	{ "/sys/fs/cgroup/cpu,cpuacct/cpuacct.usage", FAKE_ADMITTED },
	{ "/sys/fs/cgroup/cpuset", FAKE_DIR },
	{ "/sys/fs/cgroup/cpuset/cpuset.cpus", FAKE_DENIED },
	{ "/sys/fs/cgroup/cpuset/cpuset.cpu_exclusive", FAKE_DENIED },
	{ "/sys/fs/cgroup/cpuset/cpuset.mem_exclusive", FAKE_DENIED },
	{ "/sys/fs/cgroup/cpuset/cpuset.mem_hardwall", FAKE_DENIED },
	{ "/sys/fs/cgroup/cpuset/cpuset.sched_load_balance", FAKE_DENIED },
	{ "/sys/fs/cgroup/cpuset/cpuset.sched_relax_domain_level", FAKE_DENIED },
	{ "/sys/fs/cgroup/cpuset/cpuset.memory_migrate", FAKE_DENIED },
	{ "/sys/fs/cgroup/cpuset/cpuset.memory_spread_page", FAKE_DENIED },
	{ "/sys/fs/cgroup/cpuset/cpuset.memory_spread_slab", FAKE_DENIED },
	{ "/sys/fs/cgroup/cpuset/cpuset.memory_pressure_enabled", FAKE_DENIED },
	{ "/sys/fs/cgroup/blkio", FAKE_DIR },
	{ "/sys/fs/cgroup/blkio/blkio.throttle.read_bps_device", FAKE_DENIED },
	{ "/sys/fs/cgroup/blkio/blkio.throttle.write_iops_device", FAKE_DENIED },
	{ "/sys/fs/cgroup/blkio/blkio.bfq.weight", FAKE_DENIED },
	{ "/sys/fs/cgroup/blkio/blkio.reset_stats", FAKE_DENIED },
	{ "/sys/fs/cgroup/devices", FAKE_DIR },
	{ "/sys/fs/cgroup/devices/devices.allow", FAKE_DENIED },
	{ "/sys/fs/cgroup/devices/devices.deny", FAKE_DENIED },
	{ "/sys/fs/cgroup/freezer", FAKE_DIR },
	{ "/sys/fs/cgroup/freezer/freezer.state", FAKE_DENIED },
	{ "/sys/fs/cgroup/net_cls,net_prio", FAKE_DIR },
	{ "/sys/fs/cgroup/net_cls,net_prio/net_cls.classid", FAKE_DENIED },
	{ "/sys/fs/cgroup/net_cls,net_prio/net_prio.ifpriomap", FAKE_DENIED },
	{ "/sys/fs/cgroup/hugetlb", FAKE_DIR },
	{ "/sys/fs/cgroup/hugetlb/hugetlb.2MB.limit_in_bytes", FAKE_DENIED },
	{ "/sys/fs/cgroup/hugetlb/hugetlb.1GB.rsvd.limit_in_bytes", FAKE_DENIED },
	{ "/sys/fs/cgroup/unified", FAKE_DIR },
	{ "/sys/fs/cgroup/unified/hugetlb.2MB.max", FAKE_DENIED },
	{ "/sys/fs/cgroup/unified/hugetlb.1GB.rsvd.max", FAKE_DENIED },
	{ "/sys/fs/cgroup/unified/hugetlb.64KB.max", FAKE_DENIED },
	{ "/sys/fs/cgroup/unified/memory.pressure", FAKE_ADMITTED },
	{ "/sys/fs/cgroup/unified/cpu.pressure", FAKE_ADMITTED },
	{ "/sys/fs/cgroup/unified/io.pressure", FAKE_ADMITTED },
	{ "/sys/kernel", FAKE_DIR },
	{ "/sys/kernel/x", FAKE_DIR },
	{ "/sys/kernel/x/hugetlb.2MB.max", FAKE_ADMITTED },
	{ "/sys/kernel/x/tasks", FAKE_ADMITTED },
	{ "/sys/kernel/x/release_agent", FAKE_ADMITTED },
	{ "/sys/kernel/x/cpu.shares", FAKE_ADMITTED },
	{ "/sys/kernel/x/blkio.reset_stats", FAKE_ADMITTED },
};

/* Every file of the fake tree is admitted or refused as it says. */
static void cgroup_v1_controls_denied(void)
{
	unsigned int i;

	orig_uid = 1;
	policy = ACCESS_PER_TASK_ONLY;
	fake_tree = cgroup_tree;
	fake_tree_len = ARRAY_SIZE(cgroup_tree);
	procfs_writer_init();
	fake_tree = NULL;

	for (i = 0; i < ARRAY_SIZE(cgroup_tree); i++) {
		const struct fake_node *node = &cgroup_tree[i];

		if (node->kind == FAKE_DIR ||
		    was_probed(node->path) == (node->kind == FAKE_ADMITTED))
			continue;
		fprintf(stderr, "procfs_writer: %s %s\n", node->path,
			node->kind == FAKE_DENIED ? "admitted" : "refused");
		BUG("procfs_writer: a cgroup file was judged wrongly");
	}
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
	in_a_child(cgroup_v1_controls_denied,
		   "procfs_writer: a cgroup v1 control file or a hugetlb limit was admitted, or a node beside them refused");
}
