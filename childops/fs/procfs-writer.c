/*
 * procfs_writer - discover writable nodes under /proc, /sys and
 * /sys/kernel/debug, then write fuzzy payloads to them.  The hand-written
 * parsers behind those pseudo-files are a rich source of bugs that the
 * fd-driven random write path almost never reaches.  Host-global control nodes
 * stay denied unless --dangerous; see the admission policy below.
 */

#include <dirent.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>
#include <sys/types.h>

#include "arch.h"
#include "pids.h"
#include "child.h"
#include "childop-outcome.h"
#include "params.h"
#include "random.h"
#include "rnd.h"
#include "shm.h"
#include "text-payloads.h"
#include "trinity.h"
#include "uid.h"
#include "utils.h"

#define MAX_DISCOVERY_ENTRIES	1024
#define MAX_DISCOVERY_DEPTH	3
#define PROCFS_MAX_PATH		256
#define DEBUGFS_ROOT		"/sys/kernel/debug"
#define SYSCLASS_ROOT		"/sys/class"
#define MAX_CLASS_DIRS		8192

enum tree_kind {
	TREE_PROC = 0,
	TREE_SYS,
	TREE_DEBUGFS,
};

struct discovered_entry {
	char path[PROCFS_MAX_PATH];
	enum tree_kind tree;
};

static struct discovered_entry *entries;
static unsigned int nr_entries;
static bool discovery_done;

/*
 * Per-child cache of inherited entries that the dropped-privilege child
 * cannot actually open.  Discovery in the parent judges each node before
 * any child exists, but childops execute after the uid+caps drop, and a
 * root run's table still holds nodes a given child is refused: its own
 * per-task files once it is not dumpable, the net sysctls outside a
 * userns lane, and whatever an ACL or an LSM refuses.  Without a child-
 * side prune the draws keep picking those paths for the child's whole
 * lifetime, open() failures dominate, and the existing open/write
 * counters report a write coverage far higher than what reaches a
 * kernel parser.
 *
 * The array is plain process-local memory: fork() gives each child its
 * own COW copy, so a mark made by one child never escapes to a sibling
 * or back to the parent and no locking is required.  Indexing matches
 * entries[]; a torn or missed update only costs one extra open attempt
 * on the next draw.
 */
static unsigned char inaccessible[MAX_DISCOVERY_ENTRIES];
static unsigned int nr_inaccessible;

static void mark_inaccessible(const struct discovered_entry *e)
{
	unsigned int idx = (unsigned int)(e - entries);

	if (idx >= MAX_DISCOVERY_ENTRIES)
		return;
	if (inaccessible[idx])
		return;
	inaccessible[idx] = 1;
	nr_inaccessible++;
}

/*
 * Class-based admission policy.
 *
 * Discovery walks the /proc, /sys and debugfs trees indiscriminately and
 * would happily admit any writable regular file it finds.  Two classifier
 * tables run against each candidate:
 *
 *   allow_rules[]  — parser-shaped families this childop exists to fuzz
 *                    (sysctl-net / sysctl-fs / sysctl-vm / sysctl-user /
 *                    sysctl-keys / sysctl-random / module-params /
 *                    sysclass-attr).  A match admits unconditionally so a
 *                    later deny rule that grew to overlap the same
 *                    subtree could not silently retract these families.
 *
 *   deny_rules[]   — host-global / persistent control nodes whose write
 *                    handler has side effects that outlast this run:
 *                    silencing the kernel's own crash-on-wedge detectors
 *                    (so a real bug later in the run wedges the box with
 *                    no panic/kdump), mutating host-global policy that
 *                    later runs inherit, or firing immediate one-shot
 *                    actions like sysrq or kexec from a random byte.
 *                    Any of those turn "trinity found a bug" into an
 *                    unattributable outage on the host, so the class is
 *                    refused by default and only admitted when the
 *                    operator opts into --dangerous.
 *
 * A path is admitted iff allow_rules[] matches, or deny_rules[] does not
 * match, or --dangerous lifts the deny.  Unclassified paths (matched by
 * neither table) are admitted as before -- the tables narrow the risky
 * edges rather than fence in the parser mid-set.
 *
 * An allow rule wins silently over a deny rule it overlaps, so
 * scripts/check-static/procfs-writer-allow-deny-overlap.sh pins those
 * overlaps: a new one is a reviewed change, not a surprise.
 *
 * A class or prefix rule catches a family's new siblings as the kernel
 * grows them (hardlockup_all_cpu_backtrace beside the other hardlockup_
 * knobs, say), while still admitting the write-fuzz targets that share
 * an ancestor with a denied node (e.g. /proc/sys/kernel/keys/ children
 * are not denied, only /proc/sys/kernel/{panic,watchdog,...}).
 *
 * Every rule carries a class tag; the tags are emitted in the run-id
 * provenance block so a crash triage can immediately see which classes
 * were withheld from (or admitted into) mutation.
 */
enum path_match {
	MATCH_PREFIX,	/* pattern is a leading substring of path */
	MATCH_EXACT,	/* pattern equals path */
	MATCH_SUFFIX,	/* path lives under a discovery root AND ends with pattern */
	MATCH_CGROUP_PREFIX,	/* path lives under CGROUPFS_ROOT AND its name
				 * starts with pattern */
};

#define CGROUPFS_ROOT	"/sys/fs/cgroup/"

struct path_rule {
	const char *pattern;
	enum path_match kind;
	const char *class;
};

static const struct path_rule deny_rules[] = {
	/*
	 * panic policy — random writes (often a zero byte) disable the
	 * kernel's crash-on-condition triggers, so a later real bug wedges
	 * the box silently with no panic / kdump / netconsole output.
	 */
	{ "/proc/sys/kernel/panic",           MATCH_PREFIX, "panic" },
	{ "/proc/sys/kernel/softlockup_",     MATCH_PREFIX, "panic" },
	{ "/proc/sys/kernel/hardlockup_",     MATCH_PREFIX, "panic" },
	{ "/proc/sys/kernel/hung_task_",      MATCH_PREFIX, "panic" },
	{ "/proc/sys/kernel/oops_",           MATCH_PREFIX, "panic" },
	{ "/proc/sys/kernel/unknown_nmi_panic",     MATCH_EXACT, "panic" },
	{ "/proc/sys/kernel/max_rcu_stall_to_panic", MATCH_EXACT, "panic" },
	{ "/proc/sys/kernel/print-fatal-signals",   MATCH_EXACT, "panic" },
	/*
	 * The same triggers outside kernel/: panic_on_oom, which a write
	 * of 1 or 2 turns on for the next OOM a fuzzing run provokes,
	 * panic_on_unrecoverable_memory_failure, and XFS's panic_mask.
	 * The /proc/sys/vm/ and /proc/sys/fs/ allow prefixes would shadow
	 * them; see prefilter_rules[].
	 */
	{ "/proc/sys/vm/panic_",          MATCH_PREFIX, "panic" },
	{ "/proc/sys/fs/xfs/panic_mask",  MATCH_EXACT,  "panic" },

	/*
	 * watchdog — same failure mode as the panic class: mutating any of
	 * these turns the on-CPU / hung-task watchdogs off and future real
	 * hangs stop being observable.
	 */
	{ "/proc/sys/kernel/watchdog",     MATCH_PREFIX, "watchdog" },
	{ "/proc/sys/kernel/nmi_watchdog", MATCH_EXACT,  "watchdog" },
	{ "/proc/sys/kernel/soft_watchdog", MATCH_EXACT, "watchdog" },

	/*
	 * sysrq — fires immediate one-shot actions (reboot, sync, oom-kill,
	 * emergency-sync) from any random byte, ending the run.
	 */
	{ "/proc/sysrq-trigger",     MATCH_EXACT, "sysrq" },
	{ "/proc/sys/kernel/sysrq",  MATCH_EXACT, "sysrq" },

	/*
	 * core-dump policy — per-pid mem and coredump_filter cover both
	 * /proc/self/ and /proc/<pid>/ siblings via the /proc-anchored
	 * suffix.  core_pattern and core_uses_pid rewrite the system-wide
	 * dump handler that kdump and bandicoot rely on.
	 *
	 * suid_dumpable controls where the kernel writes coredumps when a
	 * setuid binary crashes.  Writing 2 enables suidsafe mode: the
	 * kernel silences coredumps unless core_pattern is a pipe handler
	 * or a fully-qualified path.  A stray write silently breaks crash
	 * observability — same failure mode as core_pattern itself.
	 * The /proc/sys/fs/ allow prefix would shadow this entry in the
	 * standard deny check; see prefilter_rules[] and add_entry().
	 */
	{ "/proc/sys/kernel/core_",    MATCH_PREFIX, "core" },
	{ "/proc/sys/fs/suid_dumpable", MATCH_EXACT,  "core" },
	{ "/mem",                       MATCH_SUFFIX, "core" },
	{ "/coredump_filter",           MATCH_SUFFIX, "core" },

	/*
	 * host-global fs sysctls — writing file-max or nr_open drives
	 * system-wide ENFILE/EMFILE for every process on the box; mount-max
	 * and aio-max-nr cap matching host-wide limits; pipe-user-pages-*
	 * sets per-user quota that persists across runs; protected_* nodes
	 * carry hardlink/FIFO/symlink security policy that later runs
	 * inherit.  inotify/, epoll/ and fanotify/ hold max_user_watches
	 * and similar system-wide limit knobs with no namespace isolation.
	 * All share the same failure class as suid_dumpable: a stray write
	 * silently mutates host policy.  The /proc/sys/fs/ allow prefix
	 * shadows deny_rules[] for the whole subtree; see prefilter_rules[].
	 */
	{ "/proc/sys/fs/file-max",             MATCH_EXACT,  "fs-global" },
	{ "/proc/sys/fs/nr_open",              MATCH_EXACT,  "fs-global" },
	{ "/proc/sys/fs/mount-max",            MATCH_EXACT,  "fs-global" },
	{ "/proc/sys/fs/aio-max-nr",           MATCH_EXACT,  "fs-global" },
	{ "/proc/sys/fs/pipe-max-size",        MATCH_EXACT,  "fs-global" },
	{ "/proc/sys/fs/pipe-user-pages-hard", MATCH_EXACT,  "fs-global" },
	{ "/proc/sys/fs/pipe-user-pages-soft", MATCH_EXACT,  "fs-global" },
	{ "/proc/sys/fs/dentry-negative",      MATCH_EXACT,  "fs-global" },
	{ "/proc/sys/fs/leases-enable",        MATCH_EXACT,  "fs-global" },
	{ "/proc/sys/fs/lease-break-time",     MATCH_EXACT,  "fs-global" },
	{ "/proc/sys/fs/dir-notify-enable",    MATCH_EXACT,  "fs-global" },
	{ "/proc/sys/fs/protected_",           MATCH_PREFIX, "fs-global" },
	{ "/proc/sys/fs/inotify/",            MATCH_PREFIX, "fs-global" },
	{ "/proc/sys/fs/epoll/",              MATCH_PREFIX, "fs-global" },
	{ "/proc/sys/fs/fanotify/",           MATCH_PREFIX, "fs-global" },

	/*
	 * binfmt_misc — register has the kernel run an interpreter of the
	 * writer's choosing for every matching binary on the host, and
	 * status or a handler's own node removes or disables the handlers
	 * the host relies on; each outlasts the run.  Under the
	 * /proc/sys/fs/ allow prefix, so see prefilter_rules[].
	 */
	{ "/proc/sys/fs/binfmt_misc/", MATCH_PREFIX, "binfmt" },

	/*
	 * kexec — a mutated crashkernel image or load-limit is either an
	 * unreproducible boot at the next reset or a silent regression of
	 * the crash-dump path.
	 */
	{ "/proc/sys/kernel/kexec_", MATCH_PREFIX, "kexec" },
	{ "/sys/kernel/kexec_",      MATCH_PREFIX, "kexec" },

	/*
	 * module loading policy — modules_disabled is a one-way latch and
	 * modprobe is executed by the kernel with root creds.
	 */
	{ "/proc/sys/kernel/modprobe",         MATCH_EXACT, "module" },
	{ "/proc/sys/kernel/modules_disabled", MATCH_EXACT, "module" },

	/*
	 * tracing / dynamic-debug control — mutating filter, enable or
	 * dynamic_debug/control nodes globally reprograms the host tracers
	 * and drowns dmesg for every workload on the box.
	 */
	{ "/sys/kernel/debug/dynamic_debug/", MATCH_PREFIX, "trace" },
	{ "/sys/kernel/tracing/",             MATCH_PREFIX, "trace" },
	{ "/sys/kernel/debug/tracing/",       MATCH_PREFIX, "trace" },
	{ "/proc/sys/kernel/ftrace_",         MATCH_PREFIX, "trace" },
	{ "/proc/sys/kernel/traceoff_on_warning", MATCH_EXACT, "trace" },

	/*
	 * host-global cgroup controls — cgroup.subtree_control /
	 * cgroup.procs / cgroup.max.* at any level can reparent or throttle
	 * whole slices, including trinity's own children and unrelated host
	 * workloads.  Deny the class by filename anywhere in the tree.
	 */
	{ "/cgroup.subtree_control", MATCH_SUFFIX, "cgroup-host" },
	{ "/cgroup.procs",           MATCH_SUFFIX, "cgroup-host" },
	{ "/cgroup.threads",         MATCH_SUFFIX, "cgroup-host" },
	{ "/cgroup.max.depth",       MATCH_SUFFIX, "cgroup-host" },
	{ "/cgroup.max.descendants", MATCH_SUFFIX, "cgroup-host" },
	/*
	 * The rest of what a cgroup's owner sets for its whole subtree:
	 * kill or freeze it, change its type, turn off the PSI accounting
	 * systemd-oomd reads, make one OOM kill take all of it, reclaim it,
	 * and each controller's limits, protections and weights.  systemd
	 * delegates memory.oom.group and memory.reclaim of user@UID.service
	 * to the user, within the walk's reach, and a "1" in the first makes
	 * any OOM kill there take the whole user manager, long after the
	 * run.  Matched by full name: a bare ".max" would catch nodes
	 * outside cgroupfs.
	 */
	{ "/cgroup.freeze",          MATCH_SUFFIX, "cgroup-host" },
	{ "/cgroup.kill",            MATCH_SUFFIX, "cgroup-host" },
	{ "/cgroup.type",            MATCH_SUFFIX, "cgroup-host" },
	{ "/cgroup.pressure",        MATCH_SUFFIX, "cgroup-host" },
	{ "/memory.oom.group",       MATCH_SUFFIX, "cgroup-host" },
	{ "/memory.reclaim",         MATCH_SUFFIX, "cgroup-host" },
	{ "/memory.min",             MATCH_SUFFIX, "cgroup-host" },
	{ "/memory.low",             MATCH_SUFFIX, "cgroup-host" },
	{ "/memory.high",            MATCH_SUFFIX, "cgroup-host" },
	{ "/memory.max",             MATCH_SUFFIX, "cgroup-host" },
	{ "/memory.swap.high",       MATCH_SUFFIX, "cgroup-host" },
	{ "/memory.swap.max",        MATCH_SUFFIX, "cgroup-host" },
	{ "/memory.zswap.max",       MATCH_SUFFIX, "cgroup-host" },
	{ "/memory.zswap.writeback", MATCH_SUFFIX, "cgroup-host" },
	{ "/cpu.weight",             MATCH_SUFFIX, "cgroup-host" },
	{ "/cpu.weight.nice",        MATCH_SUFFIX, "cgroup-host" },
	{ "/cpu.max",                MATCH_SUFFIX, "cgroup-host" },
	{ "/cpu.max.burst",          MATCH_SUFFIX, "cgroup-host" },
	{ "/cpu.idle",               MATCH_SUFFIX, "cgroup-host" },
	{ "/cpu.uclamp.min",         MATCH_SUFFIX, "cgroup-host" },
	{ "/cpu.uclamp.max",         MATCH_SUFFIX, "cgroup-host" },
	{ "/cpuset.cpus",            MATCH_SUFFIX, "cgroup-host" },
	{ "/cpuset.mems",            MATCH_SUFFIX, "cgroup-host" },
	{ "/cpuset.cpus.exclusive",  MATCH_SUFFIX, "cgroup-host" },
	{ "/cpuset.cpus.partition",  MATCH_SUFFIX, "cgroup-host" },
	{ "/io.weight",              MATCH_SUFFIX, "cgroup-host" },
	{ "/io.max",                 MATCH_SUFFIX, "cgroup-host" },
	{ "/io.latency",             MATCH_SUFFIX, "cgroup-host" },
	{ "/io.prio.class",          MATCH_SUFFIX, "cgroup-host" },
	{ "/io.bfq.weight",          MATCH_SUFFIX, "cgroup-host" },
	{ "/io.cost.qos",            MATCH_SUFFIX, "cgroup-host" },
	{ "/io.cost.model",          MATCH_SUFFIX, "cgroup-host" },
	{ "/pids.max",               MATCH_SUFFIX, "cgroup-host" },
	{ "/rdma.max",               MATCH_SUFFIX, "cgroup-host" },
	{ "/misc.max",               MATCH_SUFFIX, "cgroup-host" },
	{ "/dmem.max",               MATCH_SUFFIX, "cgroup-host" },
	{ "/dmem.min",               MATCH_SUFFIX, "cgroup-host" },
	{ "/dmem.low",               MATCH_SUFFIX, "cgroup-host" },
	/*
	 * hugetlb's limits carry the huge page size in their names
	 * (hugetlb.2MB.max, hugetlb.1GB.rsvd.max, v1's
	 * hugetlb.2MB.limit_in_bytes), one set per size the host has, and
	 * the rest of hugetlb's writable files reset its counters: every
	 * name of the controller is matched, in cgroupfs alone.
	 */
	{ "hugetlb.",                MATCH_CGROUP_PREFIX, "cgroup-host" },
	/*
	 * cgroup v1 names the same knobs otherwise: membership, what a new
	 * child copies, and the release hook, which runs a helper as root
	 * when a cgroup empties, of every hierarchy; memory's and cpu's
	 * limits, protections and policy, beside v2 names of the same
	 * controllers, the PSI triggers among them, that stay admitted; and
	 * the controllers whose every writable file sets a limit or a
	 * policy, or resets a counter.
	 */
	{ "tasks",                   MATCH_CGROUP_PREFIX, "cgroup-host" },
	{ "release_agent",           MATCH_CGROUP_PREFIX, "cgroup-host" },
	{ "notify_on_release",       MATCH_CGROUP_PREFIX, "cgroup-host" },
	{ "cgroup.clone_children",   MATCH_CGROUP_PREFIX, "cgroup-host" },
	{ "memory.limit_in_bytes",   MATCH_CGROUP_PREFIX, "cgroup-host" },
	{ "memory.soft_limit_in_bytes", MATCH_CGROUP_PREFIX, "cgroup-host" },
	{ "memory.memsw.",           MATCH_CGROUP_PREFIX, "cgroup-host" },
	{ "memory.kmem.",            MATCH_CGROUP_PREFIX, "cgroup-host" },
	{ "memory.swappiness",       MATCH_CGROUP_PREFIX, "cgroup-host" },
	{ "memory.oom_control",      MATCH_CGROUP_PREFIX, "cgroup-host" },
	{ "memory.move_charge_at_immigrate", MATCH_CGROUP_PREFIX, "cgroup-host" },
	{ "memory.force_empty",      MATCH_CGROUP_PREFIX, "cgroup-host" },
	{ "memory.use_hierarchy",    MATCH_CGROUP_PREFIX, "cgroup-host" },
	{ "cpu.shares",              MATCH_CGROUP_PREFIX, "cgroup-host" },
	{ "cpu.cfs_",                MATCH_CGROUP_PREFIX, "cgroup-host" },
	{ "cpu.rt_",                 MATCH_CGROUP_PREFIX, "cgroup-host" },
	{ "cpuset.",                 MATCH_CGROUP_PREFIX, "cgroup-host" },
	{ "blkio.",                  MATCH_CGROUP_PREFIX, "cgroup-host" },
	{ "devices.",                MATCH_CGROUP_PREFIX, "cgroup-host" },
	{ "freezer.",                MATCH_CGROUP_PREFIX, "cgroup-host" },
	{ "net_cls.",                MATCH_CGROUP_PREFIX, "cgroup-host" },
	{ "net_prio.",               MATCH_CGROUP_PREFIX, "cgroup-host" },
};

/*
 * Positive classification of the parser-shaped families this childop
 * exists to fuzz.  Each entry tags a subtree we know is parser-heavy
 * and free of the "silences the kernel's own crash detectors" or
 * "instant one-shot action" failure modes deny_rules[] covers.  A path
 * matching an allow rule is admitted unconditionally: the tables can
 * never fence out one of these families by mistake as the deny table
 * grows.
 *
 * The set is deliberately narrower than the discovery walk -- it lists
 * only the families we can vouch for.  Paths that match neither table
 * (the "unclassified middle": most of /sys/kernel, cgroup children
 * outside the host-control set, per-task /proc/<pid> entries) stay on
 * the pre-existing admit-by-default path.
 */
static const struct path_rule allow_rules[] = {
	{ "/proc/sys/net/",           MATCH_PREFIX, "sysctl-net" },
	{ "/proc/sys/fs/",            MATCH_PREFIX, "sysctl-fs" },
	{ "/proc/sys/vm/",            MATCH_PREFIX, "sysctl-vm" },
	{ "/proc/sys/user/",          MATCH_PREFIX, "sysctl-user" },
	{ "/proc/sys/kernel/keys/",   MATCH_PREFIX, "sysctl-keys" },
	{ "/proc/sys/kernel/random/", MATCH_PREFIX, "sysctl-random" },
	{ "/sys/module/",             MATCH_PREFIX, "module-params" },
	{ "/sys/class/",              MATCH_PREFIX, "sysclass-attr" },
};

/*
 * Exact paths carved out of an allow prefix before path_allowed() is
 * consulted.  An entry here means the deny intent is honoured even when
 * a broader allow prefix would otherwise shadow it; --dangerous still
 * lifts the block as usual.  Every entry here must also appear in
 * deny_rules[] so the class summary and the overlap gate see it.
 */
static const struct path_rule prefilter_rules[] = {
	/*
	 * suid_dumpable — already described in deny_rules[].  The
	 * /proc/sys/fs/ allow prefix is broader than this node, so the
	 * deny-table entry alone is silently shadowed; this prefilter
	 * ensures add_entry() sees the block before allow-wins fires.
	 */
	{ "/proc/sys/fs/suid_dumpable", MATCH_EXACT, "core" },

	/*
	 * fs-global siblings — all described in deny_rules[] (suid_dumpable
	 * above is the instance; the same failure class applies to every
	 * host-global /proc/sys/fs/ knob listed below).  The /proc/sys/fs/
	 * allow prefix shadows deny_rules[] for this entire subtree, so
	 * each node must be listed here too so add_entry() blocks it before
	 * allow-wins fires.
	 */
	{ "/proc/sys/fs/file-max",             MATCH_EXACT,  "fs-global" },
	{ "/proc/sys/fs/nr_open",              MATCH_EXACT,  "fs-global" },
	{ "/proc/sys/fs/mount-max",            MATCH_EXACT,  "fs-global" },
	{ "/proc/sys/fs/aio-max-nr",           MATCH_EXACT,  "fs-global" },
	{ "/proc/sys/fs/pipe-max-size",        MATCH_EXACT,  "fs-global" },
	{ "/proc/sys/fs/pipe-user-pages-hard", MATCH_EXACT,  "fs-global" },
	{ "/proc/sys/fs/pipe-user-pages-soft", MATCH_EXACT,  "fs-global" },
	{ "/proc/sys/fs/dentry-negative",      MATCH_EXACT,  "fs-global" },
	{ "/proc/sys/fs/leases-enable",        MATCH_EXACT,  "fs-global" },
	{ "/proc/sys/fs/lease-break-time",     MATCH_EXACT,  "fs-global" },
	{ "/proc/sys/fs/dir-notify-enable",    MATCH_EXACT,  "fs-global" },
	{ "/proc/sys/fs/protected_",           MATCH_PREFIX, "fs-global" },
	{ "/proc/sys/fs/inotify/",            MATCH_PREFIX, "fs-global" },
	{ "/proc/sys/fs/epoll/",              MATCH_PREFIX, "fs-global" },
	{ "/proc/sys/fs/fanotify/",           MATCH_PREFIX, "fs-global" },

	/* The panic triggers and binfmt_misc under the vm and fs allow
	 * prefixes, as described in deny_rules[]. */
	{ "/proc/sys/vm/panic_",              MATCH_PREFIX, "panic" },
	{ "/proc/sys/fs/xfs/panic_mask",      MATCH_EXACT,  "panic" },
	{ "/proc/sys/fs/binfmt_misc/",        MATCH_PREFIX, "binfmt" },
};

/*
 * MATCH_SUFFIX fires when the path lives under a discovery root — cgroup
 * v2 controls sit under /sys/fs/cgroup and per-pid /mem / coredump_filter
 * under /proc/, so the reachable set spans both trees.
 */
static bool path_under_discovery_root(const char *path)
{
	return strncmp(path, "/proc/", 6) == 0 ||
	       strncmp(path, "/sys/", 5) == 0;
}

static bool rule_matches(const struct path_rule *r, const char *path,
			 size_t path_len)
{
	size_t plen;

	switch (r->kind) {
	case MATCH_EXACT:
		return strcmp(path, r->pattern) == 0;
	case MATCH_PREFIX:
		plen = strlen(r->pattern);
		return path_len >= plen &&
		       strncmp(path, r->pattern, plen) == 0;
	case MATCH_SUFFIX:
		plen = strlen(r->pattern);
		if (!path_under_discovery_root(path))
			return false;
		return path_len >= plen &&
		       strcmp(path + path_len - plen, r->pattern) == 0;
	case MATCH_CGROUP_PREFIX:
		if (strncmp(path, CGROUPFS_ROOT, strlen(CGROUPFS_ROOT)) != 0)
			return false;
		return strncmp(strrchr(path, '/') + 1, r->pattern,
			       strlen(r->pattern)) == 0;
	}
	return false;
}

static bool path_matches_table(const struct path_rule *table, size_t n,
			       const char *path)
{
	size_t path_len = strlen(path);
	unsigned int i;

	for (i = 0; i < n; i++)
		if (rule_matches(&table[i], path, path_len))
			return true;
	return false;
}

static bool path_denied(const char *path)
{
	return path_matches_table(deny_rules, ARRAY_SIZE(deny_rules), path);
}

static bool path_allowed(const char *path)
{
	return path_matches_table(allow_rules, ARRAY_SIZE(allow_rules), path);
}

static bool path_prefiltered(const char *path)
{
	return path_matches_table(prefilter_rules, ARRAY_SIZE(prefilter_rules),
				  path);
}

/*
 * Init-time invariant check: every prefilter_rules[] entry must also
 * appear in deny_rules[] (same pattern string and same kind) so that
 * procfs_writer_deny_policy_summary() and the overlap gate both see
 * it.  A prefilter entry missing from deny_rules[] would silently drop
 * the blocked knob from the policy dump, making a denied path invisible
 * during crash triage.  The baseline is clean (every current prefilter
 * entry is in deny_rules[]), so this gate lands green immediately and
 * just prevents future regressions.
 */
static void check_prefilter_subset_of_deny(void)
{
	unsigned int i, j;

	for (i = 0; i < ARRAY_SIZE(prefilter_rules); i++) {
		const struct path_rule *p = &prefilter_rules[i];
		bool found = false;

		for (j = 0; j < ARRAY_SIZE(deny_rules); j++) {
			const struct path_rule *d = &deny_rules[j];

			if (d->kind == p->kind &&
			    strcmp(d->pattern, p->pattern) == 0) {
				found = true;
				break;
			}
		}
		if (!found) {
			/* check-static: child-output-ok */
			outputerr("procfs_writer: BUG: prefilter entry '%s' [%s] has no matching entry in deny_rules[]; it will be invisible in procfs_writer_deny_policy_summary() and crash-triage policy dumps\n",
				  p->pattern, p->class);
		}
	}
}

/*
 * Build a comma-separated list of the distinct classes in one policy
 * table, preserving the order in which each class first appears.  Used
 * for both the deny and allow provenance lines emitted from the run-id
 * block so a crash triage can attribute (or rule out) mutation of a
 * host-global knob without reading source.
 *
 * The caller supplies the storage; the tables are compile-time constant
 * so building into a caller-owned static buffer once is sufficient.
 */
static void render_class_summary(const struct path_rule *table, size_t n,
				 char *out, size_t cap)
{
	size_t off = 0;
	unsigned int i, j;

	if (cap == 0)
		return;
	out[0] = '\0';

	for (i = 0; i < n; i++) {
		const char *cls = table[i].class;
		bool seen = false;
		int written;

		for (j = 0; j < i; j++) {
			if (strcmp(table[j].class, cls) == 0) {
				seen = true;
				break;
			}
		}
		if (seen)
			continue;

		if (off >= cap)
			break;
		written = snprintf(out + off, cap - off, "%s%s",
				   off > 0 ? "," : "", cls);
		if (written < 0 || (size_t)written >= cap - off) {
			out[off] = '\0';
			break;
		}
		off += (size_t)written;
	}
}

const char *procfs_writer_deny_policy_summary(void)
{
	static char summary[128];
	static bool built;

	if (!built) {
		render_class_summary(deny_rules, ARRAY_SIZE(deny_rules),
				     summary, sizeof(summary));
		built = true;
	}
	return summary;
}

const char *procfs_writer_allow_policy_summary(void)
{
	static char summary[128];
	static bool built;

	if (!built) {
		render_class_summary(allow_rules, ARRAY_SIZE(allow_rules),
				     summary, sizeof(summary));
		built = true;
	}
	return summary;
}

/*
 * Operator-visible admission mode for the run-id block: "safe" means the
 * deny table is enforced, "dangerous" means the operator has opted into
 * mutating host-global control nodes via --dangerous.  Sampled once at
 * emit time -- --dangerous is set during option parsing before the
 * fleet forks, so this is a stable snapshot for the run.
 */
const char *procfs_writer_mode_summary(void)
{
	return dangerous ? "dangerous" : "safe";
}

static enum tree_kind tree_for_path(const char *path)
{
	if (strncmp(path, "/sys/kernel/debug", 17) == 0)
		return TREE_DEBUGFS;
	if (strncmp(path, "/sys/", 5) == 0)
		return TREE_SYS;
	return TREE_PROC;
}

/*
 * A root run's children drop to nobody, with no groups and no
 * capabilities, before they write (drop_privs()), so the root parent's
 * access() admits nodes none of them can open, enough to fill the table on
 * their own.  Admit only what nobody could write by the node's mode bits.
 * The net sysctls stay: a userns-lane child writes its own netns's, which
 * net_ctl_permission() lets the netns's owner write as far as the table's
 * owner bits do, the bits root's access() holds them to.
 */
static bool dropped_child_may_write(const char *path, const struct stat *st)
{
	if (orig_uid != 0 || strncmp(path, "/proc/sys/net/", 14) == 0)
		return true;
	if (st->st_uid == nobody_uid)
		return st->st_mode & S_IWUSR;
	if (st->st_gid == nobody_gid)
		return st->st_mode & S_IWGRP;
	return st->st_mode & S_IWOTH;
}

/* @st is the node's, or NULL for a per-task file: the child's own, which
 * the parent cannot stat, so it is always tried. */
static void add_entry(const char *path, const struct stat *st)
{
	size_t len;

	if (nr_entries >= MAX_DISCOVERY_ENTRIES)
		return;
	len = strlen(path);
	if (len >= PROCFS_MAX_PATH)
		return;
	/*
	 * Prefilter: exact nodes carved out of an allow prefix.  Check
	 * before path_allowed() so the deny intent is honoured even though
	 * allow-wins is still the rule for everything else.
	 */
	if (path_prefiltered(path) && !dangerous)
		return;
	/*
	 * Allow-list wins: a positively-classified parser family is
	 * admitted even if a future deny rule ever grew to overlap it,
	 * so the intent of this childop stays anchored regardless of
	 * how deny_rules[] evolves.  Otherwise a host-global deny stops
	 * admission unless the operator has opted into --dangerous.
	 */
	if (!path_allowed(path) && path_denied(path) && !dangerous)
		return;
	if (st != NULL && !dropped_child_may_write(path, st))
		return;
	if (access(path, W_OK) != 0)
		return;

	memcpy(entries[nr_entries].path, path, len + 1);
	entries[nr_entries].tree = tree_for_path(path);
	nr_entries++;
}

/*
 * The directories the walk has entered under /sys/class, by inode.  A
 * device's directory is named by its link and can also lie inside another
 * device's, a partition's inside its disk's, so it would be walked twice.
 */
static struct {
	dev_t dev;
	ino_t ino;
} class_dirs[MAX_CLASS_DIRS];
static unsigned int nr_class_dirs;

/* True the first time it is asked about a directory, which it records;
 * false after that, and for every directory once the table is full. */
static bool class_dir_new(const struct stat *st)
{
	unsigned int i;

	for (i = 0; i < nr_class_dirs; i++)
		if (class_dirs[i].ino == st->st_ino &&
		    class_dirs[i].dev == st->st_dev)
			return false;
	if (nr_class_dirs == MAX_CLASS_DIRS)
		return false;
	class_dirs[nr_class_dirs].dev = st->st_dev;
	class_dirs[nr_class_dirs++].ino = st->st_ino;
	return true;
}

/*
 * Recursive descent with bounded depth.  We use lstat() so we can refuse
 * to follow symlinks — /sys is full of them and they readily form loops
 * or escape into uninteresting territory.
 *
 * Except in a class's own directory under /sys/class, where every device is
 * a link to its directory under /sys/devices, so refusing links finds next
 * to nothing.  Those links are followed, and no others: a device's own
 * links (subsystem, device, driver) lead back into /sys/class and up
 * through its parents, where a followed one would loop, or walk a bus's
 * whole tree for each of its devices.  The depth cap holds across a
 * followed link, and a directory entered under /sys/class is entered once.
 */
static void walk_dir(const char *root, unsigned int depth_left)
{
	DIR *dir;
	struct dirent *de;
	bool in_class, class_dir;

	if (nr_entries >= MAX_DISCOVERY_ENTRIES)
		return;

	dir = opendir(root);
	if (dir == NULL)
		return;

	in_class = strncmp(root, SYSCLASS_ROOT "/", sizeof(SYSCLASS_ROOT)) == 0;
	class_dir = in_class &&
		    strchr(root + sizeof(SYSCLASS_ROOT), '/') == NULL;

	while ((de = readdir(dir)) != NULL) {
		char child[PROCFS_MAX_PATH];
		struct stat st;

		if (de->d_name[0] == '.')
			continue;

		if ((size_t)snprintf(child, sizeof(child), "%s/%s",
				     root, de->d_name) >= sizeof(child))
			continue;

		if (lstat(child, &st) != 0)
			continue;
		if (S_ISLNK(st.st_mode) &&
		    (!class_dir || stat(child, &st) != 0))
			continue;

		if (S_ISDIR(st.st_mode)) {
			/* Left to discover_targets(), which walks it last. */
			if (strcmp(child, DEBUGFS_ROOT) == 0)
				continue;
			if (depth_left > 0 && (!in_class || class_dir_new(&st)))
				walk_dir(child, depth_left - 1);
		} else if (S_ISREG(st.st_mode)) {
			add_entry(child, &st);
		}

		if (nr_entries >= MAX_DISCOVERY_ENTRIES)
			break;
	}

	closedir(dir);
}

/*
 * Per-task interfaces are added by explicit allowlist rather than by
 * walking /proc/<pid>/, so we don't accidentally pick up dangerous nodes
 * such as /proc/<pid>/mem or /proc/<pid>/clear_refs side effects.
 */
static void add_per_task_files(const char *base)
{
	static const char * const names[] = {
		"oom_score_adj",
		"comm",
		"projid_map",
		"gid_map",
		"uid_map",
		"setgroups",
		"loginuid",
		"sessionid",
		"timerslack_ns",
		"autogroup",
	};
	char path[PROCFS_MAX_PATH];
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(names); i++) {
		if ((size_t)snprintf(path, sizeof(path), "%s/%s",
				     base, names[i]) >= sizeof(path))
			continue;
		add_entry(path, NULL);
	}
}

/*
 * The roots claim the table's slots in the order they are walked.  An
 * access() that passes every node admits all of debugfs, thousands of
 * nodes, so debugfs goes last, after the per-task files and the
 * allow-listed families the op exists for.
 */
static void discover_targets(void)
{
	entries = zmalloc(MAX_DISCOVERY_ENTRIES * sizeof(*entries));

	add_per_task_files("/proc/self");

	walk_dir("/proc/sys", MAX_DISCOVERY_DEPTH);
	walk_dir("/sys/module", MAX_DISCOVERY_DEPTH);
	walk_dir(SYSCLASS_ROOT, MAX_DISCOVERY_DEPTH);
	walk_dir("/sys/fs/cgroup", MAX_DISCOVERY_DEPTH);
	walk_dir("/sys/kernel", MAX_DISCOVERY_DEPTH);
	walk_dir(DEBUGFS_ROOT, MAX_DISCOVERY_DEPTH);
}

/*
 * Per-tree write outcomes.  Discovery in the parent judges each node
 * before any child exists, but writes happen in the child after the
 * uid+caps drop, so many opens and writes still fail.  Counting these
 * separately turns the dump from "attempts" into "did we actually land
 * any bytes in the kernel parser, and where did the rest fall off?"
 */
enum write_outcome {
	OUTCOME_OPEN_FAIL = 0,
	OUTCOME_WRITE_FAIL,
	OUTCOME_WRITE_OK,
};

static void bump_tree_counter(enum tree_kind tree, enum write_outcome outcome)
{
	static const size_t offsets[3][3] = {
		[TREE_PROC] = {
			[OUTCOME_OPEN_FAIL]  = offsetof(struct stats_s, procfs_writer.procfs_open_fail),
			[OUTCOME_WRITE_FAIL] = offsetof(struct stats_s, procfs_writer.procfs_write_fail),
			[OUTCOME_WRITE_OK]   = offsetof(struct stats_s, procfs_writer.procfs_write_ok),
		},
		[TREE_SYS] = {
			[OUTCOME_OPEN_FAIL]  = offsetof(struct stats_s, procfs_writer.sysfs_open_fail),
			[OUTCOME_WRITE_FAIL] = offsetof(struct stats_s, procfs_writer.sysfs_write_fail),
			[OUTCOME_WRITE_OK]   = offsetof(struct stats_s, procfs_writer.sysfs_write_ok),
		},
		[TREE_DEBUGFS] = {
			[OUTCOME_OPEN_FAIL]  = offsetof(struct stats_s, procfs_writer.debugfs_open_fail),
			[OUTCOME_WRITE_FAIL] = offsetof(struct stats_s, procfs_writer.debugfs_write_fail),
			[OUTCOME_WRITE_OK]   = offsetof(struct stats_s, procfs_writer.debugfs_write_ok),
		},
	};
	unsigned long *p = (unsigned long *)((char *)&shm->stats + offsets[tree][outcome]);

	__atomic_add_fetch(p, 1, __ATOMIC_RELAXED);
}

/*
 * Returns the number of real syscalls issued (open, and on success write +
 * close), so the caller can publish a single childop_direct_syscalls_add()
 * for the whole op-invocation rather than paying per-syscall for a
 * shared-mem atomic.
 */
static unsigned long do_one_write(const struct discovered_entry *e)
{
	unsigned char buf[256];
	/*
	 * Larger buffer for text payloads: kernel sysfs/procfs parsers read up
	 * to PAGE_SIZE, so 4 KB gives long-string generators room to exercise
	 * the buffer-length checks that 256-byte writes never reach.
	 */
	char text_buf[4096];
	char task_path[PROCFS_MAX_PATH];
	const char *path = e->path;
	unsigned int len;
	ssize_t ret;
	int fd;

	/*
	 * Discovery runs in the parent, so it records the per-task files
	 * under /proc/self alone: a /proc/<pid> it recorded would name the
	 * parent.  Half the writes reach them through the child's own pid.
	 */
	if (strncmp(path, "/proc/self/", 11) == 0 && RAND_BOOL() &&
	    (size_t)snprintf(task_path, sizeof(task_path), "/proc/%d/%s",
			     mypid(), path + 11) < sizeof(task_path))
		path = task_path;

	fd = open(path, O_WRONLY | O_NONBLOCK);
	if (fd < 0) {
		/*
		 * EACCES/EPERM here are the steady-state signal that the
		 * dropped-privilege child can never open this path, so
		 * remember it and let future draws skip past.  Transient
		 * errors (ENOENT from a vanishing /proc/<pid>/ entry,
		 * EBUSY from an in-flight handler) are NOT cached — those
		 * paths may succeed on the next attempt.
		 */
		if (errno == EACCES || errno == EPERM)
			mark_inaccessible(e);
		bump_tree_counter(e->tree, OUTCOME_OPEN_FAIL);
		return 1;
	}

	if (ONE_IN(4)) {
		len = gen_text_payload(text_buf, sizeof(text_buf));
		ret = write(fd, text_buf, len);
	} else {
		len = 1 + rnd_modulo_u32(sizeof(buf));
		generate_rand_bytes(buf, len);
		ret = write(fd, buf, len);
	}

	close(fd);

	bump_tree_counter(e->tree,
			  ret < 0 ? OUTCOME_WRITE_FAIL : OUTCOME_WRITE_OK);
	return 3;
}

/*
 * Walk the discovery trees once in the parent, before fork_children.
 * Each child inherits the entries[] table and discovery_done=true via
 * the fork's COW pages, so no child has to repeat the ~thousands of
 * lstat()+access() syscalls the discovery walk costs.  Without this
 * pre-init, every freshly-forked child that picked PROCFS_WRITER on
 * its first iteration would block for hundreds of ms re-walking the
 * same six sysfs/proc trees, which dropped iters/s by an order of
 * magnitude under realistic dispatch ratios.
 */
void procfs_writer_init(void)
{
	if (discovery_done == false) {
		check_prefilter_subset_of_deny();
		discover_targets();
		discovery_done = true;
	}
}

bool procfs_writer(struct childdata *child)
{
	/* Local direct-syscall tally.  Bumped by do_one_write()'s return
	 * (1 on open-fail, 3 on the full open/write/close path) and
	 * published once via childop_direct_syscalls_add() at op-exit so
	 * the hot path pays one atomic add per invocation instead of per
	 * syscall. */
	unsigned long direct_calls = 0;

	/* discover_targets() should have been called from the parent, but
	 * keep the lazy fallback so a missing init does not break the op. */
	if (discovery_done == false) {
		discover_targets();
		discovery_done = true;
	}

	/* Snapshot child->op_type once and bounds-check before indexing
	 * the per-op stats arrays.  The field lives in shared memory and
	 * can be scribbled by a poisoned-arena write from a sibling; the
	 * child.c dispatch loop already gates its dispatch + alt-op
	 * accounting on the same valid_op snapshot.  Skip the stats
	 * writes entirely when the snapshot is out of range. */
	const enum child_op_type op = child->op_type;
	const bool valid_op = ((int) op >= 0 && op < NR_CHILD_OP_TYPES);

	if (nr_entries == 0) {
		if (valid_op)
			__atomic_store_n(&shm->stats.childop.latch_reason[op],
					 CHILDOP_LATCH_INIT_FAILED,
					 __ATOMIC_RELAXED);
		return true;
	}

	if (valid_op) {
		__atomic_add_fetch(&shm->stats.childop.setup_accepted[op],
				   1, __ATOMIC_RELAXED);
		__atomic_add_fetch(&shm->stats.childop.data_path[op],
				   1, __ATOMIC_RELAXED);
	}

	/*
	 * Draw a target the child believes it can still open.  Bounded
	 * retries — if every draw lands on a cached-inaccessible entry we
	 * fall through to whatever the last draw produced; the open will
	 * fail and bump OUTCOME_OPEN_FAIL, which keeps the existing
	 * accounting honest when nr_inaccessible has saturated.
	 */
	unsigned int idx = rnd_modulo_u32(nr_entries);
	if (inaccessible[idx]) {
		unsigned int attempts;

		for (attempts = 0; attempts < 8; attempts++) {
			idx = rnd_modulo_u32(nr_entries);
			if (!inaccessible[idx])
				break;
		}
	}
	direct_calls += do_one_write(&entries[idx]);

	if (valid_op)
		childop_direct_syscalls_add(op, direct_calls);
	return true;
}
