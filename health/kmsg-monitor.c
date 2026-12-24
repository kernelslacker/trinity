/*
 * kmsg-monitor: live /dev/kmsg scraper that captures the kernel's own
 * diagnostic dump (KASAN/KMSAN/KCSAN/UBSAN, lockdep, RCU stall, hung task)
 * before the taint bit flips and the printk ring rolls it out.  Detect and
 * log only.  Runs as a forked helper process outside the fuzz-child
 * pids[]/childdata accounting.
 */

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "child.h"
#include "grandchild.h"
#include "kcov.h"		/* kcov_shm */
#include "kmsg-monitor.h"
#include "pids.h"		/* mainpid, for_each_child */
#include "pre_crash_ring.h"
#include "shm.h"		/* children */
#include "stats.h"
#include "trinity.h"
#include "utils.h"

#include "kernel/fcntl.h"
/*
 * Substrings that mark the start of an interesting kernel report.
 * Matched anywhere inside the printk record body so we tolerate any
 * "[ pid ]" prefix the kernel might prepend.
 */
static const char * const kmsg_triggers[] = {
	"BUG: KASAN",
	"BUG: KMSAN",
	"BUG: KCSAN",
	"UBSAN:",
	"WARNING: possible recursive locking",
	"WARNING: possible circular locking",
	"WARNING: ",			/* generic WARN_ON()/WARN() splat banner from __warn() in kernel/panic.c;
					 * matches both the pre-v6.19 format
					 *   "WARNING: CPU: %d PID: %d at %s:%d %pS"
					 * and the v6.19+ reword (upstream: 28ea295f941e):
					 *   "WARNING: %s:%d at %pS, CPU#%d: %s/%d"
					 * as well as all lockdep WARNING: variants */
	"WARNING: suspicious RCU",	/* lockdep-RCU usage warning */
	"WARNING: bad unlock",		/* lockdep bad-unlock-balance */
	"WARNING: held lock",		/* lockdep held-lock-freed */
	"Oops:",			/* arch oops banner */
	/* riscv/sh only — x86_64 uses the lowercase-k entry below */
	"Kernel BUG",			/* BUG()/BUG_ON() banner */
	"kernel BUG",			/* alternate-case BUG banner emitted by some arches */
	"BUG:",				/* "BUG: sleeping function ...", "BUG: workqueue lockup", "BUG: scheduling while atomic", "BUG: unable to handle ..." */
	/* CONFIG_PREEMPT_RCU=y on the fuzz-target => rcu_state.name is "rcu_preempt"; dead on the fuzz target */
	"INFO: rcu_sched self-detected stall",
	"INFO: rcu_preempt self-detected stall",
	"detected stalls on CPUs/tasks",	/* print_other_cpu_stall() dominant many-core path + expedited variant */
	"detected expedited stalls",		/* tree_exp.h expedited paths (both variants) */
	"rcu_tasks detected stalls on tasks",	/* tasks.h rcu_tasks path */
	"INFO: task ",			/* "INFO: task <name> blocked for more than ..." */
	"general protection fault",
	"Unable to handle kernel paging request",
};

/*
 * After a trigger line fires, copy this many subsequent records into
 * the output stream so the backtrace and supporting context get
 * captured.  Bounded so a misbehaving kernel logging a flood doesn't
 * drown out trinity's own progress output.  The window closes sooner
 * when the report ends: a short tail after its "end trace" record, the
 * "cut here" line of the next report, or KMSG_FOLLOW_SILENCE_S of quiet
 * in the kernel's own timestamps.
 */
#define KMSG_FOLLOW_MAX_RECORDS 200

/*
 * Largest single /dev/kmsg record we will read in one go.  The kernel
 * will return -EINVAL if the user buffer is smaller than the record,
 * so make this generously larger than CONSOLE_EXT_LOG_MAX (8192).
 */
#define KMSG_BUFSIZE 16384

/* Poll interval while idle.  Short enough that shutdown is responsive,
 * long enough that we don't burn CPU on an idle system. */
#define KMSG_POLL_TIMEOUT_MS 200

/* Active race stamps named beside one finding.  The in-flight cap can
 * admit more, and a killed child can leave active set until its slot
 * is cleaned, so the banner gets a bounded sample and a count of the
 * rest rather than a line a slot. */
#define KMSG_RACE_STAMPS_MAX 16

/*
 * Parent-side cache of the helper's pid.  Zero means no helper running
 * (either start hasn't run, fork failed, or reap_dead_kids already
 * picked it up via its waitpid(-1) drain).
 */
static pid_t kmsg_helper_pid;

/*
 * Helper-side stop flag.  Set by the SIGTERM handler; the poll loop
 * checks it on every iteration and exits when set.
 */
static volatile sig_atomic_t kmsg_stop_flag;

static bool line_matches_trigger(const char *body)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(kmsg_triggers); i++) {
		if (strstr(body, kmsg_triggers[i]) != NULL)
			return true;
	}
	return false;
}

/*
 * Coarse classification of a trigger-matched body.  Mirrors the
 * substrings in kmsg_triggers[] above; kept as a parallel ladder
 * rather than fused into the trigger table so this stays a pure
 * addition to the existing matcher.  More specific lockdep WARNs are
 * checked before the generic "WARNING:" arm so they don't get
 * swallowed by it.
 *
 * Returns KMSG_EVENT_UNKNOWN if a trigger matched but none of the
 * structured arms below recognise it — callers should still emit the
 * raw banner in that case.
 */
static enum kmsg_event_kind classify_kmsg_event(const char *body)
{
	if (strstr(body, "WARNING: possible recursive locking") != NULL)
		return KMSG_WARN_RECLOCK;
	if (strstr(body, "WARNING: possible circular locking") != NULL)
		return KMSG_WARN_CIRCULAR;
	if (strstr(body, "WARNING: suspicious RCU") != NULL)
		return KMSG_WARN_RCU_SUSPICIOUS;
	if (strstr(body, "WARNING: bad unlock") != NULL)
		return KMSG_WARN_BAD_UNLOCK;
	if (strstr(body, "WARNING: held lock") != NULL)
		return KMSG_WARN_HELD_LOCK_FREED;
	/* mm refcount/state corruption — checked before the generic WARNING:/BUG:
	 * arms so these specific strings are not swallowed by the broader buckets. */
	if (strstr(body, "Bad rss-counter state") != NULL ||
	    strstr(body, "Bad page state in process") != NULL ||
	    strstr(body, "Bad page map in process") != NULL ||
	    strstr(body, "Tried to split an unsplittable folio") != NULL)
		return KMSG_MM_CORRUPT;
	if (strstr(body, "WARNING:") != NULL)
		return KMSG_WARN;
	/* CONFIG_PREEMPT_RCU=y: rcu_state.name is "rcu_preempt" on this kernel; dead on the fleet */
	if (strstr(body, "INFO: rcu_sched self-detected stall") != NULL ||
	    strstr(body, "INFO: rcu_preempt self-detected stall") != NULL ||
	    strstr(body, "detected stalls on CPUs/tasks") != NULL ||
	    strstr(body, "detected expedited stalls") != NULL ||
	    strstr(body, "rcu_tasks detected stalls on tasks") != NULL)
		return KMSG_RCU;
	/* On x86_64 a page-fault Oops arrives as two records: the first is
	 * "BUG: unable to handle page fault for address: ..." (or the NULL
	 * dereference variant) from arch/x86/mm/fault.c page_fault_oops(),
	 * and the second is "Oops: ..." from dumpstack.c.  These two x86
	 * spellings must be caught here, above the generic BUG: arm, so that
	 * record-1 is bucketed as KMSG_OOPS before the Oops: follow record
	 * arrives.  Note: "Unable to handle kernel paging request" is the
	 * non-x86 spelling (alpha, csky, mips, s390, ...) and does not fire
	 * on x86_64. */
	if (strstr(body, "Oops:") != NULL ||
	    strstr(body, "general protection fault") != NULL ||
	    strstr(body, "Unable to handle kernel paging request") != NULL ||
	    strstr(body, "unable to handle page fault") != NULL ||
	    strstr(body, "kernel NULL pointer dereference") != NULL)
		return KMSG_OOPS;
	if (strstr(body, "BUG:") != NULL ||
	    strstr(body, "Kernel BUG") != NULL || /* riscv/sh only — x86_64 uses the lowercase entry below */
	    strstr(body, "kernel BUG") != NULL ||
	    strstr(body, "UBSAN:") != NULL ||
	    strstr(body, "refcount_t:") != NULL)
		return KMSG_BUG;
	if (strstr(body, "INFO: task ") != NULL)
		return KMSG_WARN;
	return KMSG_EVENT_UNKNOWN;
}

/*
 * /dev/kmsg record format is documented in the kernel's
 * Documentation/ABI/testing/dev-kmsg:
 *
 *   "<level>,<seqnum>,<timestamp_us>,<flag>[,...];<message>\n"
 *
 * Optional structured key=value lines may follow, each prefixed with a
 * single space.  We don't care about the structured data — return a
 * pointer to the start of the message body, or NULL if the record
 * doesn't have the expected ';' separator.  The returned pointer
 * aliases buf.
 */
static char *kmsg_record_body(char *buf)
{
	char *semi;

	semi = strchr(buf, ';');
	if (semi == NULL)
		return NULL;
	return semi + 1;
}

uint64_t kmsg_record_timestamp_us(const char *record)
{
	const char *p = record;
	unsigned long long ts;
	char *end;
	int i;

	for (i = 0; i < 2; i++) {
		p += strcspn(p, ",;");
		if (*p != ',')
			return 0;
		p++;
	}
	errno = 0;
	ts = strtoull(p, &end, 10);
	if (errno != 0 || end == p || (*end != ',' && *end != ';'))
		return 0;
	return ts;
}

/*
 * Trim the message body in place: cut at the first newline so any
 * trailing structured-data lines don't get printed, and drop any
 * trailing whitespace.
 */
static void trim_body(char *body)
{
	char *nl;
	size_t len;

	nl = strchr(body, '\n');
	if (nl != NULL)
		*nl = '\0';

	len = strlen(body);
	while (len > 0 && (body[len - 1] == ' ' || body[len - 1] == '\t' ||
			   body[len - 1] == '\r')) {
		body[--len] = '\0';
	}
}

/*
 * Hold @body as the next record of the run that a "cut here" line
 * started.  A run that outgrows the bound with no trigger is dropped:
 * whatever it led up to is not coming.
 */
static void kmsg_hold(struct kmsg_follow *st, const char *body)
{
	if (st->held == KMSG_HOLD_MAX_RECORDS) {
		st->held = 0;
		return;
	}
	snprintf(st->hold[st->held], sizeof(st->hold[st->held]), "%s", body);
	st->held++;
}

/*
 * Whether the dump an RCU stall calls for is due, that is, none was made
 * in the last KMSG_RCU_DUMP_INTERVAL_S; a due one is counted as made.
 */
static bool rcu_dump_due(struct kmsg_follow *st)
{
	struct timespec now;

	clock_gettime(CLOCK_MONOTONIC, &now);
	if (st->rcu_dumped_at != 0 &&
	    now.tv_sec - st->rcu_dumped_at < KMSG_RCU_DUMP_INTERVAL_S)
		return false;
	st->rcu_dumped_at = now.tv_sec;
	return true;
}

/*
 * Name the race grandchildren active when a finding's banner was read.
 * A repeat WARN makes no taint delta and a grandchild is in no child's
 * syscall ring, so without this the customer and seed are lost.  It is
 * a bracket, not attribution: the helper polls, the kernel printed
 * earlier, and a run can end between the active check and the render,
 * which the stamp's own active field then says.  children[] is mapped
 * before the helper forks; pids[] is not, so slots are named by index.
 */
static void kmsg_emit_race_stamps(pre_crash_emit_fn emit)
{
	unsigned int i, shown = 0, omitted = 0;

	if (children == NULL)
		return;
	for_each_child(i) {
		struct childdata *child =
			__atomic_load_n(&children[i], __ATOMIC_ACQUIRE);
		char stamp[192];

		if (child == NULL ||
		    __atomic_load_n(&child->race_grandchild.active,
				    __ATOMIC_ACQUIRE) != 1)
			continue;
		if (race_stamp_snprintf(stamp, sizeof(stamp), child) <= 0)
			continue;
		if (shown == KMSG_RACE_STAMPS_MAX) {
			omitted++;
			continue;
		}
		emit("KMSG: race stamp at banner: child %u%s\n", i, stamp);
		shown++;
	}
	if (omitted != 0)
		emit("KMSG: race stamps at banner: %u more omitted\n",
		     omitted);
}

void kmsg_follow_record(struct kmsg_follow *st, const char *body,
			uint64_t ts_us, pre_crash_emit_fn emit)
{
	bool match = line_matches_trigger(body);
	unsigned int i;

	/* A header with no timestamp is no evidence of a quiet spell. */
	if (ts_us == 0)
		ts_us = st->follow_last_us;

	/*
	 * A window holds one report: a "cut here" line is the start of
	 * another, a trigger once the report's end trace is behind it is
	 * one, and a report that has gone quiet for KMSG_FOLLOW_SILENCE_S
	 * is over, so what comes next is an event of its own rather than a
	 * tail to copy.  Without this a WARN or a KASAN report soon after,
	 * or hours after on a quiet host, was printed but not counted, and
	 * got no banner, race stamps or pre-crash dump.  The quiet is
	 * read off the records' own timestamps: the helper's reads are
	 * only as far apart as it was scheduled, and one starved mid-report
	 * would split it.
	 */
	if (st->follow_remaining > 0 &&
	    ((ts_us > st->follow_last_us &&
	      ts_us - st->follow_last_us >=
			KMSG_FOLLOW_SILENCE_S * 1000000ULL) ||
	     strstr(body, "[ cut here ]") != NULL ||
	     (st->follow_tail && match)))
		st->follow_remaining = 0;

	/*
	 * A record that fires a trigger while a follow window is already
	 * open is a continuation of the same kernel event -- e.g. the
	 * "Oops:" record dumpstack.c prints one record after the x86-64
	 * page-fault "BUG: unable to handle page fault" that opened this
	 * window.  Emit it for context, as any other record of the window,
	 * but do NOT re-count, re-dump, or re-arm: counting it double-counts
	 * one event (kmsg_warn_fires +2) and re-fires
	 * pre_crash_ring_dump_all.  The "end trace" record ends the
	 * report, and the window with it but for a short tail of what
	 * the kernel prints after it.
	 */
	if (st->follow_remaining > 0) {
		emit("KMSG: %s\n", body);
		st->follow_remaining--;
		st->follow_last_us = ts_us;
		if (!st->follow_tail && strstr(body, "---[ end trace") != NULL) {
			st->follow_tail = true;
			if (st->follow_remaining > KMSG_FOLLOW_TAIL_RECORDS)
				st->follow_remaining = KMSG_FOLLOW_TAIL_RECORDS;
		}
		return;
	}

	if (match) {
		enum kmsg_event_kind kind = KMSG_EVENT_UNKNOWN;

		/* The held records lead up to this trigger, so they decide
		 * the kind first: a WARN()'s message ("refcount_t: underflow;
		 * use-after-free.", "Tried to split an unsplittable folio")
		 * names the event better than the generic banner after it,
		 * and is no trigger itself. */
		for (i = 0; i < st->held && kind == KMSG_EVENT_UNKNOWN; i++)
			kind = classify_kmsg_event(st->hold[i]);
		if (kind == KMSG_EVENT_UNKNOWN)
			kind = classify_kmsg_event(body);

		/* Flat WARN-fires bump for the chaos-mode V2 cohort
		 * attribution at bandit window close.  Any classified
		 * event counts -- the bucketing into chaos-on vs
		 * chaos-off cohorts happens in bandit_record_pull where
		 * the per-window delta lands.  UNKNOWN means the
		 * trigger ladder matched but the structured classifier
		 * did not recognise it, so it is not a real signal --
		 * leave the counter alone in that case.  kcov_shm is a
		 * MAP_SHARED region; the atomic from the helper process
		 * lands in the same memory the parent and fuzz children
		 * read. */
		if (kind != KMSG_EVENT_UNKNOWN && kcov_shm != NULL)
			__atomic_fetch_add(&kcov_shm->kmsg.kmsg_warn_fires,
					   1UL, __ATOMIC_RELAXED);

		for (i = 0; i < st->held; i++)
			emit("KMSG: %s\n", st->hold[i]);
		st->held = 0;
		emit("KMSG: {event:%d, banner:\"%s\"}\n", (int)kind, body);
		/* dump pre-crash context for the event-detection
		 * postmortem.  Route through the helper's emitter so the
		 * per-slot dump lines land on its own tagged stream
		 * alongside the KMSG: banner above; outputerr would
		 * split-stream them to raw stderr with no "[kmsg] "
		 * prefix, defeating the helper's single-stream
		 * self-identifying output.
		 *
		 * An RCU stall that persists is reported again every minute
		 * or so, and a dump per report would flood the log with
		 * rings much like the last: dump the first report of it and
		 * ration the repeats. */
		if (kind != KMSG_EVENT_UNKNOWN &&
		    (kind != KMSG_RCU || rcu_dump_due(st))) {
			/* Before the rings: the stamps are the part
			 * that goes stale while they print. */
			kmsg_emit_race_stamps(emit);
			pre_crash_ring_dump_all(emit);
		}
		st->follow_remaining = KMSG_FOLLOW_MAX_RECORDS;
		st->follow_tail = false;
		st->follow_last_us = ts_us;
		return;
	}

	/* No window open: a "cut here" line starts a new run of held
	 * records, replacing one that never met its trigger. */
	if (strstr(body, "[ cut here ]") != NULL)
		st->held = 0;
	else if (st->held == 0)
		return;
	kmsg_hold(st, body);
}

/*
 * Helper-side output: emit a "[kmsg] " prefixed line on the same
 * stdout/stderr fd the parent uses.  output() would dispatch via
 * find_childno() which returns CHILD_NOT_FOUND for the helper (it is
 * not in pids[]) and emit a misleading "[child-1:<pid>] " prefix; this
 * wrapper keeps the helper's lines self-identifying.  Helper has its
 * own glibc FILE* state since it is a separate process, so no shared
 * stdio lock with the parent.
 */
static void kmsg_emit(const char *fmt, ...)
{
	char buf[2048];
	va_list args;
	int n;

	va_start(args, fmt);
	n = vsnprintf(buf, sizeof(buf), fmt, args);
	va_end(args);
	if (n < 0)
		return;
	fprintf(should_route_to_stdout() ? stdout : stderr, "[kmsg] %s", buf);
}

static void kmsg_sigterm_handler(int sig)
{
	(void)sig;
	kmsg_stop_flag = 1;
}

/*
 * Helper-process entry point.  Never returns; every exit goes through
 * _exit() so atexit handlers registered in the parent
 * (self_cgroup_cleanup, etc.) do not run a second time from here.
 */
static void __attribute__((noreturn)) kmsg_helper_main(void)
{
	static struct kmsg_follow follow;
	int fd;
	char buf[KMSG_BUFSIZE];
	struct pollfd pfd;
	unsigned int read_errors = 0;
	struct sigaction sa;
	const char taskname[13] = "trinity-kmsg";

	/*
	 * Drop the inherited stats-log fd before anything else.
	 * stats_log_open() opens it with fopen(path, "ae"), but O_CLOEXEC
	 * only acts on an exec, and this helper is forked without one, so
	 * the fd sits in our table too -- the fuzz-child path drops the
	 * same fd in stats_log_drop_in_child() to preserve the
	 * parent-only-writer invariant.  Without this the helper would silently hold a second
	 * fd-table reference to the operator's stats.log for the whole run.
	 */
	stats_log_drop_in_child();
	stats_timeseries_drop_in_child();

	/*
	 * Install the SIGTERM handler before anything else: the parent's
	 * stop signal could in principle land on us between fork and the
	 * first instruction of the helper, and the inherited disposition
	 * is whatever main had at the time of the fork (default = kill).
	 * No SA_RESTART so poll() returns EINTR and the loop re-checks
	 * kmsg_stop_flag promptly.
	 */
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = 0;
	sa.sa_handler = kmsg_sigterm_handler;
	(void)sigaction(SIGTERM, &sa, NULL);

	/* Parent handles ctrl-c; helper just exits with the parent. */
	(void)signal(SIGINT, SIG_IGN);
	/* No children to reap. */
	(void)signal(SIGCHLD, SIG_DFL);

	/*
	 * If the parent dies unexpectedly, get SIGTERM'd so we don't end
	 * up reparented burning CPU reading /dev/kmsg forever.  Race: the
	 * parent might already be gone between fork() return and this
	 * prctl; detect that by asking whether our parent is still
	 * mainpid.  Not "is it pid 1": a trinity that is its container's
	 * init would never start the monitor, and a helper reparented to
	 * a subreaper would run on.
	 */
	(void)prctl(PR_SET_PDEATHSIG, SIGTERM);
	if (getppid() != mainpid)
		_exit(0);

	(void)prctl(PR_SET_NAME, (unsigned long)taskname);

	fd = open("/dev/kmsg", O_RDONLY | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0) {
		kmsg_emit("kmsg-monitor: open(/dev/kmsg) failed: %s\n",
			strerror(errno));
		_exit(0);
	}

	/*
	 * Skip everything that was already in the ringbuffer before we
	 * started; we only want reports the fuzzer is provoking.  If
	 * SEEK_END isn't supported (very old kernels) we'll harmlessly
	 * see boot-time messages too — log it and continue.
	 */
	if (lseek(fd, 0, SEEK_END) == (off_t)-1) {
		kmsg_emit("kmsg-monitor: lseek(SEEK_END) failed: %s\n",
			strerror(errno));
	}

	pfd.fd = fd;
	pfd.events = POLLIN;

	while (!kmsg_stop_flag) {
		ssize_t n;
		char *body;
		int rc;

		rc = poll(&pfd, 1, KMSG_POLL_TIMEOUT_MS);
		if (rc < 0) {
			if (errno == EINTR)
				continue;
			kmsg_emit("kmsg-monitor: poll failed: %s\n",
				strerror(errno));
			break;
		}
		if (rc == 0)
			continue;

		n = read(fd, buf, sizeof(buf) - 1);
		if (n < 0) {
			if (errno == EAGAIN || errno == EINTR)
				continue;
			if (errno == EPIPE) {
				/*
				 * Ringbuffer wrapped past us: records were
				 * overwritten before we read them.
				 * devkmsg_read() has already moved us to the
				 * oldest record that survives, so the next
				 * read takes it.  A seek to the end would
				 * throw away what is still in the ring, in
				 * the very flood that outran us.
				 */
				kmsg_emit("kmsg-monitor: records lost, the ring wrapped past the reader\n");
				continue;
			}
			/*
			 * Unexpected errno.  Do NOT bail: a single transient
			 * read error would otherwise silently end live
			 * kernel-log capture for the rest of the run, which
			 * is exactly the diagnostic stream we need when the
			 * kernel goes sideways.  Resync past whatever we
			 * tripped over (a seek to the end: unlike an EPIPE,
			 * nothing says where the reader stands) and keep
			 * polling.  Rate-limit the warning at 1, 2, 4, 8, ...
			 * consecutive failures so a persistent error (lost
			 * CAP_SYSLOG, /dev/kmsg pulled, etc.) does not flood
			 * the output.  The counter resets on the next
			 * successful read below.
			 */
			read_errors++;
			if ((read_errors & (read_errors - 1)) == 0) {
				kmsg_emit("kmsg-monitor: read failed: %s (count=%u)\n",
					strerror(errno), read_errors);
			}
			(void)lseek(fd, 0, SEEK_END);
			continue;
		}
		read_errors = 0;
		if (n == 0)
			continue;

		buf[n] = '\0';

		body = kmsg_record_body(buf);
		if (body == NULL)
			continue;

		trim_body(body);
		if (*body == '\0')
			continue;

		kmsg_follow_record(&follow, body, kmsg_record_timestamp_us(buf),
				   kmsg_emit);
	}

	close(fd);
	_exit(0);
}

/*
 * The monitor is a forked helper process, not a pthread.  A parent-side
 * thread would make every fuzz-child fork() clone a multi-threaded process,
 * and a child forked while the monitor held glibc's stdio FILE lock could
 * inherit it held but ownerless and deadlock on its first fprintf.  A
 * separate process keeps the parent single-threaded at fork time and gives
 * the monitor its own stdio state.  Started once during early init, before
 * the fuzz-child fork storm.
 */
void kmsg_monitor_start(void)
{
	pid_t pid;

	pid = fork();
	if (pid < 0) {
		output(0, "kmsg-monitor: fork failed: %s\n", strerror(errno));
		return;
	}
	if (pid == 0)
		kmsg_helper_main();		/* noreturn */

	kmsg_helper_pid = pid;
	output(1, "kmsg-monitor: helper process pid %d started\n", (int)pid);
}

void kmsg_monitor_stop(void)
{
	pid_t pid = kmsg_helper_pid;

	if (pid == 0)
		return;

	/* Clear up front so a second call (or a reap_dead_kids untracked
	 * reap landing concurrently) doesn't double-signal. */
	kmsg_helper_pid = 0;

	if (kill(pid, SIGTERM) != 0 && errno != ESRCH) {
		output(0, "kmsg-monitor: kill(%d, SIGTERM) failed: %s\n",
			(int)pid, strerror(errno));
	}

	(void)waitpid_eintr(pid, NULL, 0);

	/*
	 * ECHILD just means reap_dead_kids' waitpid(-1) drain already
	 * picked the helper up; kmsg_monitor_note_reaped() would have
	 * cleared kmsg_helper_pid above, in which case we never got
	 * here.  Either way the helper is gone; no diagnostic needed.
	 */
}

void kmsg_monitor_note_reaped(pid_t pid, int status)
{
	if (pid <= 0 || pid != kmsg_helper_pid)
		return;

	kmsg_helper_pid = 0;
	output(0, "kmsg-monitor: helper process pid %d exited unexpectedly (status 0x%x)\n",
		(int)pid, status);
}
