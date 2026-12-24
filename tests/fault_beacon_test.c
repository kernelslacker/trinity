/*
 * Self-check for the parent's side of a fault beacon (health/fault-beacon.c).
 * dump_child_fault_beacon() counts a beacon once however often it is
 * surfaced, classify_child_buglog() sorts the bug log its handler left under
 * the tmp dir into complete, partial, unreadable or missing, and
 * beacon_loss_report() prints the counts.  Anyone may write to the tmp dir,
 * under a name anyone can work out from a pid, so a FIFO planted at the name
 * must not stall the parent and a symlink must not be followed.  The counters
 * are the file's own, so each case runs in a forked child that starts them at
 * zero, with an alarm to end a classification that waits.
 */

#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "child.h"		/* struct childdata */
#include "debug.h"		/* BUG, beacon_loss_report */
#include "fake_parent.h"	/* fake_childdata_calloc, fake_output_log, fake_parent_reset */
#include "tmpdir.h"		/* change_tmp_dir, trinity_tmpdir_abs */
#include "utils.h"		/* waitpid_eintr */

/* The real calls of health/fault-beacon.c: the wrapped names are the
 * stand-ins every other test gets. */
void __real_dump_child_fault_beacon(struct childdata *child,
				    unsigned int childno);
void __real_classify_child_buglog(struct childdata *child, pid_t pid);
void __real_beacon_loss_count_skipped_timed_out(void);

/* A pid no child of the test has: the log is looked for under the pid
 * classify_child_buglog() is given, not the one in the child's slot. */
#define BEACON_PID	4242

/* The fields of the FAULT-CAPTURE line. */
struct counts {
	unsigned int beacons, complete, partial, unreadable, no_log,
		     skipped_timed_out, pending_lost;
};

/* What is at the log's name. */
enum plant {
	PLANT_NONE,
	PLANT_COMPLETE,
	PLANT_COMPLETE_SHORT,	/* a sentinel and nothing else: under the 64 bytes read */
	PLANT_PARTIAL,
	PLANT_PARTIAL_LATER,	/* a complete report, then more of one that is not */
	PLANT_EMPTY,
	PLANT_FIFO,
	PLANT_SYMLINK,		/* to a complete log */
};

/* What the parent does with the beacon. */
enum flow {
	FLOW_CLASSIFY,		/* surfaces it, then classifies the log */
	FLOW_SURFACED_TWICE,	/* the per-tick poll and the reap both surface it */
	FLOW_UNSTAMPED,		/* a child with no beacon is classified as well */
	FLOW_NEVER_SURFACED,	/* a beacon classified that was never surfaced */
	FLOW_SKIPPED,		/* the timed-out reap arm skips the classification */
	FLOW_UNCLASSIFIED,	/* surfaced, and its child lost before the reap */
};

struct scenario {
	const char *what;
	enum plant plant;
	enum flow flow;
	struct counts want;
};

static const struct scenario scenarios[] = {
	{ "no log", PLANT_NONE, FLOW_CLASSIFY,
	  { .beacons = 1, .no_log = 1 } },
	{ "a complete log", PLANT_COMPLETE, FLOW_CLASSIFY,
	  { .beacons = 1, .complete = 1 } },
	{ "a complete log shorter than the tail read", PLANT_COMPLETE_SHORT,
	  FLOW_CLASSIFY, { .beacons = 1, .complete = 1 } },
	{ "a log with no sentinel", PLANT_PARTIAL, FLOW_CLASSIFY,
	  { .beacons = 1, .partial = 1 } },
	{ "a sentinel too far back to be in the tail", PLANT_PARTIAL_LATER,
	  FLOW_CLASSIFY, { .beacons = 1, .partial = 1 } },
	{ "an empty log", PLANT_EMPTY, FLOW_CLASSIFY,
	  { .beacons = 1, .unreadable = 1 } },
	{ "a FIFO", PLANT_FIFO, FLOW_CLASSIFY,
	  { .beacons = 1, .unreadable = 1 } },
	{ "a symlink", PLANT_SYMLINK, FLOW_CLASSIFY,
	  { .beacons = 1, .unreadable = 1 } },
	{ "a beacon surfaced twice", PLANT_COMPLETE, FLOW_SURFACED_TWICE,
	  { .beacons = 1, .complete = 1 } },
	{ "a child that stamped no beacon", PLANT_COMPLETE, FLOW_UNSTAMPED,
	  { .beacons = 1, .pending_lost = 1 } },
	{ "a beacon classified without being surfaced", PLANT_COMPLETE,
	  FLOW_NEVER_SURFACED, { .beacons = 1, .complete = 2 } },
	{ "a classification skipped", PLANT_COMPLETE, FLOW_SKIPPED,
	  { .beacons = 1, .skipped_timed_out = 1 } },
	{ "a beacon never classified", PLANT_COMPLETE, FLOW_UNCLASSIFIED,
	  { .beacons = 1, .pending_lost = 1 } },
};

/* A report as long as the 64 bytes classify_child_buglog() reads from the
 * end of a log, so the sentinel is in what it reads only when nothing
 * follows it. */
static const char report[] =
	"FAULT! a handler's report, longer than the tail the parent reads\n";
static const char sentinel[] = "BUGLOG-COMPLETE\n";
_Static_assert(sizeof(report) - 1 >= 64, "the report must fill the tail read");

/* What a case's child says went wrong, for the parent to print. */
static char *why;

static int fail(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

static int fail(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(why, 512, fmt, ap);
	va_end(ap);
	return 1;
}

/* The log of BEACON_PID in the tmp dir, or @name beside it. */
static void path_of(char *path, size_t size, const char *name)
{
	if (name != NULL)
		snprintf(path, size, "%s/%s", trinity_tmpdir_abs(), name);
	else
		snprintf(path, size, "%s/trinity-bug-%d.log",
			 trinity_tmpdir_abs(), BEACON_PID);
}

/* A regular file at @path holding @text in turn. */
static int plant_file(const char *path, const char *a, const char *b,
		      const char *c)
{
	const char *text[] = { a, b, c };
	unsigned int i;
	int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0644);

	if (fd < 0)
		return fail("cannot plant %s", path);
	for (i = 0; i < 3; i++) {
		if (text[i] != NULL &&
		    write(fd, text[i], strlen(text[i])) != (ssize_t)strlen(text[i])) {
			close(fd);
			return fail("cannot fill %s", path);
		}
	}
	close(fd);
	return 0;
}

static int plant(enum plant plant)
{
	char log[PATH_MAX], victim[PATH_MAX];

	path_of(log, sizeof(log), NULL);
	path_of(victim, sizeof(victim), "victim");

	switch (plant) {
	case PLANT_NONE:
		return 0;
	case PLANT_COMPLETE:
		return plant_file(log, report, sentinel, NULL);
	case PLANT_COMPLETE_SHORT:
		return plant_file(log, sentinel, NULL, NULL);
	case PLANT_PARTIAL:
		return plant_file(log, report, NULL, NULL);
	case PLANT_PARTIAL_LATER:
		return plant_file(log, report, sentinel, report);
	case PLANT_EMPTY:
		return plant_file(log, NULL, NULL, NULL);
	case PLANT_FIFO:
		if (mkfifo(log, 0600) != 0)
			return fail("cannot plant a FIFO");
		return 0;
	case PLANT_SYMLINK:
		if (plant_file(victim, report, sentinel, NULL) != 0)
			return 1;
		if (symlink(victim, log) != 0)
			return fail("cannot plant a symlink");
		return 0;
	}
	return fail("no such plant");
}

/* A child of the fleet in slot 0, with a beacon stamped when @stamped. */
static struct childdata *beacon_child(bool stamped)
{
	struct childdata *child = fake_childdata_calloc();

	if (child == NULL)
		return NULL;
	if (stamped) {
		child->fault_beacon.signo = SIGSEGV;
		__atomic_store_n(&child->fault_beacon.written, 1U,
				 __ATOMIC_RELEASE);
	}
	return child;
}

/* The FAULT-CAPTURE line beacon_loss_report() printed, in @got. */
static int read_report(struct counts *got)
{
	const char *line;

	fake_output_log[0] = '\0';
	beacon_loss_report();
	line = strstr(fake_output_log, "FAULT-CAPTURE: ");
	if (line == NULL)
		return fail("no FAULT-CAPTURE line was printed");
	if (sscanf(line, "FAULT-CAPTURE: beacons=%u complete=%u partial=%u "
		   "unreadable=%u no_log=%u skipped_timed_out=%u "
		   "pending/lost=%u", &got->beacons, &got->complete,
		   &got->partial, &got->unreadable, &got->no_log,
		   &got->skipped_timed_out, &got->pending_lost) != 7)
		return fail("cannot read the FAULT-CAPTURE line");
	return 0;
}

/*
 * The child's side of a case, in the scratch dir @dir with a tmp/ in it:
 * plant what the case calls for at the log's name, take the beacon through
 * its flow, and compare the report with what the case wants.  Returns 0
 * when they agree.
 */
static int case_child(const struct scenario *sc, const char *dir)
{
	struct childdata *beacon = beacon_child(true);
	struct childdata *other;
	struct counts got;
	int nul;

	signal(SIGALRM, SIG_DFL);
	alarm(5);

	/* The surfaced beacons are printed on stderr. */
	nul = open("/dev/null", O_WRONLY);
	if (nul >= 0)
		dup2(nul, STDERR_FILENO);

	if (beacon == NULL)
		return fail("cannot make a child");
	if (chdir(dir) != 0)
		return fail("cannot enter the scratch directory");
	change_tmp_dir();
	if (plant(sc->plant) != 0)
		return 1;

	switch (sc->flow) {
	case FLOW_CLASSIFY:
		__real_dump_child_fault_beacon(beacon, 0);
		__real_classify_child_buglog(beacon, BEACON_PID);
		break;
	case FLOW_SURFACED_TWICE:
		__real_dump_child_fault_beacon(beacon, 0);
		__real_dump_child_fault_beacon(beacon, 0);
		__real_classify_child_buglog(beacon, BEACON_PID);
		break;
	case FLOW_UNSTAMPED:
		other = beacon_child(false);
		if (other == NULL)
			return fail("cannot make a child");
		__real_dump_child_fault_beacon(beacon, 0);
		__real_dump_child_fault_beacon(other, 1);
		__real_classify_child_buglog(other, BEACON_PID);
		break;
	case FLOW_NEVER_SURFACED:
		other = beacon_child(true);
		if (other == NULL)
			return fail("cannot make a child");
		__real_dump_child_fault_beacon(beacon, 0);
		__real_classify_child_buglog(beacon, BEACON_PID);
		__real_classify_child_buglog(other, BEACON_PID);
		break;
	case FLOW_SKIPPED:
		__real_dump_child_fault_beacon(beacon, 0);
		__real_beacon_loss_count_skipped_timed_out();
		break;
	case FLOW_UNCLASSIFIED:
		__real_dump_child_fault_beacon(beacon, 0);
		break;
	}

	if (read_report(&got) != 0)
		return 1;
	if (memcmp(&got, &sc->want, sizeof(got)) != 0)
		return fail("%s: beacons=%u complete=%u partial=%u unreadable=%u "
			    "no_log=%u skipped_timed_out=%u pending/lost=%u",
			    sc->what, got.beacons, got.complete, got.partial,
			    got.unreadable, got.no_log, got.skipped_timed_out,
			    got.pending_lost);
	return 0;
}

static void run_case(const struct scenario *sc, const char *dir)
{
	int status;
	pid_t pid;

	why[0] = '\0';
	pid = fork();
	if (pid < 0)
		BUG("fault beacon: fork failed");
	if (pid == 0)
		_exit(case_child(sc, dir));
	if (waitpid_eintr(pid, &status, 0) != pid)
		BUG("fault beacon: cannot reap a case's child");
	if (WIFSIGNALED(status) && WTERMSIG(status) == SIGALRM) {
		fprintf(stderr, "\n    %s\n", sc->what);
		BUG("fault beacon: the classification of a planted bug-log name waited");
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "\n    %s\n", why);
		BUG("fault beacon: the beacon was not accounted as it should be");
	}
}

void fault_beacon_self_check(void);
void fault_beacon_self_check(void)
{
	char dir[] = "/tmp/trinity-beacon-test.XXXXXX";
	char tmp[PATH_MAX], path[PATH_MAX];
	unsigned int i;

	fake_parent_reset();
	why = mmap(NULL, 512, PROT_READ | PROT_WRITE,
		   MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (why == MAP_FAILED)
		BUG("fault beacon: cannot map the case's message");
	if (mkdtemp(dir) == NULL)
		BUG("fault beacon: mkdtemp failed");
	snprintf(tmp, sizeof(tmp), "%s/tmp", dir);
	if (mkdir(tmp, 0700) != 0)
		BUG("fault beacon: cannot make the scratch tmp dir");

	for (i = 0; i < sizeof(scenarios) / sizeof(scenarios[0]); i++) {
		run_case(&scenarios[i], dir);

		/* What the case planted: the log, and the file its symlink
		 * names. */
		snprintf(path, sizeof(path), "%s/tmp/trinity-bug-%d.log", dir,
			 BEACON_PID);
		unlink(path);
		snprintf(path, sizeof(path), "%s/tmp/victim", dir);
		unlink(path);
	}

	if (rmdir(tmp) != 0 || rmdir(dir) != 0)
		BUG("fault beacon: cleanup failed");
	munmap(why, 512);
}
