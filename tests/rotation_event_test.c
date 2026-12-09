/*
 * Self-check for how the rotation-events sink stops (stats/rotation_event.c).
 * The parent opens one O_APPEND file and every child keeps the descriptor,
 * so a writer that finds the sink unusable has to stop every writer, not
 * just itself, and the shutdown has to end the stream on a truncation marker
 * rather than the terminal record of a clean run.  The writers here are
 * forked tasks, as production's are, around a shm_s mapped shared for the
 * purpose.
 */

#include <fcntl.h>
#include <glob.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "debug.h"		/* BUG */
#include "params.h"		/* show_stats */
#include "pids.h"		/* cached_pid */
#include "rotation_event.h"
#include "shm.h"
#include "stats.h"		/* STATS_JSONL_MAX_BYTES */
#include "strategy.h"		/* enum strategy_selection_reason */
#include "utils.h"		/* waitpid_eintr */

/* strategy/strategy.c is not linked. */
const char *strategy_selection_reason_name(enum strategy_selection_reason r)
{
	(void)r;
	return "reason";
}

static const struct rotation_event ev = {
	.t_close_mono_ns = 2,
	.start_mono_ns = 1,
	.op_count_end = 1000,
	.syscalls_in_window = 1000,
	.pim_mode = -1,
};

static char sink_path[PATH_MAX];

/* Open the sink, in the launch CWD as production does, and return the
 * descriptor the parent keeps. */
static int open_sink(void)
{
	glob_t found;
	int sink;

	/* Each check starts with a sink that takes records. */
	shm->rotation_event_stop = ROTATION_EVENT_RUNNING;
	show_stats = true;
	stats_rotation_event_open();
	show_stats = false;
	sink = stats_rotation_event_fd();
	if (sink < 0)
		BUG("rotation event: the sink did not open");
	if (glob("rotation-events-*.jsonl", 0, NULL, &found) != 0 ||
	    found.gl_pathc != 1)
		BUG("rotation event: expected exactly one sink file");
	snprintf(sink_path, sizeof(sink_path), "%s", found.gl_pathv[0]);
	globfree(&found);
	return sink;
}

/* Up to @len bytes of the sink file from @off, NUL-terminated. */
static void read_sink(off_t off, char *buf, size_t len)
{
	ssize_t n;
	int fd = open(sink_path, O_RDONLY);

	if (fd < 0)
		BUG("rotation event: cannot read the sink file back");
	n = pread(fd, buf, len - 1, off);
	if (n < 0)
		BUG("rotation event: cannot read the sink file back");
	buf[n] = '\0';
	close(fd);
}

static off_t sink_size(void)
{
	struct stat st;

	if (stat(sink_path, &st) != 0)
		BUG("rotation event: cannot stat the sink file");
	return st.st_size;
}

/* Emit one event from a forked task, as the child that wins a rotation
 * does, and wait for it.  With @fsize_limit set the task may not grow a
 * file past it, so a write that would is cut short or refused with EFBIG,
 * the marker a failed write leaves behind with it. */
static void emit_in_child(off_t fsize_limit)
{
	pid_t pid = fork();
	int status;

	if (pid < 0)
		BUG("rotation event: fork failed");
	if (pid == 0) {
		struct rlimit lim;

		/* The complaint of a writer that stops is not the test's. */
		if (freopen("/dev/null", "w", stderr) == NULL)
			_exit(1);
		if (fsize_limit > 0) {
			signal(SIGXFSZ, SIG_IGN);
			if (getrlimit(RLIMIT_FSIZE, &lim) != 0)
				_exit(1);
			lim.rlim_cur = (rlim_t)fsize_limit;
			if (setrlimit(RLIMIT_FSIZE, &lim) != 0)
				_exit(1);
		}
		stats_rotation_event_emit(&ev);
		_exit(0);
	}
	if (waitpid_eintr(pid, &status, 0) != pid || !WIFEXITED(status) ||
	    WEXITSTATUS(status) != 0)
		BUG("rotation event: the writer task did not finish");
}

/* A stream that ran clean ends on the terminal record. */
static void check_clean_end(void)
{
	char all[1024];
	char *nl;

	open_sink();
	emit_in_child(0);
	stats_rotation_event_close();

	read_sink(0, all, sizeof(all));
	nl = strchr(all, '\n');
	if (nl == NULL || strcmp(nl + 1, "{\"type\":\"terminal\"}\n") != 0) {
		fprintf(stderr, "\n    the stream reads:\n%s\n", all);
		BUG("rotation event: a clean stream does not end on the terminal record");
	}
	if (strncmp(all, "{\"t_close_mono_ns\":2,", 21) != 0)
		BUG("rotation event: the window record did not land");
	if (unlink(sink_path) != 0)
		BUG("rotation event: cannot remove the sink file");
}

/* A sink at its size cap takes no more records from any writer, and the
 * shutdown ends it on a marker that says why. */
static void check_size_cap(void)
{
	static const char marker[] =
		"\n{\"truncated\":true,\"reason\":\"size_cap\"}\n";
	char tail[sizeof(marker)];
	int sink;

	sink = open_sink();
	emit_in_child(0);
	/* A hole stands in for the records that filled the file. */
	if (ftruncate(sink, STATS_JSONL_MAX_BYTES) != 0) {
		fprintf(stderr, "rotation event: cannot make a file of the "
			"cap's size, the cap is not checked\n");
		stats_rotation_event_close();
		unlink(sink_path);
		return;
	}

	/* Two writers find the cap one after the other: neither adds a
	 * byte, and the second does not find the file any bigger. */
	emit_in_child(0);
	if (sink_size() != (off_t)STATS_JSONL_MAX_BYTES)
		BUG("rotation event: a record went into a sink at its cap");
	emit_in_child(0);
	if (sink_size() != (off_t)STATS_JSONL_MAX_BYTES)
		BUG("rotation event: a second writer wrote into a sink at its cap");

	stats_rotation_event_close();
	if (sink_size() != (off_t)(STATS_JSONL_MAX_BYTES + strlen(marker)))
		BUG("rotation event: the capped stream did not end on one marker");
	read_sink((off_t)STATS_JSONL_MAX_BYTES, tail, sizeof(tail));
	if (strcmp(tail, marker) != 0) {
		fprintf(stderr, "\n    the stream ends:\n%s\n", tail);
		BUG("rotation event: the capped stream does not end on the size_cap marker");
	}
	if (unlink(sink_path) != 0)
		BUG("rotation event: cannot remove the sink file");
}

/* A write that fails stops the sink for the writers after it, and the
 * shutdown says the stream is cut short although the marker the failed
 * writer tried to leave could not be written either. */
static void check_write_error(void)
{
	static const char marker[] =
		"{\"truncated\":true,\"reason\":\"write_error\"}\n";
	char all[1024];
	off_t whole;
	char *cut;

	open_sink();
	emit_in_child(0);
	whole = sink_size();

	/* A writer that may add ten bytes: the record goes in cut short,
	 * and the marker after it is refused. */
	emit_in_child(whole + 10);
	if (sink_size() != whole + 10)
		BUG("rotation event: the failing writer did not leave a cut record");

	/* A sibling with no such limit has nothing to stop it but the sink. */
	emit_in_child(0);
	if (sink_size() != whole + 10)
		BUG("rotation event: a writer went on after another's write failed");

	stats_rotation_event_close();
	read_sink(0, all, sizeof(all));
	cut = strchr(all, '\n');
	/* The cut record, then the marker on a line of its own. */
	if (cut == NULL || strncmp(cut + 1, "{\"t_close_", 10) != 0 ||
	    cut[11] != '\n' || strcmp(cut + 12, marker) != 0) {
		fprintf(stderr, "\n    the stream reads:\n%s\n", all);
		BUG("rotation event: a stream cut short does not end on the write_error marker");
	}
	if (unlink(sink_path) != 0)
		BUG("rotation event: cannot remove the sink file");
}

void rotation_event_self_check(void);
void rotation_event_self_check(void)
{
	char dir[] = "/tmp/trinity-rotation-event-test.XXXXXX";
	struct shm_s *private_shm = shm;
	char cwd[PATH_MAX];

	if (getcwd(cwd, sizeof(cwd)) == NULL)
		BUG("rotation event: getcwd failed");
	if (mkdtemp(dir) == NULL)
		BUG("rotation event: mkdtemp failed");
	/* The sink lands in the launch CWD; keep it out of the tree. */
	if (chdir(dir) != 0)
		BUG("rotation event: cannot enter the scratch directory");
	cached_pid = getpid();

	/* The writers are tasks of their own: what they latch has to reach
	 * the parent, as it does through production's shm. */
	shm = mmap(NULL, sizeof(*shm), PROT_READ | PROT_WRITE,
		   MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (shm == MAP_FAILED)
		BUG("rotation event: cannot map a shared shm");

	check_clean_end();
	check_size_cap();
	check_write_error();

	munmap(shm, sizeof(*shm));
	shm = private_shm;
	if (chdir(cwd) != 0 || rmdir(dir) != 0)
		BUG("rotation event: cleanup failed");
}
