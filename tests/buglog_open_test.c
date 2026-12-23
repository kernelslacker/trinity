/*
 * Self-check for open_buglog_and_drain_stderr() (health/signals-precrash.c).
 * A fault handler makes the per-pid bug log under the tmp dir, which anyone
 * may write, under a name anyone can work out from a pid, so a name that
 * something was planted at must neither stall the dying child nor divert
 * its report: an open of a FIFO with no reader does not wait, a FIFO
 * somebody does read is no log, a symlink is not followed, and a regular
 * file that is there already is appended to.  The handler dups the log onto
 * stderr, so each case runs in a forked child, with an alarm to end an open
 * that waits.
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "debug.h"		/* BUG */
#include "signals.h"		/* init_stderr_memfd */
#include "tmpdir.h"		/* change_tmp_dir, trinity_tmpdir_abs */
#include "utils.h"		/* waitpid_eintr */

/* The real handler call of signals-precrash.c: the wrapped name is the
 * no-op every other test gets. */
int __real_open_buglog_and_drain_stderr(int sig);

enum plant {
	PLANT_NONE,		/* nothing: the log is made */
	PLANT_REGULAR,		/* a regular file with an earlier report in it */
	PLANT_FIFO,		/* a FIFO nobody reads */
	PLANT_FIFO_READ,	/* a FIFO somebody reads */
	PLANT_SYMLINK,		/* a link to a file of someone else's */
};

static const char pre_crash[] = "pre-crash text\n";
static const char earlier[] = "an earlier report\n";

/* What a case's child says went wrong, for the parent to print. */
static char *why;

static int fail(const char *what)
{
	snprintf(why, 256, "%s", what);
	return 1;
}

/* The log under @path as one string, "" when it cannot be read. */
static void read_log(const char *path, char *buf, size_t size)
{
	ssize_t n;
	int fd = open(path, O_RDONLY);

	buf[0] = '\0';
	if (fd < 0)
		return;
	n = read(fd, buf, size - 1);
	close(fd);
	if (n > 0)
		buf[n] = '\0';
}

/*
 * The child's side of a case, in the scratch dir @dir with a tmp/ in it:
 * make the memfd and the bug-log name as a child's init does, write what
 * a child writes to stderr before it faults, plant @plant at the name,
 * and run the handler's open.  Returns 0 when the open did what the plant
 * calls for.
 */
static int case_child(enum plant plant, const char *dir)
{
	char log[PATH_MAX], victim[PATH_MAX], text[256];
	struct stat st;
	int reader = -1;
	int err, fd;

	signal(SIGALRM, SIG_DFL);
	alarm(5);

	if (chdir(dir) != 0)
		return fail("cannot enter the scratch directory");
	change_tmp_dir();
	init_stderr_memfd();
	if (write(STDERR_FILENO, pre_crash, sizeof(pre_crash) - 1) !=
	    (ssize_t)(sizeof(pre_crash) - 1))
		return fail("cannot write the pre-crash text");

	snprintf(log, sizeof(log), "%s/trinity-bug-%d.log",
		 trinity_tmpdir_abs(), (int) getpid());
	snprintf(victim, sizeof(victim), "%s/victim", dir);

	switch (plant) {
	case PLANT_NONE:
		break;
	case PLANT_REGULAR:
		fd = open(log, O_WRONLY | O_CREAT | O_EXCL, 0644);
		if (fd < 0 || write(fd, earlier, sizeof(earlier) - 1) !=
			      (ssize_t)(sizeof(earlier) - 1))
			return fail("cannot plant a log");
		close(fd);
		break;
	case PLANT_FIFO:
	case PLANT_FIFO_READ:
		if (mkfifo(log, 0600) != 0)
			return fail("cannot plant a FIFO");
		if (plant == PLANT_FIFO_READ) {
			reader = open(log, O_RDONLY | O_NONBLOCK);
			if (reader < 0)
				return fail("cannot read the planted FIFO");
		}
		break;
	case PLANT_SYMLINK:
		fd = open(victim, O_WRONLY | O_CREAT | O_EXCL, 0644);
		if (fd < 0)
			return fail("cannot make the file to link to");
		close(fd);
		if (symlink(victim, log) != 0)
			return fail("cannot plant a symlink");
		break;
	}

	err = __real_open_buglog_and_drain_stderr(SIGSEGV);

	switch (plant) {
	case PLANT_NONE:
	case PLANT_REGULAR:
		if (err != 0)
			return fail("the handler could not make its log");
		read_log(log, text, sizeof(text));
		if (plant == PLANT_NONE) {
			if (strcmp(text, pre_crash) != 0)
				return fail("the log is not the pre-crash text");
		} else {
			char want[256];

			snprintf(want, sizeof(want), "%s%s", earlier, pre_crash);
			if (strcmp(text, want) != 0)
				return fail("the log is not the earlier report and the new one");
		}
		break;
	case PLANT_FIFO:
		if (err != ENXIO)
			return fail("a FIFO nobody reads was not refused");
		break;
	case PLANT_FIFO_READ:
		if (err != ENOTSUP)
			return fail("a FIFO somebody reads was taken for a log");
		if (read(reader, text, sizeof(text)) != 0)
			return fail("the report went into a planted FIFO");
		break;
	case PLANT_SYMLINK:
		if (err != ELOOP)
			return fail("a symlink was followed");
		if (stat(victim, &st) != 0 || st.st_size != 0)
			return fail("the report went through a planted symlink");
		break;
	}
	return 0;
}

static void run_case(enum plant plant, const char *dir)
{
	int status;
	pid_t pid;

	why[0] = '\0';
	pid = fork();
	if (pid < 0)
		BUG("buglog open: fork failed");
	if (pid == 0)
		_exit(case_child(plant, dir));
	if (waitpid_eintr(pid, &status, 0) != pid)
		BUG("buglog open: cannot reap a case's child");
	if (WIFSIGNALED(status) && WTERMSIG(status) == SIGALRM)
		BUG("buglog open: the open of a planted bug-log name waited");
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "\n    %s\n", why);
		BUG("buglog open: a planted bug-log name was not refused");
	}
}

/* Everything a case left in the scratch dir's tmp/ and beside it. */
static void clean(const char *dir)
{
	char path[PATH_MAX];
	struct dirent *de;
	DIR *d;

	snprintf(path, sizeof(path), "%s/tmp", dir);
	d = opendir(path);
	if (d != NULL) {
		while ((de = readdir(d)) != NULL) {
			if (strcmp(de->d_name, ".") == 0 ||
			    strcmp(de->d_name, "..") == 0)
				continue;
			unlinkat(dirfd(d), de->d_name, 0);
		}
		closedir(d);
	}
	snprintf(path, sizeof(path), "%s/victim", dir);
	unlink(path);
}

void buglog_open_self_check(void);
void buglog_open_self_check(void)
{
	static const enum plant plants[] = {
		PLANT_NONE, PLANT_REGULAR, PLANT_FIFO, PLANT_FIFO_READ,
		PLANT_SYMLINK,
	};
	char dir[] = "/tmp/trinity-buglog-test.XXXXXX";
	char path[PATH_MAX];
	unsigned int i;

	why = mmap(NULL, 256, PROT_READ | PROT_WRITE,
		   MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (why == MAP_FAILED)
		BUG("buglog open: cannot map the case's message");
	if (mkdtemp(dir) == NULL)
		BUG("buglog open: mkdtemp failed");
	snprintf(path, sizeof(path), "%s/tmp", dir);
	if (mkdir(path, 0700) != 0)
		BUG("buglog open: cannot make the scratch tmp dir");

	for (i = 0; i < sizeof(plants) / sizeof(plants[0]); i++) {
		run_case(plants[i], dir);
		clean(dir);
	}

	if (rmdir(path) != 0 || rmdir(dir) != 0)
		BUG("buglog open: cleanup failed");
	munmap(why, 256);
}
