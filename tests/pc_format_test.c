/*
 * Self-check for pc_to_source_line() (utils/pc_format.c): it asks addr2line
 * once for each PC, whether it was answered or not, and an addr2line that
 * stalls is killed at the timeout, whatever signals the parent takes while
 * it waits, and the resolver then stays off, so the parent's periodic dump
 * does not wait out the timeout again for every PC.  The addr2line that
 * answers, counting its runs, or never answers, or answers a byte and stops,
 * sits first on PATH.
 */

#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "debug.h"		/* BUG */
#include "pc_format.h"
#include "utils.h"		/* waitpid_eintr */

void pc_format_self_check(void);

static double resolve_seconds(char *buf, size_t buflen)
{
	struct timespec t0, t1;

	clock_gettime(CLOCK_MONOTONIC, &t0);
	if (pc_to_source_line((void *) pc_format_self_check, buf, buflen) != NULL)
		BUG("pc_format: a stalled addr2line resolved a PC");
	clock_gettime(CLOCK_MONOTONIC, &t1);
	return (double) (t1.tv_sec - t0.tv_sec) +
	       (double) (t1.tv_nsec - t0.tv_nsec) / 1e9;
}

/* Only its arrival matters: the EINTR it gives the poll() the resolver
 * waits in.  Installed without SA_RESTART. */
static void interrupt_only(int sig)
{
	(void) sig;
}

/*
 * The resolver's timeout runs from when it starts, not from the last time
 * it was interrupted.  Two forks, each with a latch of its own, resolve a
 * PC against the stalled addr2line while this process sends each a signal
 * every 50 ms for longer than the timeout: one never gets an answer, the
 * other gets a byte and no more, and each has to wait out the timeout, no
 * less, and be back within a second of it, not still waiting when the
 * signals stop.
 */
static void the_timeout_holds_under_a_stream_of_signals(void)
{
	pid_t pid[2];
	unsigned int i, tick, running = 2;
	char buf[256];

	for (i = 0; i < 2; i++) {
		pid[i] = fork();
		if (pid[i] < 0)
			BUG("pc_format: fork failed");
		if (pid[i] == 0) {
			struct sigaction sa;
			double secs;

			memset(&sa, 0, sizeof(sa));
			sa.sa_handler = interrupt_only;
			sigemptyset(&sa.sa_mask);
			sigaction(SIGUSR1, &sa, NULL);
			if (i == 1)
				setenv("TRINITY_TEST_ADDR2LINE_BYTE", "1", 1);
			secs = resolve_seconds(buf, sizeof(buf));
			_exit(secs < 4.5 || secs > 6.0 ? 1 : 0);
		}
	}

	/* The handler is in place before the first signal. */
	usleep(200000);
	for (tick = 0; running > 0 && tick < 180; tick++) {
		for (i = 0; i < 2; i++) {
			int status;

			if (pid[i] == 0)
				continue;
			if (waitpid_eintr(pid[i], &status, WNOHANG) == pid[i]) {
				if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
					BUG("pc_format: a stream of signals moved the resolver's timeout");
				pid[i] = 0;
				running--;
				continue;
			}
			kill(pid[i], SIGUSR1);
		}
		usleep(50000);
	}
	if (running > 0) {
		for (i = 0; i < 2; i++) {
			if (pid[i] != 0) {
				kill(pid[i], SIGKILL);
				waitpid_eintr(pid[i], NULL, 0);
			}
		}
		BUG("pc_format: a stream of signals kept the resolver waiting while addr2line stalled");
	}
}

/*
 * Each PC costs a fork and an exec of addr2line the first time and nothing
 * after, an unresolved one as much as a resolved one: the periodic dump asks
 * for the same top PCs every window.  The stand-in appends a line to a file
 * for each run and answers what the test says.
 */
static unsigned int runs_of(const char *count_file)
{
	char line[8];
	unsigned int runs;
	FILE *f = fopen(count_file, "r");

	if (f == NULL)
		BUG("pc_format: the stand-in addr2line left no count");
	for (runs = 0; fgets(line, sizeof(line), f) != NULL; runs++)
		;
	fclose(f);
	return runs;
}

static void each_pc_is_asked_once(const char *count_file)
{
	char buf[256];
	unsigned int i, runs;

	setenv("TRINITY_TEST_ADDR2LINE_RUNS", count_file, 1);

	setenv("TRINITY_TEST_ADDR2LINE_ANSWER", "src/found.c:42", 1);
	if (pc_to_source_line((void *) resolve_seconds, buf, sizeof(buf)) == NULL ||
	    strcmp(buf, "src/found.c:42") != 0)
		BUG("pc_format: a PC the stand-in addr2line resolved was not");
	setenv("TRINITY_TEST_ADDR2LINE_ANSWER", "src/other.c:7", 1);
	if (pc_to_source_line((void *) resolve_seconds, buf, sizeof(buf)) == NULL ||
	    strcmp(buf, "src/found.c:42") != 0)
		BUG("pc_format: a PC resolved before was asked again");

	setenv("TRINITY_TEST_ADDR2LINE_ANSWER", "??:0", 1);
	if (pc_to_source_line((void *) interrupt_only, buf, sizeof(buf)) != NULL)
		BUG("pc_format: an unresolved PC was given a source line");
	setenv("TRINITY_TEST_ADDR2LINE_ANSWER", "src/late.c:9", 1);
	if (pc_to_source_line((void *) interrupt_only, buf, sizeof(buf)) != NULL)
		BUG("pc_format: a PC addr2line could not place was asked again");

	if (runs_of(count_file) != 2)
		BUG("pc_format: addr2line was not run once for each PC");

	/* Far more PCs than the table holds: the answers that go are the
	 * oldest, and the newest stay. */
	setenv("TRINITY_TEST_ADDR2LINE_ANSWER", "src/many.c:1", 1);
	for (i = 0; i < 300; i++)
		pc_to_source_line((char *) pc_to_source_line + 16 + i, buf,
				  sizeof(buf));
	runs = runs_of(count_file);
	pc_to_source_line((char *) pc_to_source_line + 16 + 299, buf, sizeof(buf));
	if (runs_of(count_file) != runs)
		BUG("pc_format: the newest answer was dropped from a full table");
	pc_to_source_line((char *) pc_to_source_line + 16, buf, sizeof(buf));
	if (runs_of(count_file) != runs + 1)
		BUG("pc_format: the oldest answer was kept in a full table");
}

void pc_format_self_check(void)
{
	char dir[] = "/tmp/trinity-pc-format-XXXXXX";
	char script[PATH_MAX], path[PATH_MAX * 2], buf[256];
	char counter_dir[] = "/tmp/trinity-pc-format-XXXXXX";
	char counter_script[PATH_MAX], counts[PATH_MAX];
	const char *old_path = getenv("PATH");
	char *saved_path = old_path != NULL ? strdup(old_path) : NULL;
	FILE *f;

	if (mkdtemp(dir) == NULL)
		BUG("pc_format: mkdtemp failed");
	if (mkdtemp(counter_dir) == NULL)
		BUG("pc_format: mkdtemp failed");
	snprintf(counter_script, sizeof(counter_script), "%s/addr2line",
		 counter_dir);
	snprintf(counts, sizeof(counts), "%s/runs", counter_dir);
	f = fopen(counter_script, "w");
	if (f == NULL)
		BUG("pc_format: cannot write the counting addr2line");
	fputs("#!/bin/sh\n"
	      "echo run >> \"$TRINITY_TEST_ADDR2LINE_RUNS\"\n"
	      "echo \"$TRINITY_TEST_ADDR2LINE_ANSWER\"\n", f);
	fclose(f);
	if (chmod(counter_script, 0755) != 0)
		BUG("pc_format: chmod failed");

	snprintf(script, sizeof(script), "%s/addr2line", dir);
	f = fopen(script, "w");
	if (f == NULL)
		BUG("pc_format: cannot write the stand-in addr2line");
	fputs("#!/bin/sh\n"
	      "[ -n \"$TRINITY_TEST_ADDR2LINE_BYTE\" ] && printf x\n"
	      "exec sleep 60\n", f);
	fclose(f);
	if (chmod(script, 0755) != 0)
		BUG("pc_format: chmod failed");
	snprintf(path, sizeof(path), "%s:%s", counter_dir,
		 saved_path != NULL ? saved_path : "/usr/bin:/bin");
	setenv("PATH", path, 1);
	each_pc_is_asked_once(counts);

	snprintf(path, sizeof(path), "%s:%s", dir,
		 saved_path != NULL ? saved_path : "/usr/bin:/bin");
	setenv("PATH", path, 1);

	the_timeout_holds_under_a_stream_of_signals();

	resolve_seconds(buf, sizeof(buf));
	if (resolve_seconds(buf, sizeof(buf)) > 1.0)
		BUG("pc_format: the resolver ran addr2line again after it timed out");

	if (saved_path != NULL)
		setenv("PATH", saved_path, 1);
	else
		unsetenv("PATH");
	free(saved_path);
	unlink(script);
	rmdir(dir);
	unlink(counts);
	unlink(counter_script);
	rmdir(counter_dir);
}
