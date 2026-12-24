/*
 * Self-check for pc_to_source_line() (utils/pc_format.c): an addr2line that
 * stalls is killed at the timeout, whatever signals the parent takes while
 * it waits, and the resolver then stays off, so the parent's periodic dump
 * does not wait out the timeout again for every PC.  An addr2line that never
 * answers, or answers a byte and stops, sits first on PATH.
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

void pc_format_self_check(void)
{
	char dir[] = "/tmp/trinity-pc-format-XXXXXX";
	char script[PATH_MAX], path[PATH_MAX * 2], buf[256];
	const char *old_path = getenv("PATH");
	char *saved_path = old_path != NULL ? strdup(old_path) : NULL;
	FILE *f;

	if (mkdtemp(dir) == NULL)
		BUG("pc_format: mkdtemp failed");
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
}
