/*
 * Self-check for the directory a post-mortem puts its artifacts in
 * (health/post-mortem.c).  Its name is the clock to the second and the
 * seed, so a second dump with the seed inside the second, a directory left
 * by an earlier dump and another host's dump in a shared collection point
 * all land on a name that exists: the dump must go to a directory of its
 * own then, never into the other's and never nowhere.  The headline the
 * summary takes from the kernel log keeps a WARNING's file and line
 * whichever form __warn() prints it in, and a BUG() is one of the faults
 * it names.
 */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "debug.h"		/* BUG */
#include "post-mortem.h"

#define DUMPS	20

/* The headline extract_kernel_header() takes from @kmsg must be @want. */
static void headline(const char *what, const char *kmsg, const char *want)
{
	char out[256];

	if (!extract_kernel_header(kmsg, strlen(kmsg), out, sizeof(out))) {
		fprintf(stderr, "\n    %s: no headline\n", what);
		BUG("post-mortem: a fault went unnamed");
	}
	if (strcmp(out, want) != 0) {
		fprintf(stderr, "\n    %s: got \"%s\" wanted \"%s\"\n",
			what, out, want);
		BUG("post-mortem: the headline is not the fault's line");
	}
}

static void check_headlines(void)
{
	char out[256];

	/* __warn() now leads with the file and line: nothing is cut. */
	headline("a WARN as __warn() now prints it",
		 "------------[ cut here ]------------\n"
		 "WARNING: lib/x.c:28 at x+0x13e/0x210, CPU#2: trinity-c3/1234\n"
		 "Modules linked in:\n",
		 "WARNING: lib/x.c:28 at x+0x13e/0x210, CPU#2: trinity-c3/1234");

	/* Its older form is cut to what follows the " at ". */
	headline("a WARN as __warn() used to print it",
		 "------------[ cut here ]------------\n"
		 "WARNING: CPU: 2 PID: 1234 at lib/x.c:28 x+0x13e/0x210\n"
		 "Modules linked in:\n",
		 "WARNING lib/x.c:28 x+0x13e/0x210");

	/* A lockdep warning has no file and line to keep or cut. */
	headline("a lockdep warning",
		 "WARNING: possible circular locking dependency detected\n",
		 "WARNING: possible circular locking dependency detected");

	/* A BUG() prints "kernel BUG at", with no "BUG:" in it. */
	headline("a BUG()",
		 "------------[ cut here ]------------\n"
		 "kernel BUG at mm/x.c:123!\n",
		 "kernel BUG at mm/x.c:123!");

	/* The latest report is the one named. */
	headline("a BUG() after a WARN",
		 "WARNING: lib/x.c:28 at x+0x13e/0x210, CPU#2: trinity-c3/1234\n"
		 "kernel BUG at mm/x.c:123!\n",
		 "kernel BUG at mm/x.c:123!");

	if (extract_kernel_header("eth0: link up\n", 14, out, sizeof(out)))
		BUG("post-mortem: a headline from a log with no fault in it");
}

void post_mortem_self_check(void);
void post_mortem_self_check(void)
{
	char dir[] = "/tmp/trinity-post-mortem-test.XXXXXX";
	char name[DUMPS][128];
	int held[DUMPS];
	char cwd[PATH_MAX];
	unsigned int i, j;

	if (getcwd(cwd, sizeof(cwd)) == NULL)
		BUG("post-mortem: getcwd failed");
	if (mkdtemp(dir) == NULL)
		BUG("post-mortem: mkdtemp failed");
	/* The directories land in the CWD, as the run's tmp/ does in
	 * production. */
	if (chdir(dir) != 0)
		BUG("post-mortem: cannot enter the scratch directory");

	/* The same seed, back to back: the clock moves at most once between
	 * these, so all but the first name a directory that exists. */
	for (i = 0; i < DUMPS; i++) {
		struct stat by_name, by_fd;
		int fd;

		held[i] = post_mortem_create_dir(name[i], sizeof(name[i]), 1234);
		if (held[i] < 0) {
			fprintf(stderr, "\n    dump %u: %s\n", i, strerror(errno));
			BUG("post-mortem: a dump whose directory name was taken got no directory");
		}
		for (j = 0; j < i; j++)
			if (strcmp(name[i], name[j]) == 0)
				BUG("post-mortem: two dumps were given one directory name");
		if (stat(name[i], &by_name) != 0 || fstat(held[i], &by_fd) != 0 ||
		    !S_ISDIR(by_fd.st_mode) || by_name.st_ino != by_fd.st_ino)
			BUG("post-mortem: the descriptor is not the directory of that name");
		/* No other dump ever wrote here. */
		fd = openat(held[i], "summary.log", O_WRONLY | O_CREAT | O_EXCL, 0644);
		if (fd < 0)
			BUG("post-mortem: the directory a dump was given was not empty");
		close(fd);
	}

	for (i = 0; i < DUMPS; i++)
		if (unlinkat(held[i], "summary.log", 0) != 0 ||
		    close(held[i]) != 0 || rmdir(name[i]) != 0)
			BUG("post-mortem: cleanup failed");
	if (chdir(cwd) != 0 || rmdir(dir) != 0)
		BUG("post-mortem: cleanup failed");

	check_headlines();
}
