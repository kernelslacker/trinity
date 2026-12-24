/*
 * Self-check for the pathname pool (args/pools/pathnames.c): each -V
 * directory, up to the parser's MAX_VICTIM_PATHS, gets a pool of its own,
 * so get_filename(), which draws a pool first, reaches the last
 * directory's files as it does the first's; and once built, the pool's
 * index and its strings are read-only.  The directories are made under
 * /tmp, one file in each.
 */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "debug.h"		/* BUG */
#include "params.h"		/* MAX_VICTIM_PATHS */
#include "pathnames.h"		/* generate_filelist, get_filename, fileindex */
#include "utils.h"		/* waitpid_eintr */

/* More directories than the pool table once held. */
#define NR_DIRS		6
/* Draws, all of which miss a pool one time in about 10^79. */
#define DRAWS		1000

#define DIR_TEMPLATE	"/tmp/trinity-pathname-test.XXXXXX"

/*
 * A shutdown that lands part way through the walk has generate_filelist()
 * return with files counted and pools set but no index built.  A child
 * builds a pool and drops its index, as that return leaves it: both
 * getters answer NULL rather than read it.  A child, since the pool is
 * built only once.
 */
static void getters_survive_an_unbuilt_index(char *dir)
{
	int status;
	pid_t pid;

	pid = fork();
	if (pid < 0)
		BUG("pathname pool: fork failed");
	if (pid == 0) {
		victim_paths[0] = dir;
		nr_victim_paths = 1;
		generate_filelist();
		fileindex = NULL;
		_exit(get_filename() == NULL && get_filename_for_pool(0) == NULL ?
		      0 : 1);
	}
	if (waitpid_eintr(pid, &status, 0) != pid || !WIFEXITED(status) ||
	    WEXITSTATUS(status) != 0)
		BUG("pathname pool: a getter read the index an aborted walk never built");
}

/*
 * Whether @len bytes at @p take a write: a pipe read puts back the bytes
 * already there, or fails EFAULT on a read-only page, with no fault in
 * the test.
 */
static bool takes_a_write(void *p, size_t len)
{
	char was[sizeof(char *)];
	bool took;
	int fds[2];

	memcpy(was, p, len);
	if (pipe(fds) != 0)
		BUG("pathname pool: pipe failed");
	if (write(fds[1], was, len) != (ssize_t) len)
		BUG("pathname pool: pipe write failed");
	took = read(fds[0], p, len) == (ssize_t) len;
	close(fds[0]);
	close(fds[1]);
	return took;
}

void pathname_pool_self_check(void);
void pathname_pool_self_check(void)
{
	char dirs[NR_DIRS][sizeof(DIR_TEMPLATE)];
	char files[NR_DIRS][sizeof(DIR_TEMPLATE) + 2];
	bool reached = false;
	unsigned int i;
	FILE *f;

	for (i = 0; i < NR_DIRS; i++) {
		strcpy(dirs[i], DIR_TEMPLATE);
		if (mkdtemp(dirs[i]) == NULL)
			BUG("pathname pool: cannot make a test directory");
		snprintf(files[i], sizeof(files[i]), "%s/f", dirs[i]);
		f = fopen(files[i], "w");
		if (f == NULL)
			BUG("pathname pool: cannot make a test file");
		fclose(f);
		victim_paths[i] = dirs[i];
	}
	nr_victim_paths = NR_DIRS;

	getters_survive_an_unbuilt_index(dirs[0]);
	generate_filelist();
	if (fileindex == NULL ||
	    takes_a_write((void *) &fileindex[0], sizeof(fileindex[0])) ||
	    takes_a_write((char *) fileindex[0], 1))
		BUG("pathname pool: the built index or its strings take a write");
	for (i = 0; i < DRAWS && !reached; i++) {
		const char *name = get_filename();

		reached = name != NULL &&
			  strncmp(name, dirs[NR_DIRS - 1], strlen(dirs[0])) == 0;
	}

	for (i = 0; i < NR_DIRS; i++) {
		(void) unlink(files[i]);
		(void) rmdir(dirs[i]);
		victim_paths[i] = NULL;
	}
	nr_victim_paths = 0;

	if (!reached)
		BUG("pathname pool: the last -V directory's files were never drawn");
}
