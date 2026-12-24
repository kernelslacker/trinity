/*
 * Self-check for the xattr_thrash childop, against the testfile names of a
 * tmp/ of its own.  A run that can open none of the files counts itself and
 * does no more; one that can opens what it can, makes one call and one tally
 * an iteration, scores the op for the calls it made and leaves no fd behind.
 * An op_type outside the enum scores nothing and indexes no childop stats.
 */

#include <dirent.h>
#include <fcntl.h>
#include <ftw.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "child.h"
#include "debug.h"		/* BUG */
#include "rnd.h"			/* rnd_state */
#include "shm.h"
#include "testfile.h"		/* MAX_TESTFILES */
#include "tmpdir.h"
#include "utils-macros.h"	/* ARRAY_SIZE */

extern unsigned long fake_direct_syscalls[];	/* canary_path_test.c */

#define THRASH_RUNS	8

static struct childdata fake_child;

/* The fds this process holds, so a run can be shown to leave none open. */
unsigned int open_fd_count(void);
unsigned int open_fd_count(void)
{
	unsigned int n = 0;
	struct dirent *de;
	DIR *dir = opendir("/proc/self/fd");

	if (dir == NULL)
		BUG("xattr thrash: cannot count the open fds");
	while ((de = readdir(dir)) != NULL) {
		if (de->d_name[0] != '.')
			n++;
	}
	closedir(dir);
	return n;
}

/* Everything one xattr call is tallied under. */
static unsigned long tallied(void)
{
	const struct xattr_thrash_stats *x = &shm->stats.xattr_thrash;

	return x->set + x->get + x->remove + x->list + x->failed;
}

/* A run with nothing to open counts itself and nothing else. */
static void check_no_testfiles(void)
{
	const enum child_op_type op = CHILD_OP_XATTR_THRASH;
	const unsigned long runs = shm->stats.xattr_thrash.runs;
	const unsigned long accepted = shm->stats.childop.setup_accepted[op];
	const unsigned long data = shm->stats.childop.data_path[op];
	const unsigned long tally = tallied();
	const unsigned long scored = fake_direct_syscalls[op];

	fake_child.op_type = op;
	if (!xattr_thrash(&fake_child))
		BUG("xattr thrash: a run with no testfile ended the child");
	if (shm->stats.xattr_thrash.runs != runs + 1)
		BUG("xattr thrash: a run with no testfile was not counted");
	if (shm->stats.childop.setup_accepted[op] != accepted ||
	    shm->stats.childop.data_path[op] != data)
		BUG("xattr thrash: a run with no testfile was taken for one that set up");
	if (tallied() != tally || fake_direct_syscalls[op] != scored)
		BUG("xattr thrash: a run with no testfile made calls");
}

/*
 * One run per call, @opened files to work on: it is counted, set up and
 * judged once, and each of its iterations is one call, one tally and one
 * call the op is scored for.  No fd is left open.
 */
static void check_runs(unsigned int opened)
{
	const enum child_op_type op = CHILD_OP_XATTR_THRASH;
	unsigned int i;

	for (i = 0; i < THRASH_RUNS; i++) {
		const unsigned long runs = shm->stats.xattr_thrash.runs;
		const unsigned long accepted =
			shm->stats.childop.setup_accepted[op];
		const unsigned long data = shm->stats.childop.data_path[op];
		const unsigned long tally = tallied();
		const unsigned long scored = fake_direct_syscalls[op];
		const unsigned int fds = open_fd_count();

		fake_child.op_type = op;
		if (!xattr_thrash(&fake_child))
			BUG("xattr thrash: a run ended the child");
		if (shm->stats.xattr_thrash.runs != runs + 1 ||
		    shm->stats.childop.setup_accepted[op] != accepted + 1 ||
		    shm->stats.childop.data_path[op] != data + 1)
			BUG("xattr thrash: a run was not counted, set up and judged once");
		if (tallied() == tally)
			BUG("xattr thrash: a run made no call");
		if (fake_direct_syscalls[op] - scored != tallied() - tally) {
			fprintf(stderr, "xattr thrash: %lu calls scored, %lu tallied\n",
				fake_direct_syscalls[op] - scored,
				tallied() - tally);
			BUG("xattr thrash: the calls a run scored are not the calls it tallied");
		}
		if (open_fd_count() != fds) {
			fprintf(stderr, "xattr thrash: %u fds open after %u opened\n",
				open_fd_count() - fds, opened);
			BUG("xattr thrash: a run left an fd open");
		}
	}
}

/* An op_type a stray write put outside the enum indexes nothing and scores
 * nothing, and the run still does its work. */
static void check_op_outside_the_enum(void)
{
	static const enum child_op_type outside[] = {
		NR_CHILD_OP_TYPES, (enum child_op_type)-1,
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(outside); i++) {
		struct childop_stats before;
		const unsigned long tally = tallied();

		memcpy(&before, &shm->stats.childop, sizeof(before));
		fake_child.op_type = outside[i];
		if (!xattr_thrash(&fake_child))
			BUG("xattr thrash: a run under a wild op_type ended the child");
		if (memcmp(&before, &shm->stats.childop, sizeof(before)) != 0)
			BUG("xattr thrash: a run wrote childop stats under an op_type outside the enum");
		if (tallied() == tally)
			BUG("xattr thrash: a run under a wild op_type made no call");
	}
}

static int remove_entry(const char *path, const struct stat *sb, int type,
			struct FTW *ftw)
{
	(void)sb;
	(void)type;
	(void)ftw;
	return remove(path);
}

void xattr_thrash_self_check(void);
void xattr_thrash_self_check(void)
{
	char base[] = "/tmp/trinity-xattr-test.XXXXXX";
	char path[sizeof(base) + sizeof("/tmp/trinity-testfile0")];
	/* The runs draw from the suite's one stream; the checks after this
	 * one keep the draws they would have had without it. */
	const uint64_t state = rnd_state;
	int cwd;

	cwd = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (cwd < 0 || mkdtemp(base) == NULL || chdir(base) != 0 ||
	    mkdir("tmp", 0700) != 0)
		BUG("xattr thrash: cannot set up the test tree");
	change_tmp_dir();
	if (strcmp(testfile_dir_abs(), trinity_tmpdir_abs()) != 0)
		BUG("xattr thrash: the testfile directory is not the tmp/ made here");

	/* The testfile directory is the tmp/ made above, gone for the first
	 * case. */
	if (chdir(base) != 0 || rmdir("tmp") != 0)
		BUG("xattr thrash: cannot remove the testfile directory");
	check_no_testfiles();
	if (mkdir("tmp", 0700) != 0)
		BUG("xattr thrash: cannot make the testfile directory again");

	check_runs(MAX_TESTFILES);
	check_op_outside_the_enum();

	/* A file that cannot be opened is skipped, and the rest worked. */
	snprintf(path, sizeof(path), "%s/tmp/trinity-testfile2", base);
	if (unlink(path) != 0 || mkdir(path, 0700) != 0)
		BUG("xattr thrash: cannot put a directory where a testfile was");
	check_runs(MAX_TESTFILES - 1);

	if (fchdir(cwd) != 0)
		BUG("xattr thrash: cannot return to the starting directory");
	close(cwd);
	if (nftw(base, remove_entry, 16, FTW_DEPTH | FTW_PHYS) != 0)
		BUG("xattr thrash: cannot remove the test tree");
	rnd_state = state;
}
