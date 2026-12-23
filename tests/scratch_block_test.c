/*
 * Self-check for the scratch-block root (fds/scratch_block.c): the parent
 * works in scratch-block/ under its cwd, tmp/ when there is one, which
 * anyone can write to.  A scratch-block/ it did not make, a symlink or
 * another uid's dir, is not taken, and once the root is held, renaming it
 * aside and planting a symlink under its name aims neither the backing
 * image's create nor its removal at the symlink's target.  The loop and
 * mount steps need privileges, so the image is made with no loop-control
 * fd: the create runs, the loop allocation fails, and the image goes again.
 */

#include <dirent.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "debug.h"		/* BUG */
#include "scratch_block.h"

#if __has_include(<linux/loop.h>)

extern uid_t fake_euid;				/* canary_path_test.c */

bool scratch_root_create(void);			/* fds/scratch_block.c */
bool scratch_make_loop(unsigned int idx, struct scratch_block_entry *out);

static void fail(const char *what)
{
	fprintf(stderr, "scratch block: %s\n", what);
	BUG("scratch block: a check failed");
}

/* Entries of @dir, not counting . and ..; -1 when it cannot be read. */
static int entries_in(const char *dir)
{
	struct dirent *de;
	int n = 0;
	DIR *d = opendir(dir);

	if (d == NULL)
		return -1;
	while ((de = readdir(d)) != NULL)
		if (strcmp(de->d_name, ".") != 0 && strcmp(de->d_name, "..") != 0)
			n++;
	closedir(d);
	return n;
}

/* A root we made is taken, and so is one a previous run left behind. */
static void own_root_is_taken(void)
{
	struct stat st;

	if (!scratch_root_create() || stat("scratch-block", &st) != 0 ||
	    !S_ISDIR(st.st_mode))
		fail("a root made fresh was refused");
	if (!scratch_root_create())
		fail("a root a previous run left behind was refused");
}

/* A symlink under the name is no root, and nothing is made through it. */
static void planted_symlink_is_refused(void)
{
	if (rmdir("scratch-block") != 0 || mkdir("victim", 0700) != 0 ||
	    symlink("victim", "scratch-block") != 0)
		fail("cannot plant the symlink");

	if (scratch_root_create())
		fail("a symlink planted as the root was taken");
	if (entries_in("victim") != 0)
		fail("something was made through the planted symlink");

	if (unlink("scratch-block") != 0 || rmdir("victim") != 0)
		fail("cannot remove the planted symlink");
}

/* A directory of another uid's is no root either, since anyone it lets
 * in could swap what the parent puts there. */
static void foreign_dir_is_refused(void)
{
	if (mkdir("scratch-block", 0755) != 0)
		fail("cannot make the foreign dir");

	fake_euid = geteuid() + 1;
	if (scratch_root_create())
		fail("a directory of another uid was taken as the root");
	fake_euid = (uid_t) -1;

	if (rmdir("scratch-block") != 0)
		fail("cannot remove the foreign dir");
}

/*
 * The root is held open: renamed aside, with a symlink under its name to a
 * directory that holds a file called img0, a slot's image is made in the
 * renamed root, and removed from it again when the slot fails.  The
 * victim's img0 keeps its bytes and the victim gains nothing.
 */
static void held_root_ignores_the_name(void)
{
	struct scratch_block_entry entry;
	struct stat st;
	int fd;

	if (mkdir("victim", 0700) != 0)
		fail("cannot make the victim dir");
	fd = open("victim/img0", O_WRONLY | O_CREAT | O_EXCL, 0600);
	if (fd < 0 || write(fd, "decoy", 5) != 5)
		fail("cannot make the victim's img0");
	close(fd);

	if (!scratch_root_create())
		fail("a root made fresh was refused");
	if (rename("scratch-block", "moved") != 0 ||
	    symlink("victim", "scratch-block") != 0)
		fail("cannot swap the root's name");

	memset(&entry, 0, sizeof(entry));
	if (scratch_make_loop(0, &entry))
		fail("a slot with no loop-control fd was made");

	if (stat("victim/img0", &st) != 0 || st.st_size != 5)
		fail("the image's create or removal reached through the symlink");
	if (entries_in("victim") != 1)
		fail("the victim dir gained or lost an entry");
	if (entries_in("moved") != 0)
		fail("the renamed root kept the image of a slot that failed");

	if (unlink("victim/img0") != 0 || rmdir("victim") != 0 ||
	    unlink("scratch-block") != 0 || rmdir("moved") != 0)
		fail("cannot remove the test's dirs");
}

void scratch_block_self_check(void);
void scratch_block_self_check(void)
{
	char base[] = "/tmp/trinity-scratch-test.XXXXXX";
	int cwd = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);

	if (cwd < 0 || mkdtemp(base) == NULL || chdir(base) != 0)
		BUG("scratch block: cannot set up the test directory");

	own_root_is_taken();
	planted_symlink_is_refused();
	foreign_dir_is_refused();
	held_root_ignores_the_name();

	if (fchdir(cwd) != 0 || rmdir(base) != 0)
		fail("cannot remove the test directory");
	close(cwd);
}

#else  /* !__has_include(<linux/loop.h>) */

void scratch_block_self_check(void);
void scratch_block_self_check(void)
{
}

#endif /* __has_include(<linux/loop.h>) */
