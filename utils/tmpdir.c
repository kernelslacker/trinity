/*
 * trinity's tmp/ working directory: change_tmp_dir() moves the parent
 * into it, trinity_tmpdir_abs() returns its absolute path for use after
 * a fuzzed chdir(), make_scratch_dir() creates per-pid scratch dirs in
 * it, and sweep_dead_pid_dirs() and sweep_dead_pid_scratch_dirs() remove
 * those whose run has died.
 */
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "tmpdir.h"
#include "trinity.h"
#include "uid.h"

/*
 * Absolute path of trinity's tmp/ directory, resolved once at startup
 * inside change_tmp_dir().  Used by the per-child crash log redirect in
 * health/signals-precrash.c so the path is stable even if a child
 * fuzzes chdir() out from under itself.  Empty string until
 * change_tmp_dir() succeeds; trinity_tmpdir_abs() returns "/tmp" as a
 * safe fallback in that case so a degraded run still puts the log
 * somewhere writable.
 */
static char tmp_dir_abs[PATH_MAX];

const char *trinity_tmpdir_abs(void)
{
	return tmp_dir_abs[0] ? tmp_dir_abs : "/tmp";
}

/*
 * just in case we're not using the test.sh harness, we
 * change to the tmp dir if it exists.
 *
 * tmp sits in whatever directory trinity was started from, so a run
 * takes it only as a directory, not a symlink, that the euid owns:
 * chmod() and chdir() follow a link, and a root run would make the
 * link's target world-writable and work in it.  Everything goes through
 * one O_NOFOLLOW fd, so the name cannot be swapped between the checks
 * and the fchmod() and fchdir().
 */
void change_tmp_dir(void)
{
	struct stat sb;
	int fd;

	/* A tmp that does not exist is no error: the run works where it is. */
	fd = open("tmp", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0) {
		if (errno != ENOENT)
			output(0, "Not using tmp/: %s\n", strerror(errno));
		return;
	}
	if (fstat(fd, &sb) != 0 || sb.st_uid != geteuid()) {
		output(0, "Not using tmp/: it is not a directory we own\n");
		close(fd);
		return;
	}

	/* Just in case a previous run screwed the perms. */
	if (fchmod(fd, 0777) == -1)
		output(0, "Couldn't chmod tmp/ to 0777.\n");

	if (fchdir(fd) == -1) {
		output(0, "Couldn't change to tmp/\n");
		close(fd);
		return;
	}
	close(fd);

	/* Resolve tmp/ to an absolute path so the per-child crash log
	 * redirect in health/signals-precrash.c lands in the right
	 * place even after a fuzzed chdir() in the child.  Best-effort
	 * -- on failure we fall back to /tmp via trinity_tmpdir_abs(). */
	if (getcwd(tmp_dir_abs, sizeof(tmp_dir_abs)) == NULL)
		tmp_dir_abs[0] = '\0';
}

/*
 * mkdir a per-run scratch dir, or adopt one that a dead run with our
 * pid left behind.  Only a directory we own is adopted: scratch dirs
 * live in a world-writable directory (tmp/ is 0777, /tmp is shared), so
 * anything else under the name may have been planted.  Returns NULL, or
 * why @path cannot be used.
 */
const char *make_scratch_dir(const char *path)
{
	struct stat st;

	if (mkdir(path, 0700) == 0)
		return NULL;
	if (errno != EEXIST)
		return strerror(errno);
	if (lstat(path, &st) != 0 || !S_ISDIR(st.st_mode) ||
	    st.st_uid != geteuid())
		return "exists and is not a directory we own";
	return NULL;
}

/*
 * Drain @prefix<pid>/ under trinity_tmpdir_abs() and rmdir it, for a
 * child's graceful exit and for the parent reaping one that was
 * SIGKILL'd first.  tmp/ is world-writable, so the name may be a
 * planted symlink or another user's dir, which a root parent would
 * empty as root: opened O_NOFOLLOW, taken only if the uid children
 * run as owns it, and drained relative to its fd.
 */
void cleanup_pid_scratch_dir(const char *prefix, pid_t pid)
{
	char name[64];
	struct dirent *de;
	struct stat st;
	DIR *d;
	int tmpfd, fd;

	if (pid <= 0 ||
	    snprintf(name, sizeof(name), "%s%d", prefix, (int)pid) >=
		    (int)sizeof(name))
		return;
	tmpfd = open(trinity_tmpdir_abs(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (tmpfd < 0)
		return;
	fd = openat(tmpfd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		goto out;
	if (fstat(fd, &st) != 0 ||
	    st.st_uid != ((orig_uid == 0) ? nobody_uid : orig_uid)) {
		close(fd);
		goto out;
	}
	d = fdopendir(fd);
	if (d == NULL) {
		close(fd);
		goto out;
	}
	while ((de = readdir(d)) != NULL) {
		if (de->d_name[0] == '.' &&
		    (de->d_name[1] == '\0' ||
		     (de->d_name[1] == '.' && de->d_name[2] == '\0')))
			continue;
		if (unlinkat(fd, de->d_name, 0) == -1 && errno == EISDIR)
			(void)unlinkat(fd, de->d_name, AT_REMOVEDIR);
	}
	closedir(d);
	(void)unlinkat(tmpfd, name, AT_REMOVEDIR);
out:
	close(tmpfd);
}

/*
 * Unlink the sockets in dir @name under @parent, left by the dead @pid.
 * O_NOFOLLOW, so a symlink planted under the dir's name cannot aim the
 * unlinks at another directory.  Anything that is not a socket stays,
 * and keeps the dir.  False, with nothing unlinked, when the dir does
 * not open or @pid is alive again.
 */
static bool unlink_sockets(int parent, const char *name, pid_t pid)
{
	struct dirent *de;
	DIR *dir;
	int fd;

	fd = openat(parent, name,
		    O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return false;
	/*
	 * The pid can have gone to a new run since the caller found it
	 * dead, a run that makes this same dir: ask again now the dir is
	 * open, and leave a live run's sockets be.
	 */
	if (kill(pid, 0) == 0 || errno != ESRCH) {
		close(fd);
		return false;
	}
	dir = fdopendir(fd);
	if (dir == NULL) {
		close(fd);
		return false;
	}

	while ((de = readdir(dir)) != NULL) {
		struct stat st;

		if (fstatat(fd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
		    S_ISSOCK(st.st_mode))
			(void) unlinkat(fd, de->d_name, 0);
	}
	closedir(dir);
	return true;
}

/*
 * The next entry of @dir named @prefix plus the pid of a dead run,
 * optionally followed by '-' and a slot number, with the pid in @pid, or
 * NULL at the end.  A live pid -- our own, another trinity's, or one a
 * dead run's pid was recycled to -- keeps its dirs.
 */
static struct dirent *next_dead_pid_dir(DIR *dir, const char *prefix,
					pid_t *pid)
{
	size_t len = strlen(prefix);
	struct dirent *de;

	while ((de = readdir(dir)) != NULL) {
		const char *digits = de->d_name + len;
		char *end;
		long n;

		if (strncmp(de->d_name, prefix, len) != 0 ||
		    !isdigit((unsigned char) *digits))
			continue;
		errno = 0;
		n = strtol(digits, &end, 10);
		if (errno != 0)
			continue;
		if (*end == '-' && isdigit((unsigned char) end[1]))
			end += 1 + strspn(end + 1, "0123456789");
		if (*end != '\0')
			continue;
		if (n <= 0 || n > INT_MAX)
			continue;
		if (kill((pid_t) n, 0) == 0 || errno != ESRCH)
			continue;

		*pid = (pid_t) n;
		return de;
	}
	return NULL;
}

/*
 * Remove the scratch dirs that dead runs left under trinity_tmpdir_abs().
 * Each is named @prefix plus the pid of the parent that created it,
 * optionally followed by '-' and a slot number, and that parent's atexit
 * teardown never runs after a SIGKILL or an ASAN build's _exit().
 */
void sweep_dead_pid_dirs(const char *prefix)
{
	struct dirent *de;
	pid_t pid;
	DIR *dir;

	dir = opendir(trinity_tmpdir_abs());
	if (dir == NULL)
		return;

	while ((de = next_dead_pid_dir(dir, prefix, &pid)) != NULL) {
		/*
		 * rmdir() refuses a mount point with EBUSY, so ENOTEMPTY
		 * means entries of the dir itself: drop the sockets a
		 * bind() left behind and try again.
		 */
		if (unlinkat(dirfd(dir), de->d_name, AT_REMOVEDIR) != 0 &&
		    errno == ENOTEMPTY &&
		    unlink_sockets(dirfd(dir), de->d_name, pid))
			(void) unlinkat(dirfd(dir), de->d_name, AT_REMOVEDIR);
	}
	closedir(dir);
}

/*
 * What sweep_dead_pid_dirs() leaves: the @prefix<pid> dirs of the childops
 * that fill one with regular files, dirs and symlinks, which only the
 * child's own exit or the parent's reap of it drains.  A slot quarantined
 * before it was confirmed dead, or a parent that died, leaves the dir, so
 * a start drains each dead run's the way a reap does, which takes only a
 * dir the children's uid owns and follows no link.
 */
void sweep_dead_pid_scratch_dirs(const char *prefix)
{
	pid_t pid;
	DIR *dir;

	dir = opendir(trinity_tmpdir_abs());
	if (dir == NULL)
		return;

	while (next_dead_pid_dir(dir, prefix, &pid) != NULL)
		cleanup_pid_scratch_dir(prefix, pid);
	closedir(dir);
}
