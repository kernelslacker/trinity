/*
 * inode_spewer - create and destroy inodes quickly to stress inode and dentry
 * allocation, directory hash growth, extent allocation and the unlink path,
 * orphan inodes included.  Files live under trinity-inodes-<pid>/ in
 * trinity_tmpdir_abs(), trinity's own tmp/ directory, not the system /tmp
 * tmpfs, which would eat host memory and persist across runs.
 */

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/falloc.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#endif

#include "arch.h"
#include "pids.h"
#include "child.h"
#include "childop-outcome.h"
#include "random.h"
#include "rnd.h"
#include "shm.h"
#include "tmpdir.h"
#include "trinity.h"
#include "uid.h"
#include "utils.h"

#include "kernel/falloc.h"
static unsigned long file_counter;
static bool spew_dir_created;

/* This process's spew dir, held open between calls; see spew_dir(). */
static int spew_dirfd = -1;
static dev_t spew_dev;
static ino_t spew_ino;

/*
 * The fd of this process's spew dir, trinity-inodes-<pid>/ in tmp/, made
 * if it is missing, or -1.  tmp/ is world-writable, so the name may be a
 * planted symlink or another user's directory: only a directory this
 * euid owns is taken (make_scratch_dir()), opened O_NOFOLLOW, and every
 * file below is made, linked and unlinked relative to the fd, so a name
 * swapped in tmp/ after the check redirects nothing.  The fd is kept for
 * the next call, but a fuzzed close() or dup2() can take its number in
 * between, so it is used only while fstat() finds the directory it
 * opened; a number that names something else now is left to its owner.
 */
static int spew_dir(void)
{
	char path[PATH_MAX + 32];
	struct stat st;
	int fd;

	if (spew_dirfd >= 0) {
		if (fstat(spew_dirfd, &st) == 0 && st.st_dev == spew_dev &&
		    st.st_ino == spew_ino)
			return spew_dirfd;
		spew_dirfd = -1;
	}

	snprintf(path, sizeof(path), "%s/trinity-inodes-%d",
		 trinity_tmpdir_abs(), mypid());
	if (make_scratch_dir(path) != NULL)
		return -1;
	fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return -1;
	if (fstat(fd, &st) != 0 || st.st_uid != geteuid()) {
		close(fd);
		return -1;
	}
	spew_dev = st.st_dev;
	spew_ino = st.st_ino;
	spew_dir_created = true;
	spew_dirfd = fd;
	return fd;
}

static unsigned long pick_file_size(void)
{
	switch (rnd_modulo_u32(6)) {
	case 0:	return 0;
	case 1:	return 1;
	case 2:	return page_size;
	case 3:	return page_size * (1 + rnd_modulo_u32(64));
	case 4:	return MB(1);
	default: return rnd_modulo_u32(MB(4));
	}
}

/*
 * Create a file, optionally extend it, close it.
 * Sometimes leave unlink for later to create orphan inodes.
 * Returns the number of fuzzed-work syscalls issued.
 */
static unsigned long do_create_and_destroy(void)
{
	char path[32];
	int dfd, fd;
	unsigned long size;
	unsigned long direct_calls = 0;
	bool unlinked = false;

	dfd = spew_dir();
	if (dfd < 0)
		return 0;

	snprintf(path, sizeof(path), "%lu", file_counter++);

	fd = openat(dfd, path, O_CREAT | O_RDWR | O_EXCL, 0600);
	direct_calls++;
	if (fd < 0)
		return direct_calls;	/* non-fatal */

	/* Optionally extend the file. */
	if (RAND_BOOL()) {
		size = pick_file_size();
		if (size > 0) {
			int ret __unused__;
			if (RAND_BOOL())
				/* 1-in-RAND_NEGATIVE_RATIO sub the curated
				 * in-range size for a curated edge value —
				 * exercises do_sys_ftruncate's length < 0
				 * rejection and inode_newsize_ok's
				 * MAX_LFS_FILESIZE bound which the
				 * 0..MB(4) mix above never reaches. */
				ret = ftruncate(fd,
					(off_t)RAND_NEGATIVE_OR(size));
			else
				ret = fallocate(fd, 0, 0, size);
			direct_calls++;
		}
	}

	/* Optionally punch a hole if we have content. */
	if (ONE_IN(4)) {
		int ret __unused__;
		size = pick_file_size();
		if (size > 0) {
			ret = fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
					0, size);
			direct_calls++;
		}
	}

	/* Optionally write some data. */
	if (ONE_IN(3)) {
		char buf[256];
		ssize_t ret __unused__;
		generate_rand_bytes((unsigned char *)buf, sizeof(buf));
		ret = write(fd, buf, sizeof(buf));
		direct_calls++;
	}

	/*
	 * 10% of the time, unlink while the fd is still open.
	 * This creates an orphan inode that exercises the orphan
	 * list cleanup path when the fd is finally closed.
	 */
	if (ONE_IN(10)) {
		(void)unlinkat(dfd, path, 0);
		unlinked = true;
		direct_calls++;
	}

	close(fd);
	direct_calls++;

	/* Unlink if we didn't already. */
	if (!unlinked) {
		(void)unlinkat(dfd, path, 0);
		direct_calls++;
	}

	return direct_calls;
}

/*
 * Batch-create several files then batch-unlink, to build up
 * directory hash table entries before tearing them all down.
 * Returns the number of fuzzed-work syscalls issued.
 */
static unsigned long do_batch_spew(void)
{
	char paths[32][32];
	bool created[32];
	unsigned int i, count;
	unsigned long direct_calls = 0;
	int dfd;

	dfd = spew_dir();
	if (dfd < 0)
		return 0;

	count = 4 + rnd_modulo_u32(28);

	for (i = 0; i < count; i++) {
		int fd;

		snprintf(paths[i], sizeof(paths[i]), "%lu", file_counter++);

		fd = openat(dfd, paths[i], O_CREAT | O_RDWR | O_EXCL, 0600);
		direct_calls++;
		created[i] = fd >= 0;
		if (fd >= 0) {
			close(fd);
			direct_calls++;
		}
	}

	/* Unlink in random order for extra churn.  The created flags move
	 * with their names: a name whose O_EXCL open failed belongs to
	 * whatever already held it, a file a killed earlier run with this
	 * pid left, say, and is not ours to unlink. */
	for (i = 0; i < count; i++) {
		unsigned int j = rnd_modulo_u32(count);
		char tmp[sizeof(paths[0])];
		bool was = created[i];

		memcpy(tmp, paths[i], sizeof(tmp));
		memcpy(paths[i], paths[j], sizeof(paths[i]));
		memcpy(paths[j], tmp, sizeof(tmp));
		created[i] = created[j];
		created[j] = was;
	}

	for (i = 0; i < count; i++) {
		if (!created[i])
			continue;
		(void)unlinkat(dfd, paths[i], 0);
		direct_calls++;
	}

	return direct_calls;
}

/*
 * Create and immediately remove directories to exercise
 * the directory inode allocation paths.
 * Returns the number of fuzzed-work syscalls issued.
 */
static unsigned long do_mkdir_rmdir(void)
{
	char path[32];
	unsigned long direct_calls = 0;
	int dfd;

	dfd = spew_dir();
	if (dfd < 0)
		return 0;

	snprintf(path, sizeof(path), "d%lu", file_counter++);

	if (mkdirat(dfd, path, 0700) == 0) {
		(void)unlinkat(dfd, path, AT_REMOVEDIR);
		direct_calls++;
	}
	direct_calls++;

	return direct_calls;
}

/*
 * Create hard links and symlinks for dentry cache variety.
 * Returns the number of fuzzed-work syscalls issued.
 */
static unsigned long do_link_dance(void)
{
	char src[32], dst[32], target[PATH_MAX + 64];
	int dfd, fd, ret;
	unsigned long direct_calls = 0;

	dfd = spew_dir();
	if (dfd < 0)
		return 0;

	snprintf(src, sizeof(src), "%lu", file_counter++);

	fd = openat(dfd, src, O_CREAT | O_RDWR | O_EXCL, 0600);
	direct_calls++;
	if (fd < 0)
		return direct_calls;
	close(fd);
	direct_calls++;

	snprintf(dst, sizeof(dst), "%lu", file_counter++);

	if (RAND_BOOL()) {
		ret = linkat(dfd, src, dfd, dst, 0);
	} else {
		/* The absolute path a symlink names, as long as it ever was,
		 * so the target still outgrows an inline symlink. */
		snprintf(target, sizeof(target), "%s/trinity-inodes-%d/%s",
			 trinity_tmpdir_abs(), mypid(), src);
		ret = symlinkat(target, dfd, dst);
	}
	direct_calls++;

	/* A link that failed made no dst: the name, if anything holds it,
	 * is not ours to unlink. */
	if (ret == 0) {
		(void)unlinkat(dfd, dst, 0);
		direct_calls++;
	}
	(void)unlinkat(dfd, src, 0);
	direct_calls++;

	return direct_calls;
}

bool inode_spewer(struct childdata *child)
{
	/* Snapshot child->op_type once and bounds-check before indexing
	 * the per-op stats arrays.  The field lives in shared memory and
	 * can be scribbled by a poisoned-arena write from a sibling; the
	 * child.c dispatch loop already gates its dispatch + alt-op
	 * accounting on the same valid_op snapshot.  Skip the stats
	 * writes entirely when the snapshot is out of range. */
	const enum child_op_type op = child->op_type;
	const bool valid_op = ((int) op >= 0 && op < NR_CHILD_OP_TYPES);
	unsigned long direct_calls = 0;

	if (valid_op) {
		__atomic_add_fetch(&shm->stats.childop.setup_accepted[op],
				   1, __ATOMIC_RELAXED);
		__atomic_add_fetch(&shm->stats.childop.data_path[op],
				   1, __ATOMIC_RELAXED);
	}

	switch (rnd_modulo_u32(10)) {
	case 0 ... 5:	direct_calls = do_create_and_destroy();	break;
	case 6 ... 7:	direct_calls = do_batch_spew();		break;
	case 8:		direct_calls = do_mkdir_rmdir();	break;
	case 9:		direct_calls = do_link_dance();		break;
	}

	if (valid_op)
		childop_direct_syscalls_add(op, direct_calls);

	return true;
}

/*
 * Drain trinity-inodes-<pid>/ and rmdir it.  Used by both the
 * graceful-exit cleanup (own pid) and the parent-side reaper
 * (reaped child's pid, in case the child was SIGKILL'd before
 * running its own cleanup).  tmp/ is world-writable, so the name may
 * be a planted symlink or another user's dir, which a root parent
 * would empty as root: the dir is opened O_NOFOLLOW, taken only if
 * the uid children run as owns it, and drained relative to its fd.
 */
static void cleanup_spew_dir_for(pid_t pid)
{
	char name[32];
	struct dirent *de;
	struct stat st;
	DIR *d;
	int tmpfd, fd;

	tmpfd = open(trinity_tmpdir_abs(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (tmpfd < 0)
		return;

	snprintf(name, sizeof(name), "trinity-inodes-%d", (int)pid);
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
 * Called from child_process() out: block on graceful exit so we don't
 * leak an empty trinity-inodes-<pid> directory per child.  No-op if
 * the spewer never ran in this child (most do not).
 */
void inode_spewer_cleanup(void)
{
	if (!spew_dir_created)
		return;
	cleanup_spew_dir_for(mypid());
	spew_dir_created = false;
}

/*
 * Called from the parent after reaping a child, to mop up the case
 * where the child was SIGKILL'd before inode_spewer_cleanup() ran.
 * No-op when the dir doesn't exist (most children never invoke the
 * inode spewer); cheap opendir/rmdir otherwise.  Path is built from
 * trinity_tmpdir_abs() so it works regardless of where the child (or
 * the parent) wandered via fuzzed chdir() between startup and reap.
 */
void inode_spewer_reap(pid_t pid)
{
	if (pid <= 0)
		return;
	cleanup_spew_dir_for(pid);
}
