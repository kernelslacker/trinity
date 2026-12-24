/*
 * Self-check for utils/tmpdir.c's scratch dirs: make_scratch_dir() adopts
 * only a dir we own, and sweep_dead_pid_dirs() removes dead pids' dirs,
 * bind's and mount's names alike (unlinking sockets), and nothing else,
 * and sweep_dead_pid_scratch_dirs() drains the dirs of dead runs that hold
 * files, dirs and symlinks, of one uid and no other.
 * change_tmp_dir() points trinity_tmpdir_abs() at a private tmp/ for the
 * rest of the test run, after refusing, in a child, a tmp that is a
 * symlink to another directory.
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "debug.h"		/* BUG */
#include "fake_parent.h"	/* fake_kill_probe_* */
#include "tmpdir.h"
#include "uid.h"		/* orig_uid, nobody_uid */
#include "utils.h"		/* ARRAY_SIZE, waitpid_eintr */

static int tmpfd;

struct expect {
	const char *path;	/* under tmp/ */
	bool present;		/* after the sweep */
	const char *why;	/* BUG text when it is not */
};

/* A pid that existed a moment ago. */
static pid_t dead_pid(void)
{
	pid_t pid = fork();

	if (pid < 0)
		BUG("tmpdir sweep: fork failed");
	if (pid == 0)
		_exit(0);
	if (waitpid_eintr(pid, NULL, 0) != pid)
		BUG("tmpdir sweep: cannot reap the forked child");
	return pid;
}

/* mkdir @name in tmp/ holding what a killed childop leaves: a file, an
 * empty dir and a symlink out of tmp/, to ../victim/s0. */
static void make_spew_dir(const char *name)
{
	int fd;

	if (mkdirat(tmpfd, name, 0700) != 0)
		BUG("tmpdir sweep: mkdir failed");
	fd = openat(tmpfd, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0 || mknodat(fd, "0", S_IFREG | 0600, 0) != 0 ||
	    mkdirat(fd, "d1", 0700) != 0 ||
	    symlinkat("../../victim/s0", fd, "2") != 0)
		BUG("tmpdir sweep: cannot fill a spew dir");
	close(fd);
}

/* mkdir @name in tmp/ with socket inodes s0 .. s<nr_socks - 1> inside. */
static void make_dir(const char *name, unsigned int nr_socks)
{
	unsigned int i;
	int fd;

	if (mkdirat(tmpfd, name, 0700) != 0)
		BUG("tmpdir sweep: mkdir failed");
	fd = openat(tmpfd, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0)
		BUG("tmpdir sweep: cannot open a test dir");
	for (i = 0; i < nr_socks; i++) {
		char sock[16];

		snprintf(sock, sizeof(sock), "s%u", i);
		if (mknodat(fd, sock, S_IFSOCK | 0600, 0) != 0)
			BUG("tmpdir sweep: cannot create a socket inode");
	}
	close(fd);
}

static void check(const struct expect *e, unsigned int nr)
{
	unsigned int i;

	for (i = 0; i < nr; i++) {
		struct stat st;
		bool present = fstatat(tmpfd, e[i].path, &st,
				       AT_SYMLINK_NOFOLLOW) == 0;

		if (present != e[i].present)
			BUG(e[i].why);
	}
}

/* rm -r @name under @parent, without following symlinks. */
static void remove_tree(int parent, const char *name)
{
	struct dirent *de;
	DIR *dir;
	int fd;

	if (unlinkat(parent, name, 0) == 0)
		return;
	fd = openat(parent, name,
		    O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	dir = fd < 0 ? NULL : fdopendir(fd);
	if (dir == NULL)
		BUG("tmpdir sweep: cannot open a test dir for cleanup");
	while ((de = readdir(dir)) != NULL) {
		if (strcmp(de->d_name, ".") != 0 && strcmp(de->d_name, "..") != 0)
			remove_tree(fd, de->d_name);
	}
	closedir(dir);
	if (unlinkat(parent, name, AT_REMOVEDIR) != 0)
		BUG("tmpdir sweep: cleanup failed");
}

/*
 * A tmp symlink planted in the launch directory: change_tmp_dir() must
 * neither chmod its target nor move into it.  In a child, so the test
 * keeps its cwd and the tmp/ it uses below.
 */
static void symlinked_tmp_refused(void)
{
	char base[] = "/tmp/trinity-tmpdir-link.XXXXXX";
	struct stat st;
	int status;
	pid_t pid;

	if (mkdtemp(base) == NULL)
		BUG("tmpdir link: cannot make the test dir");
	pid = fork();
	if (pid < 0)
		BUG("tmpdir link: fork failed");
	if (pid == 0) {
		if (chdir(base) != 0 || mkdir("target", 0700) != 0 ||
		    symlink("target", "tmp") != 0)
			_exit(3);
		change_tmp_dir();
		if (lstat("tmp", &st) != 0)
			_exit(2);	/* moved into the target */
		if (stat("target", &st) != 0 || (st.st_mode & 07777) != 0700)
			_exit(1);	/* chmod'ed the target */
		_exit(0);
	}
	if (waitpid_eintr(pid, &status, 0) != pid || !WIFEXITED(status) ||
	    WEXITSTATUS(status) == 3)
		BUG("tmpdir link: cannot set up the symlinked tmp");
	if (WEXITSTATUS(status) == 1)
		BUG("tmpdir link: a tmp symlink's target was chmod'ed");
	if (WEXITSTATUS(status) == 2)
		BUG("tmpdir link: moved into a tmp symlink's target");

	{
		char path[sizeof(base) + 8];

		snprintf(path, sizeof(path), "%s/tmp", base);
		unlink(path);
		snprintf(path, sizeof(path), "%s/target", base);
		rmdir(path);
		rmdir(base);
	}
}

/*
 * The scratch dirs of the childops that fill one with files, dirs and
 * symlinks: a dead run's are drained whole, by the uid its children ran
 * as and no other, and never through a symlink; a live pid's, our own, a
 * name that is not the prefix and a pid are not touched.  Both prefixes
 * are swept alike.
 */
static void scratch_dirs_are_drained(void)
{
	static const char *const prefixes[] = {
		"trinity-inodes-", "trinity-iouring-",
	};
	uid_t saved_uid = orig_uid, saved_nobody_uid = nobody_uid;
	unsigned int i;

	/* A root run's children are nobody, any other run's its own uid:
	 * here, either way, us. */
	orig_uid = geteuid();
	nobody_uid = geteuid();

	for (i = 0; i < ARRAY_SIZE(prefixes); i++) {
		const char *prefix = prefixes[i];
		char gone[48], theirs[48], live[48], self[48], link[48];
		char junk[48], gone_file[64], gone_dir[64], gone_link[64];
		char theirs_file[64];

		snprintf(gone, sizeof(gone), "%s%d", prefix, (int) dead_pid());
		make_spew_dir(gone);
		snprintf(gone_file, sizeof(gone_file), "%s/0", gone);
		snprintf(gone_dir, sizeof(gone_dir), "%s/d1", gone);
		snprintf(gone_link, sizeof(gone_link), "%s/2", gone);

		snprintf(theirs, sizeof(theirs), "%s%d", prefix, (int) dead_pid());
		make_spew_dir(theirs);
		snprintf(theirs_file, sizeof(theirs_file), "%s/0", theirs);

		/* pid 1 always exists: EPERM, when we are not root, still
		 * means live. */
		snprintf(live, sizeof(live), "%s1", prefix);
		make_spew_dir(live);
		snprintf(self, sizeof(self), "%s%d", prefix, (int) getpid());
		make_spew_dir(self);

		snprintf(link, sizeof(link), "%s%d", prefix, (int) dead_pid());
		if (symlinkat("../victim", tmpfd, link) != 0)
			BUG("tmpdir scratch sweep: cannot create a symlink");
		snprintf(junk, sizeof(junk), "%s%dx", prefix, (int) dead_pid());
		make_spew_dir(junk);

		/* Another uid's dir is not ours to empty. */
		orig_uid = geteuid() + 1;
		nobody_uid = geteuid() + 1;
		sweep_dead_pid_scratch_dirs(prefix);
		orig_uid = geteuid();
		nobody_uid = geteuid();
		{
			const struct expect foreign[] = {
				{ gone_file, true,
				  "tmpdir scratch sweep: emptied a dir our children do not own" },
				{ theirs_file, true,
				  "tmpdir scratch sweep: emptied a dir our children do not own" },
			};

			check(foreign, ARRAY_SIZE(foreign));
		}

		sweep_dead_pid_scratch_dirs(prefix);
		{
			const struct expect drained[] = {
				{ gone, false,
				  "tmpdir scratch sweep: kept a dead pid's spew dir" },
				{ theirs, false,
				  "tmpdir scratch sweep: kept a dead pid's spew dir" },
				{ gone_file, false,
				  "tmpdir scratch sweep: kept a file of a dead pid's dir" },
				{ gone_dir, false,
				  "tmpdir scratch sweep: kept a dir of a dead pid's dir" },
				{ gone_link, false,
				  "tmpdir scratch sweep: kept a symlink of a dead pid's dir" },
				{ "../victim/s0", true,
				  "tmpdir scratch sweep: followed a symlink in a spew dir" },
				{ link, true,
				  "tmpdir scratch sweep: removed a symlink named as a dir" },
				{ "../victim", true,
				  "tmpdir scratch sweep: followed a symlink named as a dir" },
			};
			char live_file[64], self_file[64], junk_file[64];
			struct expect kept[3];

			snprintf(live_file, sizeof(live_file), "%s/0", live);
			snprintf(self_file, sizeof(self_file), "%s/0", self);
			snprintf(junk_file, sizeof(junk_file), "%s/0", junk);
			kept[0] = (struct expect){ live_file, true,
				"tmpdir scratch sweep: touched a live pid's dir" };
			kept[1] = (struct expect){ self_file, true,
				"tmpdir scratch sweep: touched our own dir" };
			kept[2] = (struct expect){ junk_file, true,
				"tmpdir scratch sweep: matched junk after the pid" };
			check(drained, ARRAY_SIZE(drained));
			check(kept, ARRAY_SIZE(kept));
		}
	}

	orig_uid = saved_uid;
	nobody_uid = saved_nobody_uid;
}

void tmpdir_self_check(void);
void tmpdir_self_check(void)
{
	char base[] = "/tmp/trinity-tmpdir-test.XXXXXX";
	char gone[32], kept[32], self[32], link[32], file[32], junk[32];
	char other[32], kept_sock[40], kept_file[40], self_sock[40];
	char junk_sock[40], slot0[32], slot1[32], slotx[32], slot1x[32];
	pid_t pid;
	int cwd;

	symlinked_tmp_refused();

	cwd = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (cwd < 0 || mkdtemp(base) == NULL || chdir(base) != 0 ||
	    mkdir("tmp", 0700) != 0 || mkdir("victim", 0700) != 0 ||
	    mknod("victim/s0", S_IFSOCK | 0600, 0) != 0)
		BUG("tmpdir sweep: cannot set up the test tree");
	change_tmp_dir();
	tmpfd = open(trinity_tmpdir_abs(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (tmpfd < 0 || faccessat(tmpfd, "../victim", F_OK, 0) != 0)
		BUG("tmpdir sweep: trinity_tmpdir_abs() is not the test tmp/");

	/* The cwd is tmp/ now, so these names land in it. */
	if (make_scratch_dir("fresh") != NULL ||
	    make_scratch_dir("fresh") != NULL)
		BUG("tmpdir scratch: did not make or adopt our own dir");
	if (mknodat(tmpfd, "plain", S_IFREG | 0600, 0) != 0 ||
	    symlinkat("fresh", tmpfd, "link-to-fresh") != 0)
		BUG("tmpdir scratch: cannot create the decoys");
	if (make_scratch_dir("plain") == NULL)
		BUG("tmpdir scratch: adopted a plain file");
	if (make_scratch_dir("link-to-fresh") == NULL)
		BUG("tmpdir scratch: adopted a symlink to our dir");
	if (make_scratch_dir("missing/dir") == NULL)
		BUG("tmpdir scratch: made a dir under a missing parent");
	/* root owns "/": for anyone else it stands in for a planted dir. */
	if (geteuid() != 0 && make_scratch_dir("/") == NULL)
		BUG("tmpdir scratch: adopted another user's dir");

	snprintf(gone, sizeof(gone), "trinity-bind-%d", (int) dead_pid());
	make_dir(gone, 2);

	snprintf(kept, sizeof(kept), "trinity-bind-%d", (int) dead_pid());
	make_dir(kept, 1);
	snprintf(kept_sock, sizeof(kept_sock), "%s/s0", kept);
	snprintf(kept_file, sizeof(kept_file), "%s/keep", kept);
	if (mknodat(tmpfd, kept_file, S_IFREG | 0600, 0) != 0)
		BUG("tmpdir sweep: cannot create a plain file");

	/* pid 1 always exists: EPERM, when we are not root, still means live. */
	make_dir("trinity-bind-1", 1);

	snprintf(self, sizeof(self), "trinity-bind-%d", (int) getpid());
	make_dir(self, 1);
	snprintf(self_sock, sizeof(self_sock), "%s/s0", self);

	snprintf(link, sizeof(link), "trinity-bind-%d", (int) dead_pid());
	if (symlinkat("../victim", tmpfd, link) != 0)
		BUG("tmpdir sweep: cannot create a symlink");

	snprintf(file, sizeof(file), "trinity-bind-%d", (int) dead_pid());
	if (mknodat(tmpfd, file, S_IFREG | 0600, 0) != 0)
		BUG("tmpdir sweep: cannot create a plain file");

	snprintf(junk, sizeof(junk), "trinity-bind-%dx", (int) dead_pid());
	make_dir(junk, 1);
	snprintf(junk_sock, sizeof(junk_sock), "%s/s0", junk);

	snprintf(other, sizeof(other), "trinity-mount-%d", (int) dead_pid());
	make_dir(other, 0);

	sweep_dead_pid_dirs("trinity-bind-");

	{
		const struct expect bind_checks[] = {
			{ gone, false,
			  "tmpdir sweep: kept a dead pid's dir" },
			{ kept_sock, false,
			  "tmpdir sweep: kept a socket" },
			{ kept_file, true,
			  "tmpdir sweep: removed a file that is not a socket" },
			{ "trinity-bind-1/s0", true,
			  "tmpdir sweep: touched a live pid's dir" },
			{ self_sock, true,
			  "tmpdir sweep: touched our own dir" },
			{ link, true,
			  "tmpdir sweep: removed a symlink" },
			{ "../victim/s0", true,
			  "tmpdir sweep: followed a symlink" },
			{ file, true,
			  "tmpdir sweep: removed an entry that is not a dir" },
			{ junk_sock, true,
			  "tmpdir sweep: matched junk after the pid" },
			{ other, true,
			  "tmpdir sweep: swept another prefix" },
		};

		check(bind_checks, ARRAY_SIZE(bind_checks));
	}

	/*
	 * A pid that reads dead, then alive once the dir is open, went to a
	 * new run in between, and the dir and its sockets are that run's.
	 * Our own dir stands in, its first probe failed with ESRCH.
	 */
	fake_kill_probe_pid = getpid();
	fake_kill_probe_errno = ESRCH;
	fake_kill_probe_once = true;
	sweep_dead_pid_dirs("trinity-bind-");
	fake_kill_probe_once = false;
	fake_kill_probe_errno = 0;
	{
		const struct expect revived_checks[] = {
			{ self_sock, true,
			  "tmpdir sweep: unlinked a socket of a pid that came back" },
			{ self, true,
			  "tmpdir sweep: removed the dir of a pid that came back" },
		};

		check(revived_checks, ARRAY_SIZE(revived_checks));
	}

	/* mount's dirs carry a slot number after the pid. */
	pid = dead_pid();
	snprintf(slot0, sizeof(slot0), "trinity-mount-%d-0", (int) pid);
	snprintf(slot1, sizeof(slot1), "trinity-mount-%d-1", (int) pid);
	snprintf(slotx, sizeof(slotx), "trinity-mount-%d-x", (int) pid);
	snprintf(slot1x, sizeof(slot1x), "trinity-mount-%d-1x", (int) pid);
	make_dir(slot0, 0);
	make_dir(slot1, 0);
	make_dir(slotx, 0);
	make_dir(slot1x, 0);
	make_dir("trinity-mount-1-0", 0);

	sweep_dead_pid_dirs("trinity-mount-");

	{
		const struct expect mount_checks[] = {
			{ slot0, false,
			  "tmpdir sweep: kept a dead pid's slot dir" },
			{ slot1, false,
			  "tmpdir sweep: kept a dead pid's slot dir" },
			{ slotx, true,
			  "tmpdir sweep: took a slot that is not a number" },
			{ slot1x, true,
			  "tmpdir sweep: took a slot that is not a number" },
			{ "trinity-mount-1-0", true,
			  "tmpdir sweep: touched a live pid's slot dir" },
		};

		check(mount_checks, ARRAY_SIZE(mount_checks));
	}

	scratch_dirs_are_drained();

	close(tmpfd);
	if (fchdir(cwd) != 0)
		BUG("tmpdir sweep: cannot return to the starting directory");
	close(cwd);
	remove_tree(AT_FDCWD, base);
}
