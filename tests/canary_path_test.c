/*
 * Self-check for the canary pool (fds/canary.c) and its verifier childop
 * (childops/mm/pagecache-canary-check.c): the pool sits in the directory init
 * ran in, held open and named by absolute paths, so a child whose cwd a fuzzed
 * chdir() moved still opens its own files and reads no same-named file of the
 * new directory, and one whose root moved still finds them.  A canary/
 * init did not make, a symlink or another uid's dir, gets no pool.  Init
 * runs through the provider's hook, against fake object-pool hooks.  The
 * verifier's other arms are held to what they must do: every read path
 * reports a wrong byte at the end of a file, a file gone from the pool is
 * no corruption, and a pool cut short by a file init could not make is read
 * as far as it goes.
 */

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

#include "canary.h"
#include "child.h"
#include "debug.h"		/* BUG */
#include "fake_objects.h"	/* fake_get_objhead, fake_{alloc,add}_object */
#include "fake_parent.h"	/* fake_output_log */
#include "fd.h"
#include "fds/fds-internal.h"	/* fd_providers */
#include "list.h"
#include "objects.h"
#include "rnd.h"			/* rnd_state */
#include "shm.h"
#include "tmpdir.h"
#include "utils-macros.h"	/* ARRAY_SIZE */

/* Verifier passes per case: enough that a case which must see corruption
 * cannot miss it by the luck of the read-path draw. */
#define NR_VERIFY	64

/* Nested directories that take the cwd past what getcwd() can name. */
#define DEEP_NAME_LEN	100
#define DEEP_LEVELS	(PATH_MAX / (DEEP_NAME_LEN + 1) + 2)

/* geteuid() stand-in: the real call unless a case sets a uid other than
 * ours, under which a canary/ we made is another uid's.  scratch_block_test.c
 * sets it for the scratch-block/ it makes. */
uid_t fake_euid = (uid_t) -1;

uid_t __real_geteuid(void);
uid_t __wrap_geteuid(void);
uid_t __wrap_geteuid(void)
{
	return fake_euid != (uid_t) -1 ? fake_euid : __real_geteuid();
}

static struct object objs[NR_CANARY_FILES];
static unsigned int nr_objs;
static struct objhead fake_head;
static struct childdata fake_child;
static const char *case_name;
static unsigned int failed;

/* Owned by child/child-altop-score.c in production, where it feeds the op's
 * score; xattr_thrash_test.c and pagemap_wp_scan_test.c read what the ops
 * report.  An op outside the enum is no one's to score. */
unsigned long fake_direct_syscalls[NR_CHILD_OP_TYPES];

void childop_direct_syscalls_add(enum child_op_type op, unsigned long n)
{
	if ((int)op < 0 || op >= NR_CHILD_OP_TYPES)
		BUG("canary path: a childop scored its syscalls under an op outside the enum");
	fake_direct_syscalls[op] += n;
}

static struct objhead *head_hook(enum obj_scope scope, enum objecttype type)
{
	(void)scope;
	(void)type;
	return &fake_head;
}

/* Zeroed, as alloc_object() hands them out. */
static struct object *alloc_hook(void)
{
	if (nr_objs == ARRAY_SIZE(objs))
		BUG("canary path: the pool allocated more objects than it has files");
	memset(&objs[nr_objs], 0, sizeof(objs[nr_objs]));
	return &objs[nr_objs++];
}

static bool add_hook(struct object *obj, enum obj_scope scope,
		     enum objecttype type)
{
	(void)obj;
	(void)scope;
	(void)type;
	return true;
}

static void expect(bool ok, const char *what, unsigned long got)
{
	if (ok)
		return;
	fprintf(stderr, "canary path: %s: %s (got %lu)\n", case_name, what, got);
	failed++;
}

/* Run the provider's init hook as open_fds() does, against the fake hooks. */
static int run_init(int (*init)(void))
{
	int ok;

	fake_get_objhead = head_hook;
	fake_alloc_object = alloc_hook;
	fake_add_object = add_hook;
	ok = init();
	fake_get_objhead = NULL;
	fake_alloc_object = NULL;
	fake_add_object = NULL;
	return ok;
}

/* Close the fds a pool published, and let the next init start over. */
static void release_pool(void)
{
	unsigned int i;

	for (i = 0; i < nr_objs; i++)
		close(objs[i].fileobj.fd);
	nr_objs = 0;
}

/* Run the verifier @passes times, and count the passes that opened a file
 * and the corruptions it reported. */
static void run_verifier(unsigned int passes, unsigned long *opened,
			 unsigned long *corrupt)
{
	const enum child_op_type op = CHILD_OP_PAGECACHE_CANARY_CHECK;
	unsigned long opened_before = shm->stats.childop.setup_accepted[op];
	unsigned long corrupt_before =
		shm->stats.diag.pagecache_canary_corrupt_caught;
	unsigned int i;

	fake_child.op_type = op;
	for (i = 0; i < passes; i++)
		pagecache_canary_check(&fake_child);

	*opened = shm->stats.childop.setup_accepted[op] - opened_before;
	*corrupt = shm->stats.diag.pagecache_canary_corrupt_caught -
		   corrupt_before;
}

/*
 * Bring the pool up with @run as the cwd, and check where it landed and that
 * a child moved away by a chdir() still reaches it.  @away has no canary/ in
 * it, @decoy holds one.  @in_tmp_dir says whether @run is trinity_tmpdir_abs().
 */
static void check_pool(int (*init)(void), const char *run, const char *away,
		       const char *decoy, bool in_tmp_dir)
{
	char cwd[PATH_MAX], want[PATH_MAX + sizeof("/canary/")];
	char moved[PATH_MAX + sizeof("/canary.moved")];
	unsigned long opened, corrupt;
	unsigned int i, bad = 0;

	if (chdir(run) != 0 || getcwd(cwd, sizeof(cwd)) == NULL)
		BUG("canary path: cannot enter the run directory");
	if ((strcmp(cwd, trinity_tmpdir_abs()) == 0) != in_tmp_dir)
		BUG("canary path: the run directory is not set up as the case says");

	if (!run_init(init) || canary_pool_size() != NR_CANARY_FILES)
		BUG("canary path: the pool did not come up");

	/* In the directory init ran in, the tmp dir when there is one. */
	snprintf(want, sizeof(want), "%s/canary/", cwd);
	for (i = 0; i < NR_CANARY_FILES; i++) {
		if (strncmp(canary_file_get(i)->path, want, strlen(want)) != 0)
			bad++;
	}
	expect(bad == 0, "pool paths outside canary/ of the init directory", bad);

	/* A directory with no canary/ in it: the files must still be found. */
	if (chdir(away) != 0)
		BUG("canary path: cannot enter the other directory");
	run_verifier(NR_VERIFY, &opened, &corrupt);
	expect(opened == NR_VERIFY,
	       "passes that could not open a pool file after a chdir",
	       NR_VERIFY - opened);

	/* The pool's directory held open, and safe from a fuzzed close:
	 * with canary/ moved, so its absolute paths name nothing, as after
	 * a chroot, the files are still found through it. */
	expect(canary_dir_fd() >= 0 && fd_is_protected(canary_dir_fd()),
	       "a pool directory not held open, or not protected", 1);
	snprintf(moved, sizeof(moved), "%s/canary.moved", cwd);
	want[strlen(want) - 1] = '\0';
	if (rename(want, moved) != 0)
		BUG("canary path: cannot move the pool's directory");
	run_verifier(NR_VERIFY, &opened, &corrupt);
	expect(opened == NR_VERIFY,
	       "passes that could not open a pool file once its directory moved",
	       NR_VERIFY - opened);
	if (rename(moved, want) != 0)
		BUG("canary path: cannot move the pool's directory back");

	/* A directory holding canary/<idx> files of the right sizes and the
	 * wrong bytes: none of them is the pool's. */
	if (chdir(decoy) != 0)
		BUG("canary path: cannot enter the decoy directory");
	for (i = 0; i < NR_CANARY_FILES; i++) {
		char name[16];
		int fd;

		snprintf(name, sizeof(name), "canary/%u", i);
		fd = open(name, O_WRONLY | O_CREAT | O_TRUNC, 0644);
		if (fd < 0 || ftruncate(fd, canary_file_get(i)->size) != 0)
			BUG("canary path: cannot make the decoy files");
		close(fd);
	}
	run_verifier(NR_VERIFY, &opened, &corrupt);
	expect(corrupt == 0,
	       "corruption reported from a file of the new directory", corrupt);

	/* The oracle still catches what it exists to catch: a pool file whose
	 * first byte is wrong, seen from a directory the child moved to. */
	if (chdir(run) != 0)
		BUG("canary path: cannot return to the run directory");
	for (i = 0; i < NR_CANARY_FILES; i++) {
		unsigned char wrong = canary_expected_byte(i, 0) ^ 0xff;
		int fd = open(canary_file_get(i)->path, O_WRONLY);

		if (fd < 0 || pwrite(fd, &wrong, 1, 0) != 1)
			BUG("canary path: cannot corrupt a pool file");
		close(fd);
	}
	if (chdir(away) != 0)
		BUG("canary path: cannot enter the other directory");
	run_verifier(NR_VERIFY, &opened, &corrupt);
	expect(corrupt > 0,
	       "no corruption reported for pool files with a wrong byte, "
	       "after a chdir", corrupt);

	release_pool();
}

/*
 * A cwd getcwd() cannot name: init has nothing to anchor the pool at, so it
 * must fail without creating one, not store a path relative to it.
 */
static void check_unnameable_cwd(int (*init)(void))
{
	char name[DEEP_NAME_LEN + 1], path[16], cwd[PATH_MAX];
	struct stat st;
	unsigned int i;
	int ok;

	memset(name, 'd', DEEP_NAME_LEN);
	name[DEEP_NAME_LEN] = '\0';
	for (i = 0; i < DEEP_LEVELS; i++) {
		if (mkdir(name, 0700) != 0 || chdir(name) != 0)
			BUG("canary path: cannot make the deep directories");
	}
	if (getcwd(cwd, sizeof(cwd)) != NULL)
		BUG("canary path: getcwd() still names the deep directory");

	ok = run_init(init);
	expect(!ok, "init succeeded in a cwd getcwd() cannot name", ok);
	expect(canary_pool_size() == 0,
	       "files in a pool built in a cwd getcwd() cannot name",
	       canary_pool_size());
	expect(stat("canary", &st) != 0,
	       "a canary/ made in a cwd getcwd() cannot name", 1);

	/* Whatever a pool built here left behind goes before the climb. */
	for (i = 0; i < NR_CANARY_FILES; i++) {
		snprintf(path, sizeof(path), "canary/%u", i);
		unlink(path);
	}
	rmdir("canary");
	for (i = 0; i < DEEP_LEVELS; i++) {
		if (chdir("..") != 0 || rmdir(name) != 0)
			BUG("canary path: cannot remove the deep directories");
	}
	release_pool();
}

/*
 * A canary/ already in the run directory that init did not make, which a
 * local user can leave in a world-writable tmp/: a symlink, or a dir of
 * another uid's.  A root parent would create and truncate the pool files
 * wherever it leads, so init must build no pool through it.
 */
static void check_planted_dir(int (*init)(void))
{
	struct stat st;
	int ok, fd;

	if (mkdir("planted", 0700) != 0 || chdir("planted") != 0 ||
	    mkdir("victim", 0700) != 0)
		BUG("canary path: cannot set up the planted directory");
	fd = open("victim/0", O_WRONLY | O_CREAT | O_EXCL, 0600);
	if (fd < 0 || write(fd, "x", 1) != 1 ||
	    symlink("victim", "canary") != 0)
		BUG("canary path: cannot plant a symlink as canary/");
	close(fd);

	ok = run_init(init);
	expect(!ok, "init took a symlink planted as canary/", ok);
	expect(stat("victim/0", &st) == 0 && st.st_size == 1,
	       "a file rewritten through a symlink planted as canary/", 1);
	expect(stat("victim/1", &st) != 0,
	       "a file created through a symlink planted as canary/", 1);
	release_pool();

	if (unlink("canary") != 0 || rename("victim", "canary") != 0)
		BUG("canary path: cannot plant a dir as canary/");
	fake_euid = __real_geteuid() + 1;
	ok = run_init(init);
	fake_euid = (uid_t) -1;
	expect(!ok, "init took a canary/ another uid owns", ok);
	expect(stat("canary/0", &st) == 0 && st.st_size == 1,
	       "a file rewritten in a canary/ another uid owns", 1);
	release_pool();

	if (chdir("..") != 0)
		BUG("canary path: cannot leave the planted directory");
}

/* The read paths pagecache_canary_check() draws from, as it names them in the
 * corruption it logs. */
static const char *const read_paths[] = {
	"read", "pread", "readv", "mmap", "splice", "sendfile",
};

/* Passes to wait for every read path to have been drawn: the draw is
 * uniform, bar the O_DIRECT opens that fall back to read for two of them. */
#define MAX_READ_PATH_PASSES	4000

/*
 * A wrong byte at the very end of every pool file, which only a read that
 * goes all the way sees, is reported through each of the six read paths.
 */
static void check_every_read_path(void)
{
	const unsigned int all = (1U << ARRAY_SIZE(read_paths)) - 1;
	unsigned int seen = 0, passes = 0, i;

	for (i = 0; i < canary_pool_size(); i++) {
		const struct canary_file_info *info = canary_file_get(i);
		unsigned char wrong =
			canary_expected_byte(i, (off_t)(info->size - 1)) ^ 0xff;
		int fd = open(info->path, O_WRONLY);

		if (fd < 0 || pwrite(fd, &wrong, 1, (off_t)(info->size - 1)) != 1)
			BUG("canary path: cannot corrupt the end of a pool file");
		close(fd);
	}

	fake_child.op_type = CHILD_OP_PAGECACHE_CANARY_CHECK;
	while (seen != all && passes++ < MAX_READ_PATH_PASSES) {
		char path[16];
		const char *at;

		fake_output_log[0] = '\0';
		pagecache_canary_check(&fake_child);
		at = strstr(fake_output_log, "read_path=");
		if (at == NULL || sscanf(at, "read_path=%15s", path) != 1)
			continue;
		for (i = 0; i < ARRAY_SIZE(read_paths); i++) {
			if (strcmp(path, read_paths[i]) == 0)
				seen |= 1U << i;
		}
	}
	fake_output_log[0] = '\0';
	expect(seen == all,
	       "read paths that never reported a wrong last byte (bitmask)",
	       all & ~seen);
}

/*
 * A sibling's truncate to a length that is no page multiple leaves the file's
 * last page mapped with zeros past the new end, which is no corruption and
 * must not be reported as one by the mmap walk.  What the file still holds is
 * walked, so a wrong byte in it is.
 */
#define CUT_BYTES	700

static void check_cut_file(void)
{
	unsigned long opened, corrupt;
	unsigned int seen = 0, passes = 0, i;

	for (i = 0; i < canary_pool_size(); i++) {
		const struct canary_file_info *info = canary_file_get(i);

		if (truncate(info->path, (off_t)(info->size - CUT_BYTES)) != 0)
			BUG("canary path: cannot cut a pool file");
	}
	run_verifier(8 * NR_VERIFY, &opened, &corrupt);
	expect(corrupt == 0,
	       "corruption reported for files cut to no page multiple", corrupt);

	for (i = 0; i < canary_pool_size(); i++) {
		const struct canary_file_info *info = canary_file_get(i);
		off_t last = (off_t)(info->size - CUT_BYTES - 1);
		unsigned char wrong = canary_expected_byte(i, last) ^ 0xff;
		int fd = open(info->path, O_WRONLY);

		if (fd < 0 || pwrite(fd, &wrong, 1, last) != 1)
			BUG("canary path: cannot corrupt the end of a cut file");
		close(fd);
	}
	fake_child.op_type = CHILD_OP_PAGECACHE_CANARY_CHECK;
	while (!seen && passes++ < MAX_READ_PATH_PASSES) {
		fake_output_log[0] = '\0';
		pagecache_canary_check(&fake_child);
		seen = strstr(fake_output_log, "read_path=mmap") != NULL;
	}
	fake_output_log[0] = '\0';
	expect(seen, "mmap passes that missed a wrong byte before the cut end", 1);
}

/*
 * A pool file that is no longer there, as when a sibling removes it, costs
 * the pass that drew it its work and nothing else: no corruption is reported.
 */
static void check_missing_file(void)
{
	const struct canary_file_info *info = canary_file_get(2);
	unsigned long opened, corrupt;

	if (info == NULL || unlink(info->path) != 0)
		BUG("canary path: cannot remove a pool file");
	run_verifier(4 * NR_VERIFY, &opened, &corrupt);
	expect(opened > 0 && opened < 4 * NR_VERIFY,
	       "passes that opened a file with one gone from the pool", opened);
	expect(corrupt == 0, "corruption reported for a pool file that is gone",
	       corrupt);
}

/*
 * An op_type a stray write has put outside the enum indexes no stats array
 * and scores nothing: the childop stats are as they were.
 */
static void check_op_outside_the_enum(void)
{
	static const enum child_op_type outside[] = {
		NR_CHILD_OP_TYPES, (enum child_op_type)-1,
	};
	struct childop_stats before;
	unsigned int i, j;

	memcpy(&before, &shm->stats.childop, sizeof(before));
	for (i = 0; i < ARRAY_SIZE(outside); i++) {
		fake_child.op_type = outside[i];
		for (j = 0; j < NR_VERIFY; j++)
			pagecache_canary_check(&fake_child);
	}
	expect(memcmp(&before, &shm->stats.childop, sizeof(before)) == 0,
	       "childop stats written for an op_type outside the enum", 1);
}

/* The verifier's arms, each against a pool made afresh. */
static void check_verifier_arms(int (*init)(void), const char *run)
{
	static const struct {
		const char *name;
		void (*check)(void);
	} arms[] = {
		{ "every read path, at the end of a file", check_every_read_path },
		{ "a file cut to no page multiple", check_cut_file },
		{ "a file gone from the pool", check_missing_file },
		{ "an op_type outside the enum", check_op_outside_the_enum },
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(arms); i++) {
		if (chdir(run) != 0)
			BUG("canary path: cannot enter the run directory");
		case_name = arms[i].name;
		if (!run_init(init) || canary_pool_size() != NR_CANARY_FILES)
			BUG("canary path: the pool did not come up");
		arms[i].check();
		release_pool();
	}
}

/*
 * A file in init's way ends the pool where it stands: the files before it
 * are the pool, with the sizes and names they were made with, none after it
 * is handed out, and the verifier reads what there is.
 */
static void check_partial_pool(int (*init)(void))
{
	const unsigned int stop = 5;
	unsigned long opened, corrupt;
	unsigned int i;
	int ok;

	if (mkdir("partial", 0700) != 0 || chdir("partial") != 0 ||
	    mkdir("canary", 0700) != 0 || mkdir("canary/5", 0700) != 0)
		BUG("canary path: cannot set up the partial pool's directory");

	ok = run_init(init);
	expect(ok, "init failed with a file in its way past the first few", ok);
	expect(canary_pool_size() == stop,
	       "files in a pool cut short at file 5", canary_pool_size());
	expect(nr_objs == stop,
	       "objects pooled for a pool cut short at file 5", nr_objs);
	for (i = 0; i < NR_CANARY_FILES; i++) {
		const struct canary_file_info *info = canary_file_get(i);
		struct stat st;

		if (i >= stop) {
			expect(info == NULL,
			       "a record handed out past the end of a pool", i);
			continue;
		}
		expect(info != NULL && info->idx == i &&
		       stat(info->path, &st) == 0 &&
		       (size_t)st.st_size == info->size &&
		       objs[i].fileobj.filename == info->path,
		       "a pool record that does not match its file", i);
	}
	run_verifier(NR_VERIFY, &opened, &corrupt);
	expect(opened == NR_VERIFY, "passes that could not open a file of the short pool",
	       NR_VERIFY - opened);
	expect(corrupt == 0, "corruption reported in the short pool", corrupt);
	release_pool();

	if (chdir("..") != 0)
		BUG("canary path: cannot leave the partial pool's directory");
}

static int remove_entry(const char *path, const struct stat *sb, int type,
			struct FTW *ftw)
{
	(void)sb;
	(void)type;
	(void)ftw;
	return remove(path);
}

void canary_path_self_check(void);
void canary_path_self_check(void)
{
	char base[] = "/tmp/trinity-canary-test.XXXXXX";
	char away[sizeof(base) + sizeof("/away")];
	char decoy[sizeof(base) + sizeof("/decoy")];
	char launch[sizeof(base) + sizeof("/launch")];
	int (*init)(void) = NULL;
	struct list_head *node;
	uint64_t state;
	int cwd;

	cwd = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (cwd < 0 || mkdtemp(base) == NULL || chdir(base) != 0 ||
	    mkdir("tmp", 0700) != 0 || mkdir("away", 0700) != 0 ||
	    mkdir("decoy", 0700) != 0 || mkdir("decoy/canary", 0700) != 0 ||
	    mkdir("launch", 0700) != 0)
		BUG("canary path: cannot set up the test tree");
	snprintf(away, sizeof(away), "%s/away", base);
	snprintf(decoy, sizeof(decoy), "%s/decoy", base);
	snprintf(launch, sizeof(launch), "%s/launch", base);

	list_for_each(node, &fd_providers->list) {
		struct fd_provider *prov = (struct fd_provider *) node;

		if (strcmp(prov->name, "canary") == 0)
			init = prov->init;
	}
	if (init == NULL)
		BUG("canary path: the canary provider is not registered");

	case_name = "cwd past what getcwd() names";
	check_unnameable_cwd(init);

	case_name = "a canary/ init did not make";
	check_planted_dir(init);

	/* main() has moved into tmp/ by the time open_fds() runs. */
	change_tmp_dir();
	case_name = "with a tmp/ dir";
	check_pool(init, trinity_tmpdir_abs(), away, decoy, true);

	/* No tmp/ here: change_tmp_dir() leaves the cwd alone, and
	 * trinity_tmpdir_abs() keeps naming the dir above, standing in for the
	 * fixed /tmp a run that never had one gets.  The pool stays in the cwd. */
	if (chdir(launch) != 0)
		BUG("canary path: cannot enter the launch directory");
	change_tmp_dir();
	case_name = "without a tmp/ dir";
	check_pool(init, launch, away, decoy, false);

	/* The arms below draw from the suite's one stream, as many times as
	 * they need; the checks after this one keep the draws they would have
	 * had without them. */
	state = rnd_state;
	check_verifier_arms(init, launch);

	if (chdir(launch) != 0)
		BUG("canary path: cannot enter the launch directory");
	case_name = "a pool cut short";
	check_partial_pool(init);
	rnd_state = state;

	if (fchdir(cwd) != 0)
		BUG("canary path: cannot return to the starting directory");
	close(cwd);
	fake_output_log[0] = '\0';
	if (nftw(base, remove_entry, 16, FTW_DEPTH | FTW_PHYS) != 0)
		BUG("canary path: cannot remove the test tree");

	if (failed != 0)
		BUG("canary path: a check failed");
}
