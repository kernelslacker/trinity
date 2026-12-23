/*
 * Self-check for scope_can_delegate() (utils/self_cgroup_delegation.c).
 * Split mode moves trinity-main out of its scope and enables +memory in
 * the scope's subtree_control, which hands the controller to every cgroup
 * under the scope and bars processes from it.  So the scope has to be
 * trinity's alone: the memory controller available, subtree_control
 * writable, no process but trinity-main in it, and no cgroup under it but
 * the container the caller has just made.  The scopes here are directories
 * of the control files the probe reads.
 */

#include <ftw.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "debug.h"		/* BUG */
#include "pids.h"		/* mypid */
#include "utils/self-cgroup-internal.h"

#include "fake_parent.h"

/* Write @text to @name in the scope at @dir, or leave @name out. */
static void scope_file(const char *dir, const char *name, const char *text)
{
	char path[PATH_MAX];
	FILE *f;

	snprintf(path, sizeof(path), "%s/%s", dir, name);
	if (text == NULL) {
		unlink(path);
		return;
	}
	f = fopen(path, "w");
	if (f == NULL || fputs(text, f) == EOF || fclose(f) != 0)
		BUG("self cgroup: cannot write a scope's control file");
}

static int remove_entry(const char *path, const struct stat *sb, int type,
			struct FTW *ftw)
{
	(void)sb;
	(void)type;
	(void)ftw;
	return remove(path);
}

/* A scope that is trinity's alone, with the container the caller made. */
static void make_solo_scope(const char *dir)
{
	char procs[32];

	snprintf(procs, sizeof(procs), "%d\n", (int) mypid());
	scope_file(dir, "cgroup.controllers", "cpu io memory pids\n");
	scope_file(dir, "cgroup.subtree_control", "\n");
	scope_file(dir, "cgroup.procs", procs);
	scope_file(dir, "cgroup.stat",
		   "nr_descendants 1\nnr_dying_descendants 0\n");
}

static void expect_delegate(const char *dir, bool want, const char *why)
{
	if (scope_can_delegate(dir) != want)
		BUG(why);
}

void self_cgroup_delegation_self_check(void);
void self_cgroup_delegation_self_check(void)
{
	char dir[] = "/tmp/trinity-scope-test.XXXXXX";
	char procs[64];

	fake_parent_reset();
	if (mkdtemp(dir) == NULL)
		BUG("self cgroup: cannot make a test scope");

	make_solo_scope(dir);
	expect_delegate(dir, true,
			"self cgroup: refused a scope that is trinity's alone");

	/* A sibling of the container: +memory here would reach it. */
	scope_file(dir, "cgroup.stat",
		   "nr_descendants 2\nnr_dying_descendants 0\n");
	expect_delegate(dir, false,
			"self cgroup: carved a subtree out of a scope with another cgroup under it");

	/* A grandchild counts: nr_descendants covers the whole subtree. */
	scope_file(dir, "cgroup.stat",
		   "nr_descendants 3\nnr_dying_descendants 0\n");
	expect_delegate(dir, false,
			"self cgroup: carved a subtree out of a scope with a nested cgroup");

	/* The count cannot be read: nothing says the scope is ours alone. */
	scope_file(dir, "cgroup.stat", NULL);
	expect_delegate(dir, false,
			"self cgroup: carved a subtree out of a scope it could not count");
	scope_file(dir, "cgroup.stat", "nr_dying_descendants 0\n");
	expect_delegate(dir, false,
			"self cgroup: carved a subtree out of a scope with no descendant count");

	/* What the probe asked before the count still holds. */
	make_solo_scope(dir);
	snprintf(procs, sizeof(procs), "%d\n%d\n", (int) mypid(),
		 (int) mypid() + 1);
	scope_file(dir, "cgroup.procs", procs);
	expect_delegate(dir, false,
			"self cgroup: carved a subtree out of a scope another process is in");

	make_solo_scope(dir);
	scope_file(dir, "cgroup.controllers", "cpu io pids\n");
	expect_delegate(dir, false,
			"self cgroup: carved a subtree out of a scope with no memory controller");

	if (nftw(dir, remove_entry, 16, FTW_DEPTH | FTW_PHYS) != 0)
		BUG("self cgroup: cannot remove the test scope");
	fake_parent_reset();
}
