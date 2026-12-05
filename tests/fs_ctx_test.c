/*
 * Self-check for the filesystem contexts fsconfig and fsmount are handed
 * (fds/fs_ctx.c): the typed-fd pick gives out the parent's contexts
 * alone, so each sanitiser swaps in one the child opened itself on a coin
 * flip, and never one whose fd is gone.  fsconfig draws overlayfs's own
 * keys and values for a context fsopen made for "overlay", and for no
 * other, and fsopen names overlay now and then.
 */

#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "debug.h"		/* BUG */
#include "fake_objects.h"	/* fake_get_objhead */
#include "fstype.h"		/* FSTYPE_NAME_BUFSZ */
#include "kernel/mount.h"	/* FSCONFIG_SET_FLAG, ... */
#include "objects.h"
#include "syscall.h"
#include "syscalls/syscalls.h"	/* syscall_fsconfig, syscall_fsmount */
#include "utils-macros.h"	/* ARRAY_SIZE */

extern int fake_random_fd;	/* fake_stubs.c */
extern struct object *(*fake_find_local_object_by_fd)(enum objecttype type,
						       int fd);	/* fake_objects.c */

/*
 * syscalls/fs/mount/mount.c, which makes the sacrificial mount dirs, is
 * not linked: the layer every pick names is this one.
 */
static char layer_dir[] = ".";

int make_sacrificial_mount_paths(void);
int make_sacrificial_mount_paths(void)
{
	return 0;
}

char *pick_sacrificial_target(void);
char *pick_sacrificial_target(void)
{
	return layer_dir;
}

#define PARENTS_FD	50
#define OWN_FD		61
#define PICKS		64

static struct objhead own_head;
static struct object own;
static struct object *own_array[1];

static struct objhead *own_pool(enum obj_scope scope, enum objecttype type)
{
	if (scope == OBJ_LOCAL && type == OBJ_FD_FS_CTX)
		return &own_head;
	return NULL;
}

/* Over PICKS calls of @entry's sanitiser on the parent's context, how
 * many leave it there and how many take the child's own; anything else
 * is a bug. */
static void picks(const struct syscallentry *entry, unsigned int *parents,
		  unsigned int *owns)
{
	struct syscallrecord rec;
	unsigned int k;

	*parents = 0;
	*owns = 0;
	for (k = 0; k < PICKS; k++) {
		memset(&rec, 0, sizeof(rec));
		rec.a1 = PARENTS_FD;
		entry->sanitise(&rec);
		if (rec.a1 == PARENTS_FD) {
			(*parents)++;
		} else if (rec.a1 == OWN_FD) {
			(*owns)++;
		} else {
			fprintf(stderr, "\n    %s handed fd %lu\n",
				entry->name, rec.a1);
			BUG("fs_ctx: a sanitiser handed out a context no pool holds");
		}
	}
}

static struct object *own_by_fd(enum objecttype type, int fd)
{
	if (type == OBJ_FD_FS_CTX && fd == OWN_FD && own_head.num_entries)
		return &own;
	return NULL;
}

static void swaps_in_own(const struct syscallentry *entry)
{
	unsigned int parents, owns;

	own.fsctxobj.fd = OWN_FD;
	own_head.num_entries = 1;
	picks(entry, &parents, &owns);
	if (parents == 0 || owns == 0) {
		fprintf(stderr, "\n    %s: parent's %u, own %u\n",
			entry->name, parents, owns);
		BUG("fs_ctx: a sanitiser passed over the parent's context or the child's own");
	}

	/* A context whose fd is gone is never handed out. */
	own.fsctxobj.fd = -1;
	picks(entry, &parents, &owns);
	if (parents != PICKS)
		BUG("fs_ctx: a sanitiser handed out a context whose fd is gone");

	/* Nor is anything when the child opened none. */
	own.fsctxobj.fd = OWN_FD;
	own_head.num_entries = 0;
	picks(entry, &parents, &owns);
	if (parents != PICKS)
		BUG("fs_ctx: a sanitiser took a context from an empty pool");
}

static const char *const ovl_flags[] = {
	"default_permissions", "userxattr", "volatile",
	"override_creds", "nooverride_creds",
};

static const struct {
	const char *key;
	const char *values;	/* each between spaces */
} ovl_enums[] = {
	{ "redirect_dir", " off follow followdata nofollow on " },
	{ "index", " on off " },
	{ "uuid", " off null auto on " },
	{ "nfs_export", " on off " },
	{ "xino", " off auto on " },
	{ "metacopy", " on off " },
	{ "verity", " off on require " },
	{ "fsync", " volatile auto strict " },
};

static bool is_ovl_flag(const char *key)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(ovl_flags); i++) {
		if (strcmp(key, ovl_flags[i]) == 0)
			return true;
	}
	return false;
}

/* The values @key takes, between spaces, or NULL when it is no enum of
 * overlay's. */
static const char *ovl_enum_values(const char *key)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(ovl_enums); i++) {
		if (strcmp(key, ovl_enums[i].key) == 0)
			return ovl_enums[i].values;
	}
	return NULL;
}

static bool is_ovl_layer(const char *key, bool by_fd)
{
	return strcmp(key, "lowerdir+") == 0 || strcmp(key, "datadir+") == 0 ||
	       (!by_fd && strcmp(key, "lowerdir") == 0);
}

struct ovl_seen {
	unsigned int flags, enums, layers_by_name, layers_by_fd;
};

/* What fsconfig's sanitiser drew from overlay's vocabulary over @calls
 * calls on the child's own context, the one typed @fstype; a value no
 * key of overlay's takes is a bug. */
static void ovl_draws(const char *fstype, unsigned int calls,
		      struct ovl_seen *seen)
{
	struct syscallrecord rec;
	unsigned int k;

	snprintf(own.fsctxobj.fstype, sizeof(own.fsctxobj.fstype), "%s",
		 fstype);
	own.fsctxobj.fd = OWN_FD;
	own_head.num_entries = 1;
	memset(seen, 0, sizeof(*seen));
	for (k = 0; k < calls; k++) {
		const char *key, *val, *values;
		char word[40];

		memset(&rec, 0, sizeof(rec));
		rec.a1 = OWN_FD;
		syscall_fsconfig.sanitise(&rec);
		key = (const char *) rec.a3;
		val = (const char *) rec.a4;
		if (key != NULL && rec.a2 == FSCONFIG_SET_FLAG &&
		    is_ovl_flag(key))
			seen->flags++;
		if (key != NULL && rec.a2 == FSCONFIG_SET_STRING && val != NULL) {
			values = ovl_enum_values(key);
			snprintf(word, sizeof(word), " %s ", val);
			if (values != NULL && strstr(values, word) == NULL) {
				fprintf(stderr, "\n    %s=%s\n", key, val);
				BUG("fs_ctx: an overlay enum took a value it refuses");
			}
			if (values != NULL)
				seen->enums++;
			if (is_ovl_layer(key, false)) {
				if (strcmp(val, layer_dir) != 0)
					BUG("fs_ctx: an overlay layer named no layer dir");
				seen->layers_by_name++;
			}
		}
		if (key != NULL && rec.a2 == FSCONFIG_SET_FD &&
		    strcmp(key, "lowerdir") == 0)
			BUG("fs_ctx: lowerdir, which takes a name alone, got an fd");
		if (key != NULL && rec.a2 == FSCONFIG_SET_FD &&
		    is_ovl_layer(key, true)) {
			struct stat st;

			if (fstat((int) rec.a5, &st) != 0 || !S_ISDIR(st.st_mode))
				BUG("fs_ctx: an overlay layer fd is no directory");
			syscall_fsconfig.cleanup(&rec);
			if (fcntl((int) rec.a5, F_GETFD) != -1)
				BUG("fs_ctx: an overlay layer fd outlived its call");
			seen->layers_by_fd++;
			continue;
		}
		syscall_fsconfig.cleanup(&rec);
	}
}

/* An overlay context draws each part of overlay's vocabulary, and a
 * tmpfs context none of it. */
static void overlay_vocabulary(void)
{
	struct ovl_seen seen;

	if (syscall_fsconfig.cleanup == NULL)
		BUG("fs_ctx: fsconfig opens layer fds with no cleanup to close them");
	ovl_draws("overlay", 1024, &seen);
	if (seen.flags == 0 || seen.enums == 0 || seen.layers_by_name == 0 ||
	    seen.layers_by_fd == 0) {
		fprintf(stderr, "\n    flags %u enums %u layers %u by fd %u\n",
			seen.flags, seen.enums, seen.layers_by_name,
			seen.layers_by_fd);
		BUG("fs_ctx: an overlay context passed over part of overlay's keys");
	}

	ovl_draws("tmpfs", 1024, &seen);
	if (seen.flags || seen.enums || seen.layers_by_name || seen.layers_by_fd)
		BUG("fs_ctx: a tmpfs context drew overlay's keys");
	memset(own.fsctxobj.fstype, 0, sizeof(own.fsctxobj.fstype));
}

/*
 * fsopen names overlayfs on some calls and leaves the pool's name on the
 * rest, and writes nothing when the name buffer could not be had.
 */
static void fsopen_names_overlay_at_times(void)
{
	static char name[FSTYPE_NAME_BUFSZ];
	struct syscallrecord rec;
	unsigned int k, overlays = 0;

	for (k = 0; k < 256; k++) {
		snprintf(name, sizeof(name), "tmpfs");
		memset(&rec, 0, sizeof(rec));
		rec.a1 = (unsigned long) name;
		syscall_fsopen.sanitise(&rec);
		if (rec.a1 != (unsigned long) name)
			BUG("fs_ctx: fsopen moved its name buffer");
		if (strcmp(name, "overlay") == 0)
			overlays++;
		else if (strcmp(name, "tmpfs") != 0)
			BUG("fs_ctx: fsopen named neither overlay nor the pool's type");

		memset(&rec, 0, sizeof(rec));
		syscall_fsopen.sanitise(&rec);
		if (rec.a1 != 0)
			BUG("fs_ctx: fsopen made up a name buffer");
	}
	if (overlays == 0 || overlays == 256) {
		fprintf(stderr, "\n    overlay %u of 256\n", overlays);
		BUG("fs_ctx: fsopen never or always named overlay");
	}
}

void fs_ctx_self_check(void);
void fs_ctx_self_check(void)
{
	memset(&own, 0, sizeof(own));
	own.obj_type = OBJ_FD_FS_CTX;
	own_array[0] = &own;
	own_head.array = own_array;
	fake_get_objhead = own_pool;
	fake_find_local_object_by_fd = own_by_fd;
	/* fsconfig's SET_FD and SET_PATH_EMPTY arms draw an fd of any kind. */
	fake_random_fd = 7;

	swaps_in_own(&syscall_fsconfig);
	swaps_in_own(&syscall_fsmount);
	overlay_vocabulary();
	fsopen_names_overlay_at_times();

	fake_random_fd = -1;
	fake_find_local_object_by_fd = NULL;
	fake_get_objhead = NULL;
	memset(&own_head, 0, sizeof(own_head));
}
