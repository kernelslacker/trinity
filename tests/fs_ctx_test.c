/*
 * Self-check for the filesystem contexts fsconfig and fsmount are handed
 * (fds/fs_ctx.c): the typed-fd pick gives out the parent's contexts
 * alone, so each sanitiser swaps in one the child opened itself on a coin
 * flip, and never one whose fd is gone.
 */

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "debug.h"		/* BUG */
#include "fake_objects.h"	/* fake_get_objhead */
#include "objects.h"
#include "syscall.h"
#include "syscalls/syscalls.h"	/* syscall_fsconfig, syscall_fsmount */

extern int fake_random_fd;	/* fake_stubs.c */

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

void fs_ctx_self_check(void);
void fs_ctx_self_check(void)
{
	memset(&own, 0, sizeof(own));
	own.obj_type = OBJ_FD_FS_CTX;
	own_array[0] = &own;
	own_head.array = own_array;
	fake_get_objhead = own_pool;
	/* fsconfig's SET_FD and SET_PATH_EMPTY arms draw an fd of any kind. */
	fake_random_fd = 7;

	swaps_in_own(&syscall_fsconfig);
	swaps_in_own(&syscall_fsmount);

	fake_random_fd = -1;
	fake_get_objhead = NULL;
	memset(&own_head, 0, sizeof(own_head));
}
