/*
 * Self-check for get_random_fd() and get_typed_fd() (fds/fds-pick.c): the
 * number they hand a caller is never one the protected-fd registry names.
 * The pools publish no such number, but a pooled number a kcov recovery has
 * since reopened onto is one, the picker takes an untracked draw after ten
 * rerolls, and a number cached for a few calls can become one.  SCM_RIGHTS,
 * and the fd numbers nested in ioctl and aio structs, take whatever they
 * return.  The provider is scripted and the child is a fake of the fields
 * the pickers read.
 */

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "child.h"
#include "debug.h"		/* BUG */
#include "fake_objects.h"	/* fake_get_objhead */
#include "fd.h"
#include "fds/fds-internal.h"	/* active_providers */
#include "objects.h"
#include "shm.h"
#include "utils-macros.h"	/* ARRAY_SIZE */

extern struct childdata *fake_this_child;			/* fake_shm.c */
extern struct fd_hash_entry *(*fake_fd_hash_lookup)(int fd);	/* dup_pool_test.c */

int __real_get_random_fd(void);
int __real_get_typed_fd(enum argtype type);

/* A protected number, and numbers that are not. */
#define PROTECTED	1111
#define GOOD		1112
#define OTHER		1113

static struct childdata child;
static struct objhead head;

/* The numbers the provider draws, in order, the last one for good. */
static int script[16];
static unsigned int nscript, drawn;

static int scripted_draw(void)
{
	int fd = script[drawn < nscript ? drawn : nscript - 1];

	drawn++;
	return fd;
}

static struct fd_provider scripted = {
	.name = "scripted",
	.objtype = OBJ_FD_PIPE,
	.get = scripted_draw,
};

static struct fd_provider *scripted_list[] = { &scripted };

/* objects/local.c is not linked: the child's own pools hold nothing. */
struct object *local_fd_find_by_fd(int fd)
{
	(void)fd;
	return NULL;
}

/* fds/epoll.c is not linked: only the pick of an epoll arms one, and the
 * pool here is of pipes. */
void arm_epoll_if_needed(struct epollobj *eo)
{
	(void)eo;
	BUG("fd pick: an epoll was armed by the pick of a pipe");
}

static struct objhead *one_entry(enum obj_scope scope, enum objecttype type)
{
	(void)scope;
	(void)type;
	return &head;
}

/* The fds the child's snapshot of the global pool still tracks. */
static int tracked[4];
static struct fd_hash_entry entry;

static struct fd_hash_entry *tracked_lookup(int fd)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(tracked); i++) {
		if (tracked[i] == fd) {
			entry.fd = fd;
			entry.gen = 7;
			return &entry;
		}
	}
	return NULL;
}

static void draws(unsigned int n, const int *fds)
{
	unsigned int i;

	for (i = 0; i < n; i++)
		script[i] = fds[i];
	nscript = n;
	drawn = 0;
}

/* A child that holds nothing in its pickers' state, with PROTECTED the
 * number its fail-nth fd names. */
static void fresh_child(void)
{
	memset(&child, 0, sizeof(child));
	child.kcov.fd = -1;
	child.kcov.cmp_fd = -1;
	child.tainted_fd = -1;
	child.fail_nth_fd = PROTECTED;
	memset(tracked, 0, sizeof(tracked));
}

static void expect(const char *what, int got, int want)
{
	if (got == want)
		return;
	fprintf(stderr, "fd pick: %s: got %d, want %d\n", what, got, want);
	BUG("fd pick: a picker handed out a protected number, or lost a good one");
}

/*
 * A pooled pipe whose number is protected now, tracked still because this
 * child never saw the close: get_typed_fd() falls back to a draw of
 * get_random_fd(), which refuses it as it would any other, and a pooled
 * number that is not protected comes back as it is.
 */
static void typed_pick_refuses_a_protected_number(void)
{
	static struct {
		struct object *array[1];
		struct object obj;
	} store;
	static const int only_good[] = { GOOD };

	store.obj.obj_type = OBJ_FD_PIPE;
	store.array[0] = &store.obj;
	head.array = store.array;

	fresh_child();
	store.obj.pipeobj.fd = PROTECTED;
	tracked[0] = PROTECTED;
	tracked[1] = GOOD;
	tracked[2] = OTHER;
	draws(ARRAY_SIZE(only_good), only_good);
	expect("a protected number from the typed pool",
	       __real_get_typed_fd(ARG_FD_PIPE), GOOD);

	store.obj.pipeobj.fd = OTHER;
	expect("a pooled number that is not protected",
	       __real_get_typed_fd(ARG_FD_PIPE), OTHER);

	head.array = NULL;
}

void fd_pick_self_check(void);
void fd_pick_self_check(void)
{
	static const int only_protected[] = { PROTECTED };
	static const int protected_then_good[] = {
		PROTECTED, PROTECTED, PROTECTED, PROTECTED, PROTECTED,
		PROTECTED, PROTECTED, PROTECTED, PROTECTED, PROTECTED,
		PROTECTED, GOOD,
	};
	static const int good_then_other[] = { GOOD, OTHER };
	static const int only_good[] = { GOOD };
	struct fd_provider **saved_list = active_providers;
	unsigned int saved_n = num_active_providers;
	unsigned int saved_cap = active_providers_cap;
	unsigned long exhausted;

	active_providers = scripted_list;
	num_active_providers = 1;
	active_providers_cap = 1;
	head.num_entries = 1;
	fake_get_objhead = one_entry;
	fake_this_child = &child;
	fake_fd_hash_lookup = tracked_lookup;

	/* A pool that holds only the protected number: the draw is refused
	 * every time, and the spent budget ends in -1 as it does for any
	 * other draw the picker cannot use.  Untracked, the number is taken
	 * after ten rerolls; tracked, it is cached. */
	fresh_child();
	draws(1, only_protected);
	exhausted = shm->stats.fd.random_exhausted;
	expect("an untracked protected number", __real_get_random_fd(), -1);
	if (shm->stats.fd.random_exhausted == exhausted)
		BUG("fd pick: a spent budget was not counted");

	fresh_child();
	tracked[0] = PROTECTED;
	draws(1, only_protected);
	expect("a tracked protected number", __real_get_random_fd(), -1);

	/* The protected number comes up at the point the picker gives up on
	 * rerolling, and a usable one after it. */
	fresh_child();
	draws(ARRAY_SIZE(protected_then_good), protected_then_good);
	expect("a protected number ahead of a good one",
	       __real_get_random_fd(), GOOD);

	/* A number cached for the next few calls, protected since. */
	fresh_child();
	tracked[0] = GOOD;
	tracked[1] = OTHER;
	draws(ARRAY_SIZE(good_then_other), good_then_other);
	expect("the first draw", __real_get_random_fd(), GOOD);
	if (child.fd_lifetime == 0)
		BUG("fd pick: the tracked draw was not cached");
	/* Cached for longer than the picker's budget of rerolls. */
	child.fd_lifetime = 1000;
	child.fail_nth_fd = GOOD;
	expect("a cached number that became protected",
	       __real_get_random_fd(), OTHER);

	/* A number that was never protected keeps coming back while cached. */
	fresh_child();
	tracked[0] = GOOD;
	draws(ARRAY_SIZE(only_good), only_good);
	expect("a good number", __real_get_random_fd(), GOOD);
	expect("a good number, cached", __real_get_random_fd(), GOOD);
	if (drawn != 1)
		BUG("fd pick: a cached number was drawn again");

	typed_pick_refuses_a_protected_number();

	fake_fd_hash_lookup = NULL;
	fake_this_child = NULL;
	fake_get_objhead = NULL;
	active_providers = saved_list;
	num_active_providers = saved_n;
	active_providers_cap = saved_cap;
}
