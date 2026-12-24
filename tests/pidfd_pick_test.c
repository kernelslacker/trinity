/*
 * Self-check for the pidfd provider's picker: the global pool holds the one
 * pidfd opened at init, so once a child has closed that number every draw
 * lands on it again.  It is told to the parent once and the pick gives up
 * within a few draws, rather than an fcntl() and a close event a pass for
 * a thousand of them.  The pool is a fake.
 */

#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "child.h"		/* struct childdata */
#include "debug.h"		/* BUG */
#include "fake_objects.h"	/* fake_get_objhead */
#include "fds/fds-internal.h"	/* fd_providers */
#include "objects.h"		/* struct objhead */
#include "rnd.h"		/* rnd_state */
#include "utils-macros.h"	/* ARRAY_SIZE */

extern struct childdata *fake_this_child;			/* fake_shm.c */
extern unsigned long fake_heap_start, fake_heap_size;		/* fake_shm.c */
extern void (*fake_notify_child_fd_closed)(struct childdata *child,
					   int fd);		/* dup_pool_test.c */

/* All the heap probe accepts, as objpool_reader_test.c's pools are. */
static struct {
	struct object *array[1];
	struct object obj;
} store;
static struct objhead pool;
static struct childdata child;
static unsigned int draws, reports;
static int reported_fd;

static struct objhead *head_hook(enum obj_scope scope, enum objecttype type)
{
	if (scope != OBJ_GLOBAL || type != OBJ_FD_PIDFD)
		BUG("pidfd pick: the picker read a pool other than the global pidfd pool");
	draws++;
	return &pool;
}

static void report_hook(struct childdata *reporter, int fd)
{
	if (reporter != &child)
		BUG("pidfd pick: a close was reported for another child");
	reports++;
	reported_fd = fd;
}

static int pick(int (*get)(void), int fd)
{
	store.obj.pidfdobj.fd = fd;
	draws = 0;
	reports = 0;
	reported_fd = -1;
	return get();
}

void pidfd_pick_self_check(void);
void pidfd_pick_self_check(void)
{
	/* Any negative number is no fd, not only the -1 of an object whose
	 * fd was cleared. */
	static const int no_fd[] = { -1, -5 };
	/* The picks draw from the suite's one stream; the checks after this
	 * one keep the draws they would have had without it. */
	const uint64_t state = rnd_state;
	int (*get)(void) = NULL;
	struct list_head *node;
	unsigned int i;
	int live, gone;

	list_for_each(node, &fd_providers->list) {
		struct fd_provider *prov = (struct fd_provider *) node;

		if (strcmp(prov->name, "pidfd") == 0)
			get = prov->get;
	}
	if (get == NULL)
		BUG("pidfd pick: the pidfd provider is not registered");

	live = open("/dev/null", O_RDONLY);
	gone = open("/dev/null", O_RDONLY);
	if (live < 0 || gone < 0 || close(gone) != 0)
		BUG("pidfd pick: could not make a live fd and a closed one");

	store.array[0] = &store.obj;
	store.obj.obj_type = OBJ_FD_PIDFD;
	pool.array = store.array;
	pool.num_entries = 1;
	fake_heap_start = (unsigned long)&store;
	fake_heap_size = sizeof(store);
	fake_get_objhead = head_hook;
	fake_notify_child_fd_closed = report_hook;
	fake_this_child = &child;

	if (pick(get, live) != live || reports != 0)
		BUG("pidfd pick: a live pidfd was not handed out as it is");
	for (i = 0; i < ARRAY_SIZE(no_fd); i++) {
		if (pick(get, no_fd[i]) != -1 || reports != 0)
			BUG("pidfd pick: an object holding no fd was handed out or reported");
	}

	if (pick(get, gone) != -1)
		BUG("pidfd pick: a closed pidfd was handed out");
	if (reports != 1 || reported_fd != gone) {
		fprintf(stderr, "pidfd pick: %u reports, last of fd %d, for fd %d\n",
			reports, reported_fd, gone);
		BUG("pidfd pick: a closed pidfd was not told to the parent exactly once");
	}
	if (draws > 16) {
		fprintf(stderr, "pidfd pick: %u draws of the one pooled object\n",
			draws);
		BUG("pidfd pick: the pick of a closed pidfd kept drawing the one pooled object");
	}

	rnd_state = state;
	fake_this_child = NULL;
	fake_notify_child_fd_closed = NULL;
	fake_get_objhead = NULL;
	fake_heap_size = 0;
	memset(&pool, 0, sizeof(pool));
	close(live);
}
