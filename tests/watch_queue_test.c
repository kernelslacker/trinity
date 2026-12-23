/*
 * Self-check for the watch-queue provider (fds/watch_queue.c): a notification
 * pipe delivers nothing until IOC_WATCH_QUEUE_SET_SIZE gives it notes, since
 * with none allocated post_one_notification() (kernel/watch_queue.c) takes its
 * lost path every time, so the provider sizes each pipe it makes, from 1 to
 * 512 notes as watch_queue_set_size() takes, and now and then gives it a
 * filter that watch_queue_set_filter() accepts.  pipe2(O_NOTIFICATION_PIPE) is
 * answered with an ordinary pipe and the two ioctls by a model of those
 * checks, so the test holds on a kernel built without CONFIG_WATCH_QUEUE.
 */

#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "child.h"
#include "debug.h"		/* BUG */
#include "fake_objects.h"	/* fake_get_objhead, fake_{alloc,add}_object */
#include "fd.h"			/* struct fd_provider */
#include "fds/fds-internal.h"	/* fd_providers */
#include "list.h"
#include "objects.h"
#include "utils.h"		/* ARRAY_SIZE */

#include "kernel/fcntl.h"
#include "kernel/watch_queue.h"

/* The request numbers, _IO('W', 0x60) and _IO('W', 0x61), which the fallbacks
 * of kernel/watch_queue.h spell out. */
_Static_assert(IOC_WATCH_QUEUE_SET_SIZE == 0x5760,
	       "IOC_WATCH_QUEUE_SET_SIZE is not _IO('W', 0x60)");
_Static_assert(IOC_WATCH_QUEUE_SET_FILTER == 0x5761,
	       "IOC_WATCH_QUEUE_SET_FILTER is not _IO('W', 0x61)");

extern struct childdata *fake_this_child;	/* fake_shm.c */
extern int (*fake_ioctl_hook)(int fd, unsigned long request, void *arg);	/* procfs_self_test.c */

/* WATCH_INFO_LENGTH and WATCH_TYPE__NR, which watch_queue_set_filter()
 * tests: the record length is the kernel's, and types from this one up are
 * ignored. */
#define MODEL_INFO_LENGTH	0x7fU
#define MODEL_TYPE_NR		2U

/* The layout of struct watch_notification_filter. */
struct model_filter {
	unsigned int nr_filters;
	unsigned int reserved;
	struct {
		unsigned int type;
		unsigned int info_filter;
		unsigned int info_mask;
		unsigned int subtype_filter[8];
	} filters[16];
};

#define MAX_PAIRS	512

static struct {
	int fds[2];
	unsigned int sizes;		/* SET_SIZE calls on this pair */
	unsigned int size;
	unsigned int filters;		/* SET_FILTER calls on this pair */
	bool filter_first;		/* a filter before the size */
} pairs[MAX_PAIRS];
static unsigned int npairs;

static bool fake_notification_pipes;

int __real_pipe2(int pipefd[2], int flags);
int __wrap_pipe2(int pipefd[2], int flags);
int __wrap_pipe2(int pipefd[2], int flags)
{
	int ret;

	if (!fake_notification_pipes || !(flags & O_NOTIFICATION_PIPE))
		return __real_pipe2(pipefd, flags);

	ret = __real_pipe2(pipefd, flags & ~O_NOTIFICATION_PIPE);
	if (ret == 0) {
		if (npairs == MAX_PAIRS)
			BUG("watch queue: the provider made more pipes than the test counts");
		pairs[npairs].fds[0] = pipefd[0];
		pairs[npairs].fds[1] = pipefd[1];
		pairs[npairs].sizes = 0;
		pairs[npairs].filters = 0;
		pairs[npairs].filter_first = false;
		npairs++;
	}
	return ret;
}

static unsigned int bad_sizes, bad_filters, strays, filtered;
static unsigned int min_size = ~0U, max_size;

/* What watch_queue_set_filter() takes. */
static bool filter_is_valid(const struct model_filter *f)
{
	bool known = false;
	unsigned int i;

	if (f->nr_filters == 0 || f->nr_filters > ARRAY_SIZE(f->filters) ||
	    f->reserved != 0)
		return false;
	for (i = 0; i < f->nr_filters; i++) {
		if ((f->filters[i].info_filter & ~f->filters[i].info_mask) ||
		    (f->filters[i].info_mask & MODEL_INFO_LENGTH))
			return false;
		/* A type the kernel does not know is ignored; one filter it
		 * keeps is what makes the call worth making. */
		if (f->filters[i].type < MODEL_TYPE_NR &&
		    f->filters[i].subtype_filter[0] != 0)
			known = true;
	}
	return known;
}

static int model_watch_ioctl(int fd, unsigned long request, void *arg)
{
	unsigned long value = (unsigned long) arg;
	unsigned int p;

	if (npairs == 0)
		BUG("watch queue: an ioctl before any pipe was made");
	/* The call is for the pipe just made. */
	p = npairs - 1;
	if (fd != pairs[p].fds[0] && fd != pairs[p].fds[1]) {
		strays++;
		return 0;
	}

	switch (request) {
	case IOC_WATCH_QUEUE_SET_SIZE:
		pairs[p].sizes++;
		pairs[p].size = value;
		if (value < 1 || value > 512)
			bad_sizes++;
		else if (pairs[p].sizes == 1) {
			if (value < min_size)
				min_size = value;
			if (value > max_size)
				max_size = value;
		}
		return 0;
	case IOC_WATCH_QUEUE_SET_FILTER:
		if (pairs[p].sizes == 0)
			pairs[p].filter_first = true;
		pairs[p].filters++;
		filtered++;
		if (arg == NULL || !filter_is_valid(arg))
			bad_filters++;
		return 0;
	}
	strays++;
	return 0;
}

/* Every pipe made since @from was sized once, and only once. */
static void pipes_are_sized(unsigned int from)
{
	unsigned int p;

	if (npairs == from)
		BUG("watch queue: the provider made no pipe");
	for (p = from; p < npairs; p++) {
		if (pairs[p].sizes != 1) {
			fprintf(stderr, "pipe %u: %u SET_SIZE calls\n", p,
				pairs[p].sizes);
			BUG("watch queue: a notification pipe was not sized exactly once");
		}
		if (pairs[p].filters > 1 || pairs[p].filter_first)
			BUG("watch queue: a notification pipe's filter is not one call after its size");
	}
}

static struct objhead fake_head;
static struct object pool[8];
static unsigned int pool_used;

static struct objhead *head_for_init(enum obj_scope scope, enum objecttype type)
{
	(void) scope;
	(void) type;
	return &fake_head;
}

static struct object *object_for_init(void)
{
	if (pool_used == ARRAY_SIZE(pool))
		BUG("watch queue: the provider made more pools than the test holds");
	return &pool[pool_used++];
}

static bool drop_published(struct object *obj, enum obj_scope scope,
			   enum objecttype type)
{
	(void) obj;
	(void) scope;
	(void) type;
	return false;
}

void watch_queue_self_check(void);
void watch_queue_self_check(void)
{
	static struct childdata child;
	const struct fd_provider *prov = NULL;
	struct list_head *node;
	unsigned int i, from;

	list_for_each(node, &fd_providers->list) {
		const struct fd_provider *p = (const struct fd_provider *) node;

		if (strcmp(p->name, "watch_queue") == 0)
			prov = p;
	}
	if (prov == NULL)
		BUG("watch queue: the provider is not registered");

	fake_notification_pipes = true;
	fake_ioctl_hook = model_watch_ioctl;

	/* The pipes of the startup pool. */
	fake_get_objhead = head_for_init;
	fake_alloc_object = object_for_init;
	fake_add_object = drop_published;
	if (!prov->init())
		BUG("watch queue: the provider made no pool");
	fake_add_object = NULL;
	fake_alloc_object = NULL;
	fake_get_objhead = NULL;
	pipes_are_sized(0);
	for (i = 0; i < pool_used; i++)
		fake_head.destroy(&pool[i]);

	/* The pipes a child tops its pool up with: enough of them to see the
	 * range of sizes and how often a filter comes with one. */
	fake_this_child = &child;
	from = npairs;
	for (i = 0; i < 40; i++)
		prov->try_replenish(8);
	fake_this_child = NULL;
	fake_ioctl_hook = NULL;
	fake_notification_pipes = false;
	pipes_are_sized(from);

	if (strays != 0)
		BUG("watch queue: an ioctl went to something that is not the pipe just made");
	if (bad_sizes != 0)
		BUG("watch queue: a size outside 1 to 512 notes");
	if (bad_filters != 0)
		BUG("watch queue: a filter watch_queue_set_filter() would refuse");
	if (max_size < 448 || min_size > 64)
		BUG("watch queue: the sizes do not span 1 to 512");
	if (filtered < npairs * 10 / 100 || filtered > npairs * 45 / 100) {
		fprintf(stderr, "%u of %u pipes filtered\n", filtered, npairs);
		BUG("watch queue: a filter does not come with about one pipe in four");
	}
}
