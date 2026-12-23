/*
 * Self-check for add_object() and the publish_resource() that files an
 * object through it: both say whether a pool holds the object, an object
 * add_object() turns away comes back NULL from publish_resource(), and the
 * prune that follows a publish never takes the object it has just filed,
 * in a child's pool or the global one.  The pools are the test's own, found
 * through the get_objhead() hook; the real registry files, prunes and
 * destroys in them.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>

#include "child.h"		/* struct childdata */
#include "debug.h"		/* BUG */
#include "fake_objects.h"	/* fake_get_objhead, fake_alloc_object */
#include "fd.h"			/* FD_NR_MAX */
#include "objects.h"
#include "objects-internal.h"	/* objpool_local_arena_alloc */
#include "pids.h"		/* mainpid, mypid */
#include "publish_resource.h"
#include "rnd.h"
#include "shm.h"

extern struct childdata *fake_this_child;	/* fake_shm.c */

#define POOL_TYPE	OBJ_FD_EVENTFD

/* The child's pool takes the prune at this many entries. */
#define LOCAL_MAX	8U
#define LOCAL_PUBLISHES	2000U

/* OBJ_GLOBAL_MAX of objects/registry-lifecycle.c, and how many adds past
 * it the global pool takes: enough that a victim drawn from every entry
 * would have been the new object several times over. */
#define GLOBAL_MAX	4096U
#define GLOBAL_ADDS	30000U

static struct childdata fake_child;
static struct objhead local_heads[MAX_OBJECT_TYPES];
static struct objhead global_head;
static bool no_pool;

/* What each pool's destructor was asked to destroy. */
static unsigned int destroyed;

/* Global objects: the storage the pool takes in and gives back, handed out
 * again, so that the adds past the cap need no more than the cap does. */
static struct object *spare[GLOBAL_MAX + 2U];
static unsigned int nr_spare;

static struct objhead *pools(enum obj_scope scope, enum objecttype type)
{
	if (no_pool || type != POOL_TYPE)
		return NULL;
	return scope == OBJ_LOCAL ? &local_heads[POOL_TYPE] : &global_head;
}

static void count_destroy(struct object *obj)
{
	(void) obj;
	destroyed++;
}

static void recycle_destroy(struct object *obj)
{
	destroyed++;
	spare[nr_spare++] = obj;
}

static bool pooled(const struct objhead *head, const struct object *obj)
{
	return obj->array_idx < head->num_entries &&
	       head->array[obj->array_idx] == obj;
}

/* An empty child's pool, which the real grow path gives its array. */
static void local_pool_reset(void)
{
	memset(local_heads, 0, sizeof(local_heads));
	local_heads[POOL_TYPE].max_entries = LOCAL_MAX;
	local_heads[POOL_TYPE].destroy = count_destroy;
	fake_child.objects = local_heads;
	fake_this_child = &fake_child;
	destroyed = 0;
	no_pool = false;
}

/* A published object is pooled, in the slot it names, under the fd it was
 * given. */
static void publish_pools_the_object(void)
{
	struct objhead *head = &local_heads[POOL_TYPE];
	struct object *obj;

	local_pool_reset();
	obj = publish_resource(POOL_TYPE, 40, NULL);
	if (obj == NULL)
		BUG("add_object: publish_resource() refused an fd it could file");
	if (head->num_entries != 1 || head->array[0] != obj)
		BUG("add_object: the published object is not the pool's entry");
	if (obj->obj_type != POOL_TYPE || obj->eventfdobj.fd != 40)
		BUG("add_object: the published object is not stamped as filed");
}

/* An fd that is no fd the kernel hands out is turned away, and nothing of
 * it is pooled, destroyed or closed: add_object() says so, and the
 * publish_resource() that asked for it returns NULL. */
static void a_refused_fd_is_neither_pooled_nor_returned(void)
{
	static const unsigned long refused[] = { FD_NR_MAX, FD_NR_MAX + 7, -1UL };
	struct objhead *head = &local_heads[POOL_TYPE];
	struct object *obj;
	unsigned int i;

	local_pool_reset();
	for (i = 0; i < sizeof(refused) / sizeof(refused[0]); i++) {
		if (publish_resource(POOL_TYPE, refused[i], NULL) != NULL)
			BUG("add_object: publish_resource() returned an object no pool holds");

		obj = alloc_object();
		if (obj == NULL)
			BUG("add_object: no object to refuse");
		obj->eventfdobj.fd = (int) refused[i];
		if (add_object(obj, OBJ_LOCAL, POOL_TYPE))
			BUG("add_object: an fd outside the table was pooled");
		if (obj->obj_type != OBJ_NONE)
			BUG("add_object: a refused object was not given back");
	}
	if (head->num_entries != 0 || destroyed != 0)
		BUG("add_object: a refused fd changed the pool");
}

/* With no pool for the type there is nowhere to file the object. */
static void a_type_with_no_pool_is_refused(void)
{
	local_pool_reset();
	no_pool = true;
	if (publish_resource(POOL_TYPE, 40, NULL) != NULL)
		BUG("add_object: publish_resource() returned an object it had no pool for");
	if (destroyed != 0)
		BUG("add_object: a refused object reached the destructor");
}

/* A child's pool kept at its ceiling takes each add through the prune, and
 * what publish_resource() returned is in the pool for every one of them. */
static void the_prune_spares_what_it_just_published(void)
{
	struct objhead *head = &local_heads[POOL_TYPE];
	struct object *obj;
	unsigned int i;

	local_pool_reset();
	rnd_seed(1);
	for (i = 0; i < LOCAL_PUBLISHES; i++) {
		obj = publish_resource(POOL_TYPE, 3 + i, NULL);
		if (obj == NULL)
			BUG("add_object: publish_resource() lost an object to the prune");
		if (!pooled(head, obj))
			BUG("add_object: the prune destroyed the object it had just published");
	}
	if (destroyed == 0)
		BUG("add_object: the prune never ran, so nothing was shown");
}

/* An empty global pool with room for its cap and one more, and the storage
 * for as many objects, which only the parent adds to. */
static void global_pool_reset(void)
{
	unsigned int i;

	fake_this_child = NULL;
	memset(&global_head, 0, sizeof(global_head));
	global_head.destroy = recycle_destroy;
	global_head.array = objpool_local_arena_alloc((GLOBAL_MAX + 2U) *
						      sizeof(struct object *));
	if (global_head.array == NULL)
		BUG("add_object: no array for the global pool");
	global_head.array_capacity = GLOBAL_MAX + 2U;
	for (i = 0; i < GLOBAL_MAX + 2U; i++) {
		spare[i] = objpool_local_arena_alloc(sizeof(struct object));
		if (spare[i] == NULL)
			BUG("add_object: no storage for the global pool");
	}
	nr_spare = GLOBAL_MAX + 2U;
	destroyed = 0;
	no_pool = false;
}

/* A global fd the parent's hash has no room for is refused, its slot given
 * back and its fd closed, for nothing else holds it. */
static void a_full_fd_hash_refuses_the_global_object(void)
{
	pid_t saved_mainpid = mainpid;
	struct object *obj;
	bool pooled_it;
	int fd;

	global_pool_reset();
	fd = open("/dev/null", O_RDONLY);
	if (fd < 0)
		BUG("add_object: cannot open /dev/null");
	obj = spare[--nr_spare];
	obj->eventfdobj.fd = fd;

	mainpid = mypid();
	fake_fd_hash_full = true;
	pooled_it = add_object(obj, OBJ_GLOBAL, POOL_TYPE);
	fake_fd_hash_full = false;
	mainpid = saved_mainpid;

	if (pooled_it)
		BUG("add_object: a global fd the hash had no room for was pooled");
	if (global_head.num_entries != 0 || global_head.array[0] != NULL)
		BUG("add_object: a refused global object stayed in its slot");
	if (obj->obj_type != OBJ_NONE)
		BUG("add_object: a refused global object was not given back");
	if (fcntl(fd, F_GETFD) != -1 || errno != EBADF) {
		close(fd);
		BUG("add_object: the fd of a refused global object was left open");
	}
}

/* The global pool, past its cap, evicts an older entry for each add and
 * keeps the new one. */
static void the_global_cap_spares_what_it_just_added(void)
{
	pid_t saved_mainpid = mainpid;
	unsigned long outstanding =
		__atomic_load_n(&shm->stats.fd.provider_outstanding[POOL_TYPE],
				__ATOMIC_RELAXED);
	struct object *obj;
	unsigned int i;

	global_pool_reset();

	/* OBJ_GLOBAL is the parent's: a child's add is refused. */
	mainpid = mypid();
	rnd_seed(1);
	for (i = 0; i < GLOBAL_MAX + GLOBAL_ADDS; i++) {
		obj = spare[--nr_spare];
		obj->eventfdobj.fd = 7;
		if (!add_object(obj, OBJ_GLOBAL, POOL_TYPE))
			BUG("add_object: the global pool refused an object");
		if (!pooled(&global_head, obj))
			BUG("add_object: the global prune evicted the object it had just added");
	}
	mainpid = saved_mainpid;
	__atomic_store_n(&shm->stats.fd.provider_outstanding[POOL_TYPE],
			 outstanding, __ATOMIC_RELAXED);
	if (global_head.num_entries != GLOBAL_MAX || destroyed != GLOBAL_ADDS)
		BUG("add_object: the global pool did not hold at its cap");
}

void add_object_self_check(void);
void add_object_self_check(void)
{
	objpool_local_arena_init();
	fake_get_objhead = pools;
	fake_set_object_fd_real = true;

	publish_pools_the_object();
	a_refused_fd_is_neither_pooled_nor_returned();
	a_type_with_no_pool_is_refused();
	the_prune_spares_what_it_just_published();
	a_full_fd_hash_refuses_the_global_object();
	the_global_cap_spares_what_it_just_added();

	fake_set_object_fd_real = false;
	fake_get_objhead = NULL;
	fake_this_child = NULL;
}
