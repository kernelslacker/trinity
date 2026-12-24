/*
 * Self-check for get_map_handle()'s pick for a compat call, whose kernel
 * reads an address slot as its low 32 bits: it is handed a mapping that
 * lies wholly below 4 GiB whenever the pool holds one, and another only
 * when the pool holds none, while a native call draws from them all.  An
 * entry whose pointer lies outside the user address range, which only a
 * stray write leaves, goes to neither.  And retire_holed_map(), which
 * marks a borrowed clone's global source holed, passes over a global
 * pool slot a stray write left naming no object.
 */

#include <stdbool.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "arch.h"		/* page_size */
#include "child.h"
#include "debug.h"		/* BUG */
#include "fake_objects.h"	/* fake_get_objhead */
#include "maps.h"
#include "objects.h"
#include "utils.h"		/* waitpid_eintr */

extern unsigned long fake_heap_start, fake_heap_size;		/* fake_shm.c */
extern struct childdata *fake_this_child;			/* fake_shm.c */

#define HIGH_MAP	0x7e0000000000UL
#define LOW_MAP		0x40000000UL
/* Starts below 4 GiB and ends past it. */
#define STRADDLE_MAP	((1UL << 32) - 4 * 4096UL)
/* Eight pages short of the top: a 16-page size wraps its end below 4 GiB. */
#define WRAP_MAP	(0UL - 8 * 4096UL)
#define DRAWS		256

static struct objhead anon_pool;
static struct childdata child;

/* The heap probe takes this, so the pool readers accept it as storage. */
static struct {
	struct object *array[2];
	struct object objs[2];
} store;

static struct objhead *the_anon_pool(enum obj_scope scope,
				     enum objecttype type)
{
	if (scope == OBJ_LOCAL && type == OBJ_MMAP_ANON)
		return &anon_pool;
	return NULL;
}

/* A pool of two 16-page mappings, at @a and @b. */
static void fill_anon_pool(unsigned long a, unsigned long b)
{
	unsigned long ptrs[2] = { a, b };
	unsigned int i;

	memset(&store, 0, sizeof(store));
	for (i = 0; i < 2; i++) {
		store.objs[i].obj_type = OBJ_MMAP_ANON;
		store.objs[i].map.ptr = (void *) ptrs[i];
		store.objs[i].map.size = 16 * page_size;
		store.array[i] = &store.objs[i];
	}
	anon_pool.array = store.array;
	anon_pool.num_entries = 2;
	anon_pool.array_capacity = 2;
}

/* Which of the pool's mappings DRAWS picks handed out, as bits. */
static unsigned int maps_drawn(bool compat)
{
	unsigned int i, seen = 0;

	child.syscall.do32bit = compat;
	for (i = 0; i < DRAWS; i++) {
		struct map_handle h;

		if (!get_map_handle(&h))
			BUG("maps pick: a pool with mappings handed out none");
		if (h.map == &store.objs[0].map)
			seen |= 1;
		else if (h.map == &store.objs[1].map)
			seen |= 2;
		else
			BUG("maps pick: a mapping from outside the pool was handed out");
	}
	return seen;
}

static struct objhead global_anon_pool;

static struct objhead *the_global_anon_pool(enum obj_scope scope,
					    enum objecttype type)
{
	if (scope == OBJ_GLOBAL && type == OBJ_MMAP_ANON)
		return &global_anon_pool;
	return NULL;
}

/*
 * Retire a borrowed clone of a global mapping whose pool holds, ahead of
 * the source, a slot a stray write pointed at a sub-page address: the
 * source is marked holed and the bad slot is not read.  In a child, as a
 * read of the slot faults.
 */
static void retire_skips_a_stray_global_slot(void)
{
	struct object *clone = &store.objs[0];
	struct object *source = &store.objs[1];
	int status;
	pid_t pid;

	fill_anon_pool(LOW_MAP, LOW_MAP);
	clone->map.owns_vma = false;
	store.array[0] = (struct object *) 0x1d8UL;
	global_anon_pool.array = store.array;
	global_anon_pool.num_entries = 2;
	global_anon_pool.array_capacity = 2;
	fake_get_objhead = the_global_anon_pool;

	pid = fork();
	if (pid < 0)
		BUG("maps retire: fork failed");
	if (pid == 0) {
		/* OBJ_NONE names no pool, so the clone leaves none. */
		retire_holed_map(&clone->map, OBJ_NONE, 0, 0, false);
		_exit(source->map.holed ? 0 : 1);
	}
	if (waitpid_eintr(pid, &status, 0) != pid || !WIFEXITED(status))
		BUG("maps retire: the global source walk read a slot naming no object");
	if (WEXITSTATUS(status) != 0)
		BUG("maps retire: a borrowed clone's global source was not marked holed");

	fake_get_objhead = the_anon_pool;
}

/*
 * A pointer into a runtime mapping the child made is live, by
 * addr_in_local_runtime_map(), unless a syscall has taken the mapping, whose
 * range can hold anything now, or the entry borrows the VMA of a global
 * source, which is the source's to vouch for.
 */
static bool runtime_map_reads_live(bool owns_vma, bool holed)
{
	struct map *m;

	fill_anon_pool(LOW_MAP, HIGH_MAP);
	m = &store.objs[0].map;
	m->type = CHILD_ANON;
	m->owns_vma = owns_vma;
	m->holed = holed;
	return addr_in_local_runtime_map(LOW_MAP + page_size, page_size);
}

void maps_pick_self_check(void);
void maps_pick_self_check(void)
{
	fake_heap_start = (unsigned long) &store;
	fake_heap_size = sizeof(store);
	fake_get_objhead = the_anon_pool;
	child.mmap_pool_nonempty_mask = 1u << 0;	/* the ANON pool */
	fake_this_child = &child;

	fill_anon_pool(HIGH_MAP, LOW_MAP);
	if (maps_drawn(true) != 2)
		BUG("maps pick: a compat call was handed a mapping past 4 GiB with one below in the pool");
	if (maps_drawn(false) != 3)
		BUG("maps pick: a native call did not draw from every mapping");

	fill_anon_pool(STRADDLE_MAP, LOW_MAP);
	if (maps_drawn(true) != 2)
		BUG("maps pick: a compat call was handed a mapping that runs past 4 GiB");

	fill_anon_pool(HIGH_MAP, HIGH_MAP + MB(1));
	if (maps_drawn(true) != 3)
		BUG("maps pick: a compat call with no mapping below 4 GiB was not handed the others");

	fill_anon_pool(WRAP_MAP, LOW_MAP);
	if (maps_drawn(true) != 2)
		BUG("maps pick: a compat call was handed a mapping whose end wraps below 4 GiB");
	if (maps_drawn(false) != 2)
		BUG("maps pick: a mapping outside the user address range was handed out");

	retire_skips_a_stray_global_slot();

	if (!runtime_map_reads_live(true, false))
		BUG("maps pick: a pointer into a runtime mapping the child owns was not live");
	if (runtime_map_reads_live(true, true))
		BUG("maps pick: a pointer into a holed mapping read live");
	if (runtime_map_reads_live(false, false))
		BUG("maps pick: a pointer into a mapping borrowed from a global entry read live");

	fake_this_child = NULL;
	fake_get_objhead = NULL;
	fake_heap_size = 0;
}
