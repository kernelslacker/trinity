/*
 * Self-check for the names of a child's local map pool entries.  They
 * borrow a name, the string of the global entry they were cloned from or,
 * for a mapping post_mmap() records, one static string, so map_destructor()
 * (mm/maps-lifecycle.c, linked as a parent TU) only clears the pointer.
 * init_child_mappings(), post_mmap() and mmap_fd() run over fake pools,
 * with alloc_object() and add_object() hooked.  It also checks what a
 * holed entry is kept out of: a refill's clones, and its destructor's
 * munmap; and that a hugetlb VMA, which runs on to a huge page boundary,
 * goes whole when either destructor, or mmap_fd() dropping its mapping,
 * unmaps it.  It also checks the proc_maps oracle runs before the dirty
 * walk, so a W-only mapping the walk re-protects never counts as an
 * oracle anomaly.  Entry point: maps_name_self_check().
 */

#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "arch.h"		/* page_size */
#include "child-api.h"		/* init_child_mappings */
#include "debug.h"		/* BUG */
#include "deferred-free.h"
#include "fake_objects.h"	/* fake_get_objhead, fake_{alloc,add}_object */
#include "maps.h"
#include "mm/maps-internal.h"	/* clone_global_mmap_pool */
#include "objects.h"
#include "shm.h"
#include "syscall.h"		/* struct syscallrecord */
#include "syscalls/syscalls.h"	/* syscall_mmap */
#include "utils-macros.h"	/* ARRAY_SIZE, MB, GB */
#include "utils-mem.h"		/* free_shared_str */

#include "kernel/mman.h"	/* MAP_DROPPABLE */

/* fake_shm.c's record of untrack_shared_region(). */
extern unsigned int fake_untracks;
extern unsigned long fake_untracked_addr, fake_untracked_size;

/* Call-order stamps both post_mmap() stubs keep (arg_coupling_test.c). */
extern unsigned int fake_post_tick, fake_dirty_seq, fake_maps_seq;

/* The modifier draw of get_rand_mmap_flags(), and its draw of the mapping
 * type from mmap_excl_flags[]. */
extern unsigned long (*fake_rand_bitmask_hook)(unsigned int num,
					       const unsigned long *values);	/* genl_ops_test.c */
extern unsigned long mmap_excl_flags[4];	/* syscalls/mm/mmap.c */

/*
 * Run the OBJ_LOCAL destructor on a pool entry whose only live field is the
 * name.  owns_vma stays false, as for a borrowed clone, so no munmap runs.
 */
static void destroy_with_name(char *name)
{
	struct object obj;

	memset(&obj, 0, sizeof(obj));
	obj.map.name = name;
	map_destructor(&obj);
	if (obj.map.name != NULL)
		BUG("map name: map_destructor() left the name pointer set");
}

/*
 * A name is borrowed from its owner, which has not released it yet: even a
 * live allocation the alloc_track vouches for is neither consumed nor freed.
 */
static void destructor_leaves_a_tracked_name_to_its_owner(void)
{
	char *owned = calloc(1, 8);

	if (owned == NULL)
		BUG("map name: out of memory");
	memcpy(owned, "owner", 6);
	deferred_alloc_track(owned, 8);

	destroy_with_name(owned);
	if (!alloc_track_lookup(owned))
		BUG("map name: map_destructor() consumed the tracker entry of a borrowed name");
	if (strcmp(owned, "owner") != 0)
		BUG("map name: map_destructor() freed a borrowed name");
	tracked_free_now(owned);
}

/* Unhooked, alloc_object() is the real one: a zeroed object off the heap. */
static void alloc_object_defaults_to_the_real_one(void)
{
	struct object *obj = alloc_object();

	if (obj == NULL || obj->obj_type != OBJ_NONE)
		BUG("map name: unhooked alloc_object() did not reach the real one");
	free(obj);
}

/*
 * Fake pools: ANON, which init_child_mappings() seeds in its own loop, and
 * FILE, which it seeds through clone_global_mmap_pool(); each global one
 * holds one entry to clone.  The TESTFILE pools are absent, which both
 * paths tolerate.  Indexed [scope][pool], the scope enum first, the pool as
 * mmap_pool_bit_for_type() numbers it.
 */
#define NR_POOLS	2
#define POOL_CAP	2

static char anon_name[] = "anon(PROT_READ)";
static char file_name[] = "/proc/self/exe";
static char *const global_name[NR_POOLS] = { anon_name, file_name };

static struct objhead heads[2][NR_POOLS];
static struct object *arrays[2][NR_POOLS][POOL_CAP];
static struct object globals[NR_POOLS];
static struct objhead *(*saved_hook)(enum obj_scope scope, enum objecttype type);

static struct objhead *pool_head(enum obj_scope scope, enum objecttype type)
{
	int pool = mmap_pool_bit_for_type(type);

	if (pool < 0 || pool >= NR_POOLS)
		return NULL;
	return &heads[scope][pool];
}

/* What alloc_object() hands a process outside the objpool arena. */
static struct object *pool_alloc_object(void)
{
	struct object *obj = calloc(1, sizeof(*obj));

	if (obj == NULL)
		BUG("map name: out of memory");
	return obj;
}

static bool pool_add_object(struct object *obj, enum obj_scope scope,
			    enum objecttype type)
{
	struct objhead *head = pool_head(scope, type);

	if (head == NULL || head->num_entries == POOL_CAP)
		BUG("map name: a clone was added to no pool, or to a full one");
	obj->obj_type = type;
	head->array[head->num_entries++] = obj;
	return true;
}

static void pools_arm(void)
{
	unsigned int pool;

	memset(heads, 0, sizeof(heads));
	for (pool = 0; pool < NR_POOLS; pool++) {
		struct map *m = &globals[pool].map;

		heads[OBJ_LOCAL][pool].array = arrays[OBJ_LOCAL][pool];
		heads[OBJ_GLOBAL][pool].array = arrays[OBJ_GLOBAL][pool];

		memset(&globals[pool], 0, sizeof(globals[pool]));
		globals[pool].obj_type = pool == 0 ? OBJ_MMAP_ANON : OBJ_MMAP_FILE;
		m->ptr = (void *)(uintptr_t)(0x7f1000000000UL + pool * 0x10000UL);
		m->name = global_name[pool];
		m->size = m->tracked_size = 0x10000;
		m->huge_size = MB(2);
		m->prot = PROT_READ;
		m->type = pool == 0 ? INITIAL_ANON : MMAPED_FILE;
		m->owns_vma = true;
		arrays[OBJ_GLOBAL][pool][0] = &globals[pool];
		heads[OBJ_GLOBAL][pool].num_entries = 1;
	}
	saved_hook = fake_get_objhead;
	fake_get_objhead = pool_head;
	fake_alloc_object = pool_alloc_object;
	fake_add_object = pool_add_object;
}

/* Each clone points at its global entry's string, not at a copy of it, and
 * describes the same VMA, down to the huge page size its length runs on to,
 * through init_child_mappings()'s own anon loop and clone_global_mmap_pool()
 * alike. */
static void clones_borrow_the_global_name(void)
{
	unsigned int pool;

	init_child_mappings();
	for (pool = 0; pool < NR_POOLS; pool++) {
		struct objhead *head = &heads[OBJ_LOCAL][pool];

		if (head->num_entries != 1)
			BUG("map name: a local pool did not take its clone");
		if (head->array[0]->map.name != global_name[pool])
			BUG("map name: a clone does not borrow its global entry's name");
		if (head->array[0]->map.huge_size != globals[pool].map.huge_size)
			BUG("map name: a clone lost its global entry's huge page size");
	}
}

/*
 * What __destroy_object() does to each entry: the head's destructor, then
 * the release of the object.  Nothing is freed or counted as a reject, and
 * the global strings are left as they were.
 */
static void destroying_a_clone_leaves_the_name_alone(void)
{
	unsigned long before = shm->stats.deferred_free.reject_untracked;
	unsigned int pool;

	for (pool = 0; pool < NR_POOLS; pool++) {
		struct objhead *head = &heads[OBJ_LOCAL][pool];
		struct object *obj = head->array[0];

		if (head->destroy != map_destructor)
			BUG("map name: a local pool does not use map_destructor()");
		head->destroy(obj);
		if (obj->map.name != NULL)
			BUG("map name: the destructor left a clone's name set");
		free(obj);
		head->array[0] = NULL;
		head->num_entries = 0;
	}

	if (shm->stats.deferred_free.reject_untracked != before)
		BUG("map name: destroying a clone went through the tracker");
	if (strcmp(anon_name, "anon(PROT_READ)") != 0 ||
	    strcmp(file_name, "/proc/self/exe") != 0)
		BUG("map name: destroying a clone touched a global name");
}

/*
 * Every mapping post_mmap() records borrows one static string: the entry it
 * adds names "misc", through the same pointer as the entry before it, and
 * the destructor clears that pointer without freeing the string or going
 * through the tracker.  The mappings are real, since the destructor unmaps
 * what a runtime entry owns.
 */
static void runtime_mappings_borrow_a_static_name(void)
{
	unsigned long before = shm->stats.deferred_free.reject_untracked;
	struct objhead *head = pool_head(OBJ_LOCAL, OBJ_MMAP_ANON);
	const char *name;
	unsigned int i;

	for (i = 0; i < POOL_CAP; i++) {
		struct syscallrecord rec;
		void *p = mmap(NULL, page_size, PROT_READ | PROT_WRITE,
			       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

		if (p == MAP_FAILED)
			BUG("map name: no mapping for post_mmap() to record");
		memset(&rec, 0, sizeof(rec));
		rec.retval = (unsigned long) p;
		rec.a2 = page_size;
		rec.a3 = PROT_READ | PROT_WRITE;
		rec.a4 = MAP_PRIVATE | MAP_ANONYMOUS;
		syscall_mmap.post(&rec);
	}
	if (head->num_entries != POOL_CAP)
		BUG("map name: post_mmap() did not add its mappings to the anon pool");
	name = head->array[0]->map.name;
	if (name == NULL || strcmp(name, "misc") != 0 ||
	    head->array[1]->map.name != name)
		BUG("map name: post_mmap() did not name its mappings with one static string");

	for (i = 0; i < POOL_CAP; i++) {
		struct object *obj = head->array[i];

		map_destructor(obj);
		if (obj->map.name != NULL)
			BUG("map name: the destructor left a runtime mapping's name set");
		free(obj);
		head->array[i] = NULL;
	}
	head->num_entries = 0;

	if (shm->stats.deferred_free.reject_untracked != before)
		BUG("map name: destroying a runtime mapping went through the tracker");
	if (strcmp(name, "misc") != 0)
		BUG("map name: destroying a runtime mapping touched its name");
}

/*
 * A refill clones every global entry the local pool lacks, but not one the
 * child holed: its VMA no longer covers what the entry says.
 */
static void refill_skips_a_holed_global(void)
{
	struct objhead *anon = &heads[OBJ_LOCAL][0];

	globals[0].map.holed = true;
	clone_global_mmap_pool(OBJ_MMAP_ANON);
	if (anon->num_entries != 0)
		BUG("map name: a refill cloned a global entry the child holed");
	globals[0].map.holed = false;
	clone_global_mmap_pool(OBJ_MMAP_ANON);
	if (anon->num_entries != 1)
		BUG("map name: a refill skipped a global entry that was whole");
	free(anon->array[0]);
	anon->array[0] = NULL;
	anon->num_entries = 0;
}

/*
 * A holed entry's extent can hold anything by the time it is destroyed, so
 * the destructor leaves even a VMA the entry owns alone.  The mapping is
 * real, so a munmap would show.
 */
static void destructor_leaves_a_holed_mapping_alone(void)
{
	struct object obj;
	unsigned char vec;
	void *p = mmap(NULL, 2 * page_size, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	if (p == MAP_FAILED)
		BUG("map name: no mapping for the holed entry");
	memset(&obj, 0, sizeof(obj));
	obj.map.ptr = p;
	obj.map.size = 2 * page_size;
	obj.map.owns_vma = true;
	obj.map.holed = true;
	map_destructor(&obj);
	if (mincore(p, page_size, &vec) != 0)
		BUG("map name: the destructor unmapped a holed entry's extent");
	munmap(p, 2 * page_size);
}

/*
 * A hugetlb mapping's VMA runs on past the length asked for to a huge page
 * boundary (ksys_mmap_pgoff()), and munmap refuses to split it anywhere
 * else (hugetlb_vm_op_split()), so the destructor of an entry that owns one
 * unmaps up to that boundary, while it untracks the pair that was tracked.
 * The mapping is real, a huge page and a half of the default size, and
 * post_mmap() records it; it reserves no huge page, so a host with none
 * free makes it too, and nothing touches it.
 */
static void destructor_unmaps_a_hugetlb_vma_whole(void)
{
	const unsigned long huge = hugetlb_flag_size(MAP_HUGETLB);
	const unsigned long len = huge + huge / 2;
	const unsigned long flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_HUGETLB |
				    MAP_NORESERVE;
	struct objhead *head = pool_head(OBJ_LOCAL, OBJ_MMAP_ANON);
	struct syscallrecord rec;
	struct object *obj;
	unsigned char vec;
	char *p = MAP_FAILED;

	if (huge != 0)
		p = mmap(NULL, len, PROT_READ | PROT_WRITE, flags, -1, 0);
	if (p == MAP_FAILED) {
		printf("(no hugetlb mapping, skipping the destructor's hugetlb unmap) ");
		return;
	}
	memset(&rec, 0, sizeof(rec));
	rec.retval = (unsigned long) p;
	rec.a2 = len;
	rec.a3 = PROT_READ | PROT_WRITE;
	rec.a4 = flags;
	syscall_mmap.post(&rec);
	if (head->num_entries != 1)
		BUG("map name: post_mmap() did not add the hugetlb mapping to the anon pool");
	obj = head->array[0];
	fake_untracks = 0;
	map_destructor(obj);
	if (mincore(p, page_size, &vec) == 0 ||
	    mincore(p + 2 * huge - page_size, page_size, &vec) == 0)
		BUG("map name: the destructor left part of a hugetlb entry's VMA mapped");
	if (fake_untracks != 1 || fake_untracked_addr != (unsigned long) p ||
	    fake_untracked_size != len)
		BUG("map name: the destructor did not untrack the pair a hugetlb entry tracked");
	free(obj);
	head->array[0] = NULL;
	head->num_entries = 0;
}

/* get_rand_mmap_flags()'s modifiers under mmap_fd_noreserve(). */
static unsigned long noreserve_only(unsigned int num,
				    const unsigned long *values)
{
	(void) num;
	(void) values;
	return MAP_NORESERVE;
}

/*
 * The object mmap_fd() takes under mmap_fd_noreserve(), and the entry it adds
 * with it, which joins no pool.  The object is static: mmap_fd() hands one it
 * keeps no entry with to deferred_free_enqueue(), which leaves a pointer the
 * alloc_track never saw where it is rather than free it.
 */
static struct object fd_obj;
static struct object *fd_mapped;

static struct object *fd_obj_alloc(void)
{
	memset(&fd_obj, 0, sizeof(fd_obj));
	return &fd_obj;
}

static bool keep_fd_mapped(struct object *obj, enum obj_scope scope,
			   enum objecttype type)
{
	(void) scope;
	(void) type;
	fd_mapped = obj;
	return true;
}

/*
 * mmap_fd() over @fd for @len bytes, read and write, with every flag word it
 * draws a private mapping of the file, which reserves no huge page whenever
 * it draws modifiers at all, as a hugetlbfs file needs on a host with none
 * free; it draws again after a mapping the kernel refuses.  The entry
 * mmap_fd() adds, or NULL.
 */
static struct object *mmap_fd_noreserve(int fd, const char *name, size_t len)
{
	unsigned long saved[ARRAY_SIZE(mmap_excl_flags)];
	unsigned int i;

	memcpy(saved, mmap_excl_flags, sizeof(saved));
	for (i = 0; i < ARRAY_SIZE(mmap_excl_flags); i++)
		mmap_excl_flags[i] = MAP_PRIVATE;
	fake_rand_bitmask_hook = noreserve_only;
	fake_alloc_object = fd_obj_alloc;
	fake_add_object = keep_fd_mapped;
	fd_mapped = NULL;
	mmap_fd(fd, name, len, PROT_READ | PROT_WRITE, OBJ_MMAP_FILE);
	fake_add_object = pool_add_object;
	fake_alloc_object = pool_alloc_object;
	fake_rand_bitmask_hook = NULL;
	memcpy(mmap_excl_flags, saved, sizeof(saved));
	return fd_mapped;
}

/* Whether /proc/self/maps shows a mapping of the memfd named @name. */
static bool memfd_mapped(const char *name)
{
	char line[512], want[80];
	bool found = false;
	FILE *f = fopen("/proc/self/maps", "r");

	if (f == NULL)
		BUG("map name: no /proc/self/maps to read");
	snprintf(want, sizeof(want), "/memfd:%s ", name);
	while (!found && fgets(line, sizeof(line), f) != NULL)
		found = strstr(line, want) != NULL;
	fclose(f);
	return found;
}

/*
 * A global entry's destructor, the shared one, unmaps all of a hugetlb VMA
 * as well, while it untracks the pair that was tracked, and mmap_fd() learns
 * the huge page size of a hugetlbfs file it maps when it makes the entry,
 * as post_mmap() does.  A mapping it keeps no entry for, as for every file
 * it is handed no length for, it unmaps whole itself.  The file is a
 * hugetlbfs memfd, where the kernel makes one, and nothing touches its
 * pages.
 */
static void hugetlbfs_mappings_go_whole(void)
{
	const unsigned long huge = hugetlb_flag_size(MFD_HUGETLB);
	const int fd = memfd_create("trinity-hugetlbfs", MFD_HUGETLB);
	struct object *obj;
	unsigned char vec;
	char *name, *p;

	if (fd < 0 || huge == 0) {
		printf("(no hugetlbfs memfd, skipping mmap_fd()'s hugetlb unmaps) ");
		if (fd >= 0)
			close(fd);
		return;
	}
	obj = mmap_fd_noreserve(fd, "hugetlbfs", page_size);
	if (obj == NULL)
		BUG("map name: mmap_fd() kept no entry for a hugetlbfs file");
	p = obj->map.ptr;
	name = obj->map.name;
	fake_untracks = 0;
	map_destructor_shared(obj);
	if (mincore(p, page_size, &vec) == 0 ||
	    mincore(p + huge - page_size, page_size, &vec) == 0)
		BUG("map name: the shared destructor left part of a hugetlbfs entry's VMA mapped");
	if (fake_untracks != 1 || fake_untracked_addr != (unsigned long) p ||
	    fake_untracked_size != page_size)
		BUG("map name: the shared destructor did not untrack the pair a hugetlbfs entry tracked");
	free_shared_str(name);

	if (mmap_fd_noreserve(fd, "hugetlbfs", 0) != NULL)
		BUG("map name: mmap_fd() kept an entry for a file it was handed no length for");
	if (memfd_mapped("trinity-hugetlbfs"))
		BUG("map name: mmap_fd() left a hugetlbfs mapping it kept no entry for mapped");
	close(fd);
}

/* get_rand_mmap_flags()'s modifiers under mmap_fd_maps_the_file(). */
static unsigned long anonymous_only(unsigned int num,
				    const unsigned long *values)
{
	(void) num;
	(void) values;
	return MAP_ANONYMOUS;
}

/*
 * mmap_fd() maps the file it is handed, whatever get_rand_mmap_flags()
 * draws: a MAP_ANONYMOUS modifier, or the MAP_DROPPABLE type, which forces
 * one, would make an anonymous mapping and record it as the file's entry.
 * The draw is held to each type, with MAP_ANONYMOUS the only modifier, and
 * run a few times, as half its draws take no modifiers.
 */
static void mmap_fd_maps_the_file(void)
{
	static const unsigned long types[] = { MAP_PRIVATE, MAP_DROPPABLE };
	unsigned long saved[ARRAY_SIZE(mmap_excl_flags)];
	const int fd = memfd_create("trinity-file-draw", 0);
	unsigned int t, i, j;

	if (fd < 0 || ftruncate(fd, page_size) != 0)
		BUG("map name: no memfd to map");
	memcpy(saved, mmap_excl_flags, sizeof(saved));
	fake_rand_bitmask_hook = anonymous_only;
	fake_alloc_object = fd_obj_alloc;
	fake_add_object = keep_fd_mapped;
	for (t = 0; t < ARRAY_SIZE(types); t++) {
		for (j = 0; j < ARRAY_SIZE(mmap_excl_flags); j++)
			mmap_excl_flags[j] = types[t];
		for (i = 0; i < 16; i++) {
			char *name;

			fd_mapped = NULL;
			mmap_fd(fd, "file-draw", page_size, PROT_READ | PROT_WRITE,
				OBJ_MMAP_FILE);
			if (fd_mapped == NULL)
				BUG("map name: mmap_fd() kept no entry for a memfd");
			if ((fd_mapped->map.flags & MAP_ANONYMOUS) ||
			    (fd_mapped->map.flags & MAP_TYPE) == MAP_DROPPABLE ||
			    !memfd_mapped("trinity-file-draw"))
				BUG("map name: mmap_fd() recorded an anonymous mapping as a file's entry");
			name = fd_mapped->map.name;
			map_destructor_shared(fd_mapped);
			free_shared_str(name);
		}
	}
	fake_add_object = pool_add_object;
	fake_alloc_object = pool_alloc_object;
	fake_rand_bitmask_hook = NULL;
	memcpy(mmap_excl_flags, saved, sizeof(saved));
	close(fd);
}

/*
 * A huge page size past 4 GiB, which no pool mapping has and only a stray
 * write to the entry leaves, has neither destructor unmap or untrack
 * anything.  The entry names an address 32 TiB up, where nothing the test
 * maps lies, so an unmap that went ahead would take nothing.
 */
static void destructors_leave_a_scribbled_huge_size_alone(void)
{
	struct object obj;

	memset(&obj, 0, sizeof(obj));
	obj.map.ptr = (void *) (1UL << 45);
	obj.map.size = obj.map.tracked_size = page_size;
	obj.map.huge_size = GB(8);
	obj.map.owns_vma = true;
	fake_untracks = 0;
	map_destructor(&obj);
	map_destructor_shared(&obj);
	if (fake_untracks != 0)
		BUG("map name: a destructor went ahead over a huge page size past 4 GiB");
}

/*
 * The proc_maps oracle observes the mapping before the dirty walk: a
 * W-only mapping the walk mprotects to R|W must not count as an oracle
 * anomaly.  Both are stubs in this binary, stamping one shared tick, so
 * each round where both ran shows which ran first; thousands of rounds,
 * so the 1-in-100 oracle overlaps the 1-in-2 walk plenty.
 */
#define ORACLE_ROUNDS	3000
#define MIN_OVERLAPS	1

static void oracle_runs_before_the_dirty_walk(void)
{
	struct objhead *head = pool_head(OBJ_LOCAL, OBJ_MMAP_ANON);
	unsigned int i, overlaps = 0;

	for (i = 0; i < ORACLE_ROUNDS; i++) {
		struct syscallrecord rec;
		struct object *obj;
		void *p = mmap(NULL, page_size, PROT_WRITE,
			       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

		if (p == MAP_FAILED)
			BUG("map name: no mapping for the oracle-order check");
		memset(&rec, 0, sizeof(rec));
		rec.retval = (unsigned long) p;
		rec.a2 = page_size;
		rec.a3 = PROT_WRITE;
		rec.a4 = MAP_PRIVATE | MAP_ANONYMOUS;
		fake_post_tick = fake_dirty_seq = fake_maps_seq = 0;
		syscall_mmap.post(&rec);
		if (fake_dirty_seq != 0 && fake_maps_seq != 0) {
			overlaps++;
			if (fake_maps_seq > fake_dirty_seq)
				BUG("map name: the proc_maps oracle ran after the dirty walk");
		}

		obj = head->array[head->num_entries - 1];
		map_destructor(obj);
		free(obj);
		head->array[head->num_entries - 1] = NULL;
		head->num_entries--;
	}
	if (overlaps < MIN_OVERLAPS)
		BUG("map name: too few oracle/dirty overlaps to judge the order");
}

/* get_rand_mmap_flags()'s modifier draws, counted: about one draw in two
 * takes one. */
static unsigned int modifier_draws;

static unsigned long count_modifier_draw(unsigned int num,
					 const unsigned long *values)
{
	(void) num;
	(void) values;
	modifier_draws++;
	return 0;
}

/*
 * No flags draw maps a file with no ->mmap, a pipe here as most of procfs,
 * sysfs and /dev in a run, nor one opened write-only, which every mapping
 * needs readable: mmap_fd() gives up on either after the first refusal
 * rather than draw a hundred times.  The draws are held to private file
 * mappings, which an anonymous type or modifier would not be.
 */
static void mmap_fd_gives_up_on_a_fixed_refusal(void)
{
	char path[] = "/tmp/trinity-mmap-fd-test.XXXXXX";
	unsigned long saved[ARRAY_SIZE(mmap_excl_flags)];
	int pipefd[2], wronly, tmp;
	int fds[2];
	unsigned int i;

	tmp = mkstemp(path);
	if (tmp < 0 || pipe(pipefd) != 0)
		BUG("map name: no files to refuse a mapping");
	wronly = open(path, O_WRONLY);
	if (wronly < 0)
		BUG("map name: cannot reopen a file write-only");
	fds[0] = pipefd[0];
	fds[1] = wronly;
	memcpy(saved, mmap_excl_flags, sizeof(saved));
	for (i = 0; i < ARRAY_SIZE(mmap_excl_flags); i++)
		mmap_excl_flags[i] = MAP_PRIVATE;
	fake_rand_bitmask_hook = count_modifier_draw;
	fake_alloc_object = fd_obj_alloc;
	fake_add_object = keep_fd_mapped;
	for (i = 0; i < ARRAY_SIZE(fds); i++) {
		modifier_draws = 0;
		fd_mapped = NULL;
		mmap_fd(fds[i], "refused", page_size, PROT_READ, OBJ_MMAP_FILE);
		if (fd_mapped != NULL || modifier_draws > 1) {
			fprintf(stderr, "map name: fd %d, %u modifier draws\n",
				fds[i], modifier_draws);
			BUG("map name: mmap_fd() drew again for a mapping no draw can make");
		}
	}
	fake_add_object = pool_add_object;
	fake_alloc_object = pool_alloc_object;
	fake_rand_bitmask_hook = NULL;
	memcpy(mmap_excl_flags, saved, sizeof(saved));
	close(wronly);
	close(tmp);
	close(pipefd[0]);
	close(pipefd[1]);
	unlink(path);
}

void maps_name_self_check(void);
void maps_name_self_check(void)
{
	destructor_leaves_a_tracked_name_to_its_owner();
	alloc_object_defaults_to_the_real_one();

	pools_arm();
	clones_borrow_the_global_name();
	destroying_a_clone_leaves_the_name_alone();
	runtime_mappings_borrow_a_static_name();
	oracle_runs_before_the_dirty_walk();
	refill_skips_a_holed_global();
	destructor_leaves_a_holed_mapping_alone();
	destructor_unmaps_a_hugetlb_vma_whole();
	hugetlbfs_mappings_go_whole();
	mmap_fd_maps_the_file();
	mmap_fd_gives_up_on_a_fixed_refusal();
	destructors_leave_a_scribbled_huge_size_alone();
	fake_get_objhead = saved_hook;
	fake_alloc_object = NULL;
	fake_add_object = NULL;
}
