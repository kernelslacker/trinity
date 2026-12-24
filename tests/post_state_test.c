/*
 * Self-check for the post_state ownership table (utils/post_state.c).  A
 * registration is meant to live for one dispatch: the handler that made it
 * releases it from .post or .cleanup.  Plenty of paths do not: a claim gate
 * that rejects zeroes rec->post_state and leaves the entry, a release that
 * bails on a wrong owner or a bad magic marks nothing released, and a
 * handler that releases only from .post is skipped when the dispatcher
 * refuses the retval.  Each such entry would sit in one of the 64 slots for
 * the child's life, and a full table silently refuses every later
 * registration, so every .post that claims a snapshot then fails as not
 * owned.  A registration therefore reclaims the entries earlier dispatches
 * left behind, and looks for its own pointer before it takes a slot.
 *
 * The table is reached through __real_, as the suites that run sanitisers
 * over a stand-in table keep theirs.  The pointers are made up: nothing
 * here dereferences one but the tagged install, which gets real chunks.
 */

#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "child.h"		/* struct childdata */
#include "debug.h"		/* BUG */
#include "fake_parent.h"
#include "shm.h"
#include "syscall.h"		/* struct syscallrecord */

bool __real_post_state_is_owned(const void *p);
void __real_post_state_register(void *p);
void __real_post_state_release(struct syscallrecord *rec, void *snap);
void __real_post_state_install_sized(struct syscallrecord *rec, void *snap,
				     size_t size);

extern struct childdata *fake_this_child;	/* fake_shm.c */

/* POST_STATE_TABLE_SIZE in utils/post_state.c. */
#define SLOTS		64

/*
 * Pointer number @k of bucket @h: the table hashes on bits 4-9, so the
 * pointers of one bucket collide and probe on to the next slot.
 */
#define CHUNK(h, k)	((void *)(uintptr_t)(0x7f0000100000UL + \
					     (((k) * SLOTS + (h)) << 4)))

static struct childdata *child;

/* The next dispatch, as the child loop's op_nr counts it. */
static void next_dispatch(void)
{
	child->op_nr++;
}

static void expect_owned(const void *p, bool want, const char *why)
{
	if (__real_post_state_is_owned(p) != want)
		BUG(why);
}

/*
 * Entries nothing ever releases, one per dispatch: the table is no fuller
 * for the dispatches behind it than for the one running, so a registration
 * is never refused for them.
 */
static void stranded_entries_do_not_fill_the_table(void)
{
	unsigned int n;

	for (n = 0; n < SLOTS + 8; n++) {
		next_dispatch();
		__real_post_state_register(CHUNK(n % SLOTS, n / SLOTS));
		expect_owned(CHUNK(n % SLOTS, n / SLOTS), true,
			     "post_state: a stranded entry from an earlier dispatch kept a registration out of the table");
	}
}

/*
 * Within one dispatch nothing is stale: the table fills, the registration
 * past the last slot is the one dropped, and no live entry is reclaimed to
 * make room.
 */
static void one_dispatch_keeps_what_it_registered(void)
{
	unsigned int n;

	next_dispatch();
	for (n = 0; n < SLOTS; n++)
		__real_post_state_register(CHUNK(n, 2));
	__real_post_state_register(CHUNK(0, 3));

	for (n = 0; n < SLOTS; n++)
		expect_owned(CHUNK(n, 2), true,
			     "post_state: an entry of the running dispatch was reclaimed");
	expect_owned(CHUNK(0, 3), false,
		     "post_state: registered into a table with no free slot");
}

/*
 * A pointer already live in this dispatch is one entry, wherever it sits in
 * the probe chain.  Here it sits behind a colliding entry that is released
 * afterwards, so a probe that takes the first free slot before it looks for
 * the pointer finds that slot first and makes a second entry.
 */
static void live_pointer_is_one_entry(void)
{
	struct syscallrecord rec;
	unsigned int n;

	memset(&rec, 0, sizeof(rec));
	next_dispatch();
	__real_post_state_register(CHUNK(5, 4));	/* takes the hash slot */
	__real_post_state_register(CHUNK(5, 5));	/* probes on to the next */
	__real_post_state_release(&rec, CHUNK(5, 4));	/* frees the hash slot */
	__real_post_state_register(CHUNK(5, 5));	/* once more */

	/* The rest of the table: with one entry for the pointer, 63 fit. */
	for (n = 0; n < SLOTS - 1; n++)
		__real_post_state_register(CHUNK(n, 6));
	for (n = 0; n < SLOTS - 1; n++)
		expect_owned(CHUNK(n, 6), true,
			     "post_state: a pointer registered twice took two slots");
}

/*
 * A pointer an earlier dispatch left live and a later one registers again,
 * an address reused after its first owner dropped it without a release, is
 * the new owner's: the entry carries the new tag, so the release the new
 * owner makes is not a wrong-owner one.
 */
static void reregistered_pointer_takes_the_new_tag(void)
{
	struct syscallrecord first, second;
	unsigned long *snap = calloc(1, 64);
	unsigned long wrong_owner =
		shm->stats.deferred_free.post_state_release_reject_wrong_owner;

	if (snap == NULL)
		BUG("post_state: out of memory");
	memset(&first, 0, sizeof(first));
	memset(&second, 0, sizeof(second));
	first.nr = 11;
	second.nr = 12;

	next_dispatch();
	*snap = 0x1111;
	__real_post_state_install_sized(&first, snap, 64);
	next_dispatch();
	*snap = 0x2222;
	__real_post_state_install_sized(&second, snap, 64);

	__real_post_state_release(&second, snap);
	if (shm->stats.deferred_free.post_state_release_reject_wrong_owner !=
	    wrong_owner)
		BUG("post_state: the new owner's release of a re-registered pointer was refused as another handler's");

	/* The release handed the chunk to deferred free, which refuses a
	 * chunk it never tracked, so it is still ours. */
	free(snap);
}

void post_state_self_check(void);
void post_state_self_check(void)
{
	child = fake_childdata_calloc();
	if (child == NULL)
		BUG("post_state: no childdata");
	fake_this_child = child;

	stranded_entries_do_not_fill_the_table();
	one_dispatch_keeps_what_it_registered();
	live_pointer_is_one_entry();
	reregistered_pointer_takes_the_new_tag();

	fake_this_child = NULL;
	free(child);
}
