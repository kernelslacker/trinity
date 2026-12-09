/*
 * Self-check for the cleanup of ARG_SOCKADDR and ARG_PATHNAME slots
 * (cleanup_deferred_free() in args/argtype_table.c) when a sanitiser has
 * replaced what the generator put there: the generator's buffer is still the
 * call's to free, and the buffer that took its place, drawn from a pool, is
 * not.
 */

#include <stdbool.h>
#include <string.h>
#include <sys/socket.h>

#include "argtype-ops.h"	/* argtype_get_ops */
#include "debug.h"		/* BUG */
#include "deferred-free.h"	/* alloc_track_lookup, deferred_free_flush */
#include "sanitise.h"		/* generic_free_arg, get_writable_struct */
#include "syscall.h"		/* struct syscallentry */

extern struct childdata *fake_this_child;	/* fake_shm.c */
extern bool fake_zmalloc_tracks;	/* fake_stubs.c */
extern bool fake_sockaddr_alloc;	/* arg_coupling_test.c */

/*
 * A call with a sockaddr in a2 that its sanitiser replaces with a pool
 * buffer, as getsockname and accept do.  The generator's buffer is freed
 * once the cleanup has run and the deferred-free queue is drained.
 */
static void replaced_sockaddr_is_freed(void)
{
	static struct syscallrecord rec;
	struct syscallentry entry = {
		.name = "sockaddr_probe",
		.num_args = 3,
		.argtype = { [1] = ARG_SOCKADDR, [2] = ARG_SOCKADDRLEN },
	};
	void *generated;

	entry.cleanup_arg_mask = compute_cleanup_arg_mask(&entry);
	memset(&rec, 0, sizeof(rec));
	fake_zmalloc_tracks = true;
	fake_sockaddr_alloc = true;
	rec.a2 = argtype_get_ops(ARG_SOCKADDR)->generate(&entry, &rec, 2);
	fake_sockaddr_alloc = false;

	generated = (void *) rec.a2;
	if (generated == NULL || !alloc_track_lookup(generated))
		BUG("arg cleanup: the sockaddr generator made no tracked buffer");

	rec.a2 = (unsigned long) get_writable_struct(sizeof(struct sockaddr_storage));
	if (rec.a2 == 0)
		BUG("arg cleanup: the writable pool gave no buffer");
	generic_free_arg(&entry, &rec);
	deferred_free_flush();
	fake_zmalloc_tracks = false;

	if (alloc_track_lookup(generated))
		BUG("arg cleanup: the sockaddr a sanitiser replaced was never freed");
}

void arg_cleanup_self_check(void);
void arg_cleanup_self_check(void)
{
	fake_this_child = NULL;
	if (get_writable_struct(1) == NULL)
		writable_pool_init();
	replaced_sockaddr_is_freed();
}
