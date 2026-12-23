/*
 * Self-check for the per-kind name pool (rand/name-pool.c): a name it
 * records is one a later draw can reuse, though the pool does not start on
 * a page boundary, as it does not in a --guard-shared=pools build, whose
 * guard end-aligns it.
 */

#include <stddef.h>
#include <string.h>

#include "debug.h"		/* BUG */
#include "name-pool.h"

extern size_t fake_alloc_shared_offset;	/* fake_stubs.c */

void __real_name_pool_record(enum name_kind kind, const char *name,
			     size_t len);
size_t __real_name_pool_draw_mutated(enum name_kind kind, char *out,
				     size_t out_cap);

void name_pool_self_check(void);
void name_pool_self_check(void)
{
	char out[64];

	/* The first record makes the pool, here 64 bytes into a page. */
	fake_alloc_shared_offset = 64;
	__real_name_pool_record(NAME_KIND_KEY_DESC, "trinity_sess",
				strlen("trinity_sess"));
	fake_alloc_shared_offset = 0;
	if (__real_name_pool_draw_mutated(NAME_KIND_KEY_DESC, out,
					  sizeof(out)) == 0)
		BUG("name pool: a pool off a page boundary kept no name");
}
