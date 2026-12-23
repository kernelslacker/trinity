#include <stdbool.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <asm/mman.h>

#include "arch.h"
#include "maps.h"

/*
 * Routine to perform various kinds of write operations to a mapping
 * that we created.
 */
void dirty_mapping(struct map *map)
{
	switch (map->prot) {
	case PROT_WRITE:
	case PROT_WRITE|PROT_READ:
	case PROT_WRITE|PROT_EXEC:
	case PROT_WRITE|PROT_READ|PROT_EXEC:
		random_map_writefn(map);
		break;
	case PROT_READ:
	case PROT_READ|PROT_EXEC:
	case PROT_EXEC:
		random_map_readfn(map);
		break;
	case PROT_SEM:
	case PROT_NONE:
	default:
		break;
	}
}

/*
 * Pick a random mapping, and perform some r/w op on it.
 * Called from child on child init, and also periodically
 * from periodic_work()
 */
void dirty_random_mapping(void)
{
	struct map_handle h;
	struct map local;

	if (!get_map_handle(&h))
		return;

	/*
	 * The mmap_fd post-mmap fstat clamp pins obj->map.size to the file's
	 * backed extent at allocation time, but a sibling syscall can
	 * ftruncate() the underlying fd down between then and now.  Walking
	 * the stale stored size SIGBUSes BUS_ADRERR on the first page past
	 * the new EOF.
	 *
	 * Snapshot the map into a stack-local and cut its walk extent to
	 * what the file holds now past the mapping's offset
	 * (map_walk_size()).  obj->map.size itself is left untouched --
	 * other consumers reuse the stored value and a different walker may
	 * race with us; mutating it would leak the narrowed view to anyone
	 * holding the same handle.  No extent, as after an fstat failure or
	 * a reused fd, drops the walk rather than falling back to the stale
	 * stored size.
	 */
	local = *h.map;
	local.size = map_walk_size(&local);
	if (local.size == 0)
		return;

	dirty_mapping(&local);
}
