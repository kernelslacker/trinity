/*
 * Self-check for the fd-typed run of enum objecttype, OBJ_FD_FIRST to
 * OBJ_FD_LAST (include/object-types.h).  The pool walks that retire a
 * closed fd's objects, and add_object()'s fd check, take a type inside the
 * run for an fd's and one outside it for not; fd_from_object() has a list
 * of its own of the types that hold an fd, and the two must be the same
 * set.  A cleared object reads fd 0 through every member that list names.
 */

#include <stdbool.h>
#include <string.h>

#include "debug.h"		/* BUG */
#include "objects.h"		/* fd_from_object */

void obj_fd_range_self_check(void);
void obj_fd_range_self_check(void)
{
	struct object obj;
	unsigned int type;

	for (type = OBJ_NONE; type < MAX_OBJECT_TYPES; type++) {
		bool in_run = type >= OBJ_FD_FIRST && type <= OBJ_FD_LAST;
		bool holds_fd;

		memset(&obj, 0, sizeof(obj));
		holds_fd = fd_from_object(&obj, (enum objecttype) type) == 0;
		if (holds_fd && !in_run)
			BUG("obj fd range: an object type outside the fd-typed run holds an fd");
		if (!holds_fd && in_run)
			BUG("obj fd range: an object type inside the fd-typed run holds no fd");
	}
}
