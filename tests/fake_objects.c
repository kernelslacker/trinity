/*
 * Object pool and name pool stand-ins for the sanitisers that
 * sanitiser_owned_mask_test.c runs.  The name pool is empty unless a test
 * hands it a name, and the real pool readers find the pools a test
 * installs through get_objhead().
 * What only a post handler or a pool initialiser reaches aborts the test,
 * unless a test installs a hook for the call it drives: dup_pool_test.c
 * hooks find_local_object_by_fd() and get_objhead(), maps_name_test.c
 * alloc_object() and add_object(), canary_path_test.c get_objhead(),
 * alloc_object() and add_object(), post_oracle_test.c
 * prop_ring_push_scalar().
 */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fake_objects.h"
#include "name-pool.h"
#include "objects.h"
#include "objects-internal.h"
#include "prop_ring.h"
#include "sanitise.h"

struct object *(*fake_find_local_object_by_fd)(enum objecttype type, int fd);
struct objhead *(*fake_get_objhead)(enum obj_scope scope, enum objecttype type);
struct object *(*fake_alloc_object)(void);
bool (*fake_add_object)(struct object *obj, enum obj_scope scope,
			enum objecttype type);
void (*fake_prop_ring_push_scalar)(unsigned int nr, long scalar_val,
				   enum scalar_kind kind);

/* The real alloc_object() of objects/registry.c, unless a test hooks it. */
struct object *__real_alloc_object(void);
struct object *__wrap_alloc_object(void);
struct object *__wrap_alloc_object(void)
{
	if (fake_alloc_object != NULL)
		return fake_alloc_object();
	return __real_alloc_object();
}

/* The real add_object() of objects/registry-lifecycle.c, unless a test
 * hooks it. */
bool __real_add_object(struct object *obj, enum obj_scope scope,
		       enum objecttype type);
bool __wrap_add_object(struct object *obj, enum obj_scope scope,
		       enum objecttype type);
bool __wrap_add_object(struct object *obj, enum obj_scope scope,
		       enum objecttype type)
{
	if (fake_add_object != NULL)
		return fake_add_object(obj, scope, type);
	return __real_add_object(obj, scope, type);
}

/* The fd hashes of objects/fdhash.c and objects/local.c are not linked,
 * the lookups beside them being fakes of the tests' own: a pool a test
 * builds keeps no index by fd, and the parent's has room, unless a test
 * says it is full. */
bool fake_fd_hash_full;

bool fd_hash_insert(int fd, struct object *obj, enum objecttype type)
{
	(void)fd; (void)obj; (void)type;
	return !fake_fd_hash_full;
}

void fd_hash_remove(int fd)
{
	(void)fd;
}

void local_fd_hash_insert(struct objhead *head, int fd, struct object *obj)
{
	(void)head; (void)fd; (void)obj;
}

void local_fd_hash_remove(struct objhead *head, int fd)
{
	(void)head; (void)fd;
}

/* The real set_object_fd() of objects/dispatch.c, linked for
 * fd_from_object(), is not meant to be reached, unless a test that runs
 * the real publish_resource() says it is. */
bool fake_set_object_fd_real;
void __real_set_object_fd(struct object *obj, enum objecttype type, int fd);
void __wrap_set_object_fd(struct object *obj, enum objecttype type, int fd);
void __wrap_set_object_fd(struct object *obj, enum objecttype type, int fd)
{
	if (fake_set_object_fd_real) {
		__real_set_object_fd(obj, type, fd);
		return;
	}
	fprintf(stderr, "fake set_object_fd called unexpectedly\n");
	abort();
}

void prop_ring_push_scalar(unsigned int nr, long scalar_val,
			   enum scalar_kind kind)
{
	if (fake_prop_ring_push_scalar != NULL) {
		fake_prop_ring_push_scalar(nr, scalar_val, kind);
		return;
	}
	fprintf(stderr, "fake prop_ring_push_scalar called unexpectedly\n");
	abort();
}

void register_returned_pid(pid_t pid)
{
	(void)pid;
	fprintf(stderr, "fake register_returned_pid called unexpectedly\n");
	abort();
}

struct object *find_local_object_by_fd(enum objecttype type, int fd)
{
	if (fake_find_local_object_by_fd != NULL)
		return fake_find_local_object_by_fd(type, fd);
	fprintf(stderr, "fake find_local_object_by_fd called unexpectedly\n");
	abort();
}

/* REG_GLOBAL_OBJ() runs this from a constructor in each TU that uses it. */
void register_global_obj_init(struct global_obj_entry *entry)
{
	(void)entry;
}

struct objhead *fake_no_objhead(enum obj_scope scope, enum objecttype type)
{
	(void)scope; (void)type;
	return NULL;
}

struct objhead *__wrap_get_objhead(enum obj_scope scope, enum objecttype type);
struct objhead *__wrap_get_objhead(enum obj_scope scope, enum objecttype type)
{
	if (fake_get_objhead != NULL)
		return fake_get_objhead(scope, type);
	fprintf(stderr, "fake get_objhead called unexpectedly\n");
	abort();
}

/* Wrapped at link time: every caller but name_pool_test.c, which takes the
 * real rand/name-pool.c through __real_, sees an empty pool, unless a test
 * sets a name for it to hand out, as keyctl_test.c does the names of the
 * per-uid keyrings. */
const char *fake_name_pool_name;

size_t __wrap_name_pool_draw_mutated(enum name_kind kind, char *out,
				     size_t out_cap);
size_t __wrap_name_pool_draw_mutated(enum name_kind kind, char *out,
				     size_t out_cap)
{
	size_t len;

	(void)kind;
	if (fake_name_pool_name == NULL)
		return 0;
	len = strnlen(fake_name_pool_name, out_cap);
	memcpy(out, fake_name_pool_name, len);
	return len;
}

void __wrap_name_pool_record(enum name_kind kind, const char *name,
			     size_t len);
void __wrap_name_pool_record(enum name_kind kind, const char *name,
			     size_t len)
{
	(void)kind; (void)name; (void)len;
}
