/*
 * Hooks of fake_objects.c for the code that looks a pool up, allocates a
 * pool object and adds it to a pool.  tests/Makefile wraps get_objhead(),
 * alloc_object() and add_object(); a test that drives such code sets the
 * hooks for its call and clears them after.  Unset, get_objhead() is a
 * fake in fake_objects.c, which aborts the run, and alloc_object() and
 * add_object() are the real ones from objects/registry.c and
 * objects/registry-lifecycle.c.  A fake_add_object hook reports whether
 * it pooled the object, as add_object() does.
 */
#pragma once

#include "objects.h"

extern struct objhead *(*fake_get_objhead)(enum obj_scope scope,
					   enum objecttype type);
extern struct object *(*fake_alloc_object)(void);
extern bool (*fake_add_object)(struct object *obj, enum obj_scope scope,
			       enum objecttype type);

/* Set, the wrapped set_object_fd() is the real one rather than an abort. */
extern bool fake_set_object_fd_real;

/* Set, the parent's fd hash takes no more fds. */
extern bool fake_fd_hash_full;

/* A fake_get_objhead hook under which no pool exists, so code that
 * draws from one takes its empty-pool arm. */
struct objhead *fake_no_objhead(enum obj_scope scope, enum objecttype type);
