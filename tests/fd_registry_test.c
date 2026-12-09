/*
 * Self-check for register_fd_provider() (fds/fds-registry.c): the node it
 * links is the one open_fds() puts in active_providers[] and the pickers
 * read, so it must carry every field of the descriptor.  Only initialized,
 * which open_fds() owns, starts false whatever the descriptor says.
 */

#include <stdbool.h>
#include <stddef.h>
#include <string.h>

#include "debug.h"		/* BUG */
#include "fd.h"
#include "fds/fds-internal.h"
#include "list.h"

static int fake_init(void)
{
	return 1;
}

static int fake_get(void)
{
	return 2;
}

static void fake_child_init(struct childdata *child)
{
	(void) child;
}

static void fake_child_ops(void)
{
}

static void fake_try_replenish(unsigned int budget)
{
	(void) budget;
}

void fd_registry_self_check(void);
void fd_registry_self_check(void)
{
	const struct fd_provider proto = {
		.name = "registry-readback",
		.objtype = OBJ_FD_MQ,
		.init = fake_init,
		.get = fake_get,
		.child_init = fake_child_init,
		.child_ops = fake_child_ops,
		.try_replenish = fake_try_replenish,
		.enabled = true,
		.initialized = true,
		.poll_can_block = true,
		.local_pool = true,
	};
	const struct fd_provider *node = NULL;
	unsigned int before = num_fd_providers;
	struct list_head *pos;

	register_fd_provider(&proto);
	if (num_fd_providers != before + 1)
		BUG("registry: registering did not count the provider");

	list_for_each(pos, &fd_providers->list) {
		if (strcmp(((struct fd_provider *) pos)->name, proto.name) == 0)
			node = (struct fd_provider *) pos;
	}
	if (node == NULL)
		BUG("registry: the registered provider is not in the list");

	if (node->objtype != proto.objtype)
		BUG("registry: objtype was not carried over");
	if (node->init != proto.init || node->get != proto.get)
		BUG("registry: init or get was not carried over");
	if (node->child_init != proto.child_init ||
	    node->child_ops != proto.child_ops)
		BUG("registry: a child hook was not carried over");
	if (node->try_replenish != proto.try_replenish)
		BUG("registry: try_replenish was not carried over");
	if (node->enabled != proto.enabled)
		BUG("registry: enabled was not carried over");
	if (node->poll_can_block != proto.poll_can_block)
		BUG("registry: poll_can_block was not carried over");
	if (!node->local_pool)
		BUG("registry: local_pool was not carried over");
	if (node->initialized)
		BUG("registry: a provider registered already initialized");
}
