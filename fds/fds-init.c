#include <stddef.h>
#include <string.h>

#include "debug.h"	/* BUG */
#include "fd.h"
#include "fds-internal.h"
#include "list.h"
#include "object-types.h"
#include "objects.h"
#include "random.h"
#include "trinity.h"
#include "utils.h"

unsigned int num_fd_providers_to_enable = 0;	// the --enable-fds names, else every enabled provider
unsigned int num_fd_providers_enabled = 0;	// final num we enabled.
unsigned int num_fd_providers_initialized = 0;	// num we called ->init on

/* Array of enabled+initialized providers for O(1) random selection. */
struct fd_provider **active_providers = NULL;
unsigned int num_active_providers = 0;
unsigned int active_providers_cap = 0;

/*
 * One lap over the providers, each skipped with even odds when @do_rand,
 * to mix up the init order.  Returns how many enabled providers it found
 * still waiting to be initialized, the skipped ones among them: none
 * means there is nothing left to initialize.
 */
static unsigned int __open_fds(bool do_rand)
{
	struct list_head *node;
	unsigned int waiting = 0;

	list_for_each(node, &fd_providers->list) {
		struct fd_provider *provider;

		provider = (struct fd_provider *) node;

		/* disabled on cmdline */
		if (provider->enabled == false)
			continue;

		/* already done */
		if (provider->initialized == true)
			continue;

		waiting++;

		if (do_rand == true) {
			/* to mix up init order */
			if (RAND_BOOL())
				continue;
		}

		/* Print before calling so a stall inside provider->init() is
		 * pinned to the last-printed name.  Mirrors the existing
		 * "Initializing %s objects." line that init_global_objects()
		 * emits for REG_GLOBAL_OBJ entries. */
		output(1, "Initializing %s fds.\n", provider->name);
		last_init_reason = FD_INIT_REASON_NONE;
		last_init_errno = 0;
		last_init_detail[0] = '\0';
		provider->enabled = provider->init();
		if (provider->enabled == true) {
			provider->initialized = true;
			num_fd_providers_initialized++;
			num_fd_providers_enabled++;
		} else {
			if (last_init_reason != FD_INIT_REASON_NONE)
				outputstd("Error during initialization of %s: reason=%s errno=%d (%s) detail=%s\n",
					provider->name,
					fd_init_reason_name(last_init_reason),
					last_init_errno,
					last_init_errno != 0 ? strerror(last_init_errno) : "-",
					last_init_detail[0] != '\0' ? last_init_detail : "-");
			else
				outputstd("Error during initialization of %s\n", provider->name);
			if (num_fd_providers_to_enable > 0)
				num_fd_providers_to_enable--;
		}
	}
	return waiting;
}

bool open_fds(void)
{
	struct list_head *node;

	/* A run that names no provider, a default or --disable-fds one, brings
	 * up every enabled provider: count them, so that the random half below
	 * mixes their order up too. */
	if (num_fd_providers_to_enable == 0) {
		list_for_each(node, &fd_providers->list) {
			if (((struct fd_provider *) node)->enabled)
				num_fd_providers_to_enable++;
		}
	}

	/* Open half the providers randomly, or all there are to open */
	while (num_fd_providers_initialized < (num_fd_providers_to_enable / 2)) {
		if (__open_fds(true) == 0)
			break;
	}

	/* Now open any leftovers */
	__open_fds(false);

	/* Build array of active providers for O(1) random selection. */
	active_providers_cap = num_fd_providers_enabled > 0 ?
			       num_fd_providers_enabled : 1;
	active_providers = zmalloc(active_providers_cap *
				   sizeof(struct fd_provider *));
	num_active_providers = 0;
	list_for_each(node, &fd_providers->list) {
		struct fd_provider *provider = (struct fd_provider *) node;

		if (provider->enabled && provider->initialized)
			active_providers[num_active_providers++] = provider;
	}
	/* get_new_random_fd() gathers the active providers in an array of
	 * MAX_OBJECT_TYPES on its stack. */
	if (num_active_providers > MAX_OBJECT_TYPES)
		BUG("more active fd providers than MAX_OBJECT_TYPES");

	output(0, "Enabled %d/%d fd providers. initialized:%d.\n",
		num_fd_providers_enabled, num_fd_providers, num_fd_providers_initialized);

	/*
	 * Per-provider initial pool size.  Pools populate once here at
	 * init and only drain afterwards -- the ->try_replenish hooks
	 * push fresh fds into a child's live_fds ring, never into the
	 * OBJ_GLOBAL pool -- so this is the entire lifetime budget for
	 * each pool.  Logging it once at startup makes runtime depletion
	 * (sustained -1 returns from get_new_random_fd, fd_random_exhausted
	 * bumps) interpretable: a provider that started with 8 entries
	 * was always going to bottom out fast under close / dup2-replace
	 * churn, where a provider that started with 50+ survives much
	 * longer.
	 */
	{
		unsigned int j;

		for (j = 0; j < num_active_providers; j++) {
			struct fd_provider *prov = active_providers[j];
			struct objhead *head;

			if (prov == NULL)
				continue;
			head = get_objhead(OBJ_GLOBAL, prov->objtype);
			output(0, "fd_provider init pool size: %s = %u\n",
			       prov->name,
			       head != NULL ? head->num_entries : 0);
		}
	}

	return num_fd_providers_enabled > 0;
}
