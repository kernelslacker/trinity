/*
 * Self-check for --enable-fds (fds/fds-param.c) and the init sweep it
 * sizes (open_fds() in fds/fds-init.c): a provider named more than once
 * counts once, a sweep with no enabled provider left to initialise ends
 * instead of looping, and a run that names no provider still mixes up the
 * init order.  Each case runs in a child of its own, since the parser and
 * the sweep keep their state in globals, and an alarm turns a sweep that
 * does not end into a failure and not a hang.
 */

#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "debug.h"		/* BUG */
#include "fake_objects.h"	/* fake_get_objhead */
#include "fd.h"			/* process_fds_param, open_fds */
#include "fds/fds-internal.h"	/* num_fd_providers_to_enable, fd_providers */
#include "list.h"
#include "objects.h"		/* struct objhead */
#include "rnd.h"		/* rnd_seed */
#include "utils.h"		/* waitpid_eintr */

/* How long a case may run before it counts as a sweep that never ends. */
#define CASE_ALARM_S	10

static int init_ok(void)
{
	return 1;
}

static int init_fail(void)
{
	return 0;
}

static struct objhead *head_hook(enum obj_scope scope, enum objecttype type)
{
	static struct objhead head;

	(void) scope;
	(void) type;
	return &head;
}

/* Exit codes of a case's child, in the order its checks run. */
#define BAD_COUNT	3
#define BAD_RESULT	4
#define BAD_INITIALIZED	5

/* --enable-fds=fakeok,fakeok,fakeok,fakeok */
static int name_repeated_in_a_list(void)
{
	char list[] = "fakeok,fakeok,fakeok,fakeok";

	process_fds_param(list, true);
	if (num_fd_providers_to_enable != 1)
		return BAD_COUNT;
	if (!open_fds())
		return BAD_RESULT;
	return num_fd_providers_initialized == 1 ? 0 : BAD_INITIALIZED;
}

/* --enable-fds=fakeok --enable-fds=fakeok */
static int name_repeated_in_two_options(void)
{
	char first[] = "fakeok";
	char second[] = "fakeok";

	process_fds_param(first, true);
	process_fds_param(second, true);
	if (num_fd_providers_to_enable != 1)
		return BAD_COUNT;
	return open_fds() ? 0 : BAD_RESULT;
}

/* --enable-fds=fakefail,fakefail,fakefail: a provider that cannot come
 * up leaves nothing to initialise, and nothing enabled. */
static int failing_name_repeated(void)
{
	char list[] = "fakefail,fakefail,fakefail";

	process_fds_param(list, true);
	return open_fds() ? BAD_RESULT : 0;
}

/* A count of providers to enable that outruns the ones there are, which
 * the parser no longer produces, must not keep the sweep waiting for
 * providers that will never come. */
static int count_past_the_providers(void)
{
	char list[] = "fakeok";

	process_fds_param(list, true);
	num_fd_providers_to_enable = 8;
	return open_fds() ? 0 : BAD_RESULT;
}

static void run_case(const char *what, int (*body)(void))
{
	struct fd_provider prov = { .objtype = OBJ_FD_PIPE, .enabled = true };
	int status;
	pid_t pid;

	fflush(stdout);
	pid = fork();
	if (pid < 0)
		BUG("fd enable: fork failed");
	if (pid == 0) {
		alarm(CASE_ALARM_S);
		prov.name = "fakeok";
		prov.init = init_ok;
		register_fd_provider(&prov);
		prov.name = "fakefail";
		prov.init = init_fail;
		register_fd_provider(&prov);
		fake_get_objhead = head_hook;
		_exit(body());
	}
	if (waitpid_eintr(pid, &status, 0) != pid)
		BUG("fd enable: cannot wait for the case");

	if (WIFSIGNALED(status) && WTERMSIG(status) == SIGALRM) {
		fprintf(stderr, "fd enable: %s: the init sweep never ended\n", what);
		BUG("fd enable: a case ran out its alarm");
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "fd enable: %s: status 0x%x\n", what, status);
		BUG("fd enable: a case failed");
	}
}

/* Providers that note the order open_fds() brings them up in. */
#define ORDER_PROVIDERS	8

static unsigned int init_order[ORDER_PROVIDERS];
static unsigned int inits;

#define ORDER_INIT(n)					\
static int order_init_##n(void)				\
{							\
	if (inits < ORDER_PROVIDERS)			\
		init_order[inits++] = n;		\
	return 1;					\
}
ORDER_INIT(0)
ORDER_INIT(1)
ORDER_INIT(2)
ORDER_INIT(3)
ORDER_INIT(4)
ORDER_INIT(5)
ORDER_INIT(6)
ORDER_INIT(7)

static int (*const order_inits[ORDER_PROVIDERS])(void) = {
	order_init_0, order_init_1, order_init_2, order_init_3,
	order_init_4, order_init_5, order_init_6, order_init_7,
};

/*
 * One run that names no provider, as a default or --disable-fds run does,
 * with the RNG seeded by @seed.  Its child exits 0 when the providers came
 * up out of registration order, 1 when in it, and 2 when not all of them
 * came up.
 */
static int default_run_order(uint64_t seed)
{
	static const char *const names[ORDER_PROVIDERS] = {
		"order0", "order1", "order2", "order3",
		"order4", "order5", "order6", "order7",
	};
	struct fd_provider prov = { .objtype = OBJ_FD_PIPE, .enabled = true };
	struct list_head *node;
	unsigned int i;
	int status;
	pid_t pid;

	fflush(stdout);
	pid = fork();
	if (pid < 0)
		BUG("fd enable: fork failed");
	if (pid == 0) {
		alarm(CASE_ALARM_S);
		/* The providers linked into test-bin registered at load time,
		 * enabled, and would come up too. */
		if (fd_providers != NULL) {
			list_for_each(node, &fd_providers->list)
				((struct fd_provider *) node)->enabled = false;
		}
		for (i = 0; i < ORDER_PROVIDERS; i++) {
			prov.name = names[i];
			prov.init = order_inits[i];
			register_fd_provider(&prov);
		}
		fake_get_objhead = head_hook;
		rnd_seed(seed);
		if (!open_fds() || inits != ORDER_PROVIDERS)
			_exit(2);
		for (i = 0; i < ORDER_PROVIDERS; i++) {
			if (init_order[i] != i)
				_exit(0);
		}
		_exit(1);
	}
	if (waitpid_eintr(pid, &status, 0) != pid)
		BUG("fd enable: cannot wait for the case");
	if (!WIFEXITED(status) || WEXITSTATUS(status) > 1) {
		fprintf(stderr, "fd enable: a run naming no provider: seed %lu: status 0x%x\n",
			(unsigned long) seed, status);
		BUG("fd enable: a run naming no provider did not bring every provider up");
	}
	return WEXITSTATUS(status);
}

/* fds/CLAUDE.md's randomized init order holds for a run that names no
 * provider too.  Any one seed may come out in registration order; eight
 * all doing so means the random half never ran. */
static void default_run_mixes_init_order(void)
{
	uint64_t seed;

	for (seed = 1; seed <= 8; seed++) {
		if (default_run_order(seed) == 0)
			return;
	}
	fprintf(stderr, "fd enable: eight runs naming no provider all came up in registration order\n");
	BUG("fd enable: a run naming no provider keeps the link order");
}

void fd_enable_self_check(void);
void fd_enable_self_check(void)
{
	run_case("a name repeated in a list", name_repeated_in_a_list);
	run_case("a name repeated in two options", name_repeated_in_two_options);
	run_case("a failing name repeated", failing_name_repeated);
	run_case("a count past the providers", count_past_the_providers);
	default_run_mixes_init_order();
}
