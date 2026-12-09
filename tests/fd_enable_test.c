/*
 * Self-check for --enable-fds (fds/fds-param.c) and the init sweep it
 * sizes (open_fds() in fds/fds-init.c): a provider named more than once
 * counts once, and a sweep with no enabled provider left to initialise
 * ends instead of looping.  Each case runs in a child of its own, since
 * the parser and the sweep keep their state in globals, and an alarm
 * turns a sweep that does not end into a failure and not a hang.
 */

#include <signal.h>
#include <stdio.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "debug.h"		/* BUG */
#include "fake_objects.h"	/* fake_get_objhead */
#include "fd.h"			/* process_fds_param, open_fds */
#include "fds/fds-internal.h"	/* num_fd_providers_to_enable */
#include "objects.h"		/* struct objhead */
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

void fd_enable_self_check(void);
void fd_enable_self_check(void)
{
	run_case("a name repeated in a list", name_repeated_in_a_list);
	run_case("a name repeated in two options", name_repeated_in_two_options);
	run_case("a failing name repeated", failing_name_repeated);
	run_case("a count past the providers", count_past_the_providers);
}
