/*
 * Self-check for the fork-die-respawn detector (main/reap-fastdie.c): a
 * ring of children that all died young with a non-zero exit status stops
 * the run with EXIT_SHM_CORRUPTION.  In a targeted run (-c, -r, -g) the
 * reasons a run ends on its own terms are not deaths of that kind, and
 * two reasons are exempt in every run, as is a signal death, a clean exit
 * or a child that lived.  The ring is private to the task that fills it,
 * so each stream of reaps runs in a task of its own.
 */

#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "debug.h"		/* BUG */
#include "exit.h"
#include "main-internal.h"	/* spawn_times */
#include "params.h"		/* do_specific_syscall, desired_group */
#include "shm.h"
#include "syscall.h"		/* GROUP_NONE */
#include "utils-macros.h"	/* ARRAY_SIZE */
#include "utils.h"		/* waitpid_eintr, mono_ns */

#include "fake_parent.h"

/* The real detector: fake_parent.c's record_reap() stands in for it. */
void __real_record_reap(int childno, int childstatus);

#define EXITED(code)	W_EXITCODE(code, 0)
#define KILLED(sig)	W_EXITCODE(0, sig)

/* Well past the size of the ring, so a stream that can trip it does. */
#define REAPS		256

/* What a task reports: the run's exit reason when it was filled. */
enum verdict { QUIET, TRIPPED, OTHER_REASON, NOT_RUN };

static const char *const verdict_names[] = {
	"stayed quiet", "tripped", "stopped the run for another reason",
	"was never filled",
};

enum run_mode { DEFAULT_RUN, SYSCALL_RUN, RANDOM_RUN, GROUP_RUN, NR_MODES };

static const char *const mode_names[NR_MODES] = {
	"default run", "-c", "-r", "-g",
};

/*
 * The wait statuses of the children reaped, in turn, each of which lived
 * @lifetime seconds; and whether the ring trips on them in a default run
 * and in a targeted one.
 */
struct stream {
	const char *what;
	int status[2];
	unsigned int nr;
	time_t lifetime;
	bool trips_default;
	bool trips_targeted;
};

static const struct stream streams[] = {
	{ "failures", { EXITED(EXIT_REPARENT_PROBLEM) }, 1, 0, true, true },
	/* These name no reason, so they are no clean one. */
	{ "status NUM_EXIT_REASONS", { EXITED(NUM_EXIT_REASONS) }, 1, 0, true, true },
	{ "status 255", { EXITED(255) }, 1, 0, true, true },

	/* What a child racing the end of the run exits with. */
	{ "EXIT_REACHED_COUNT", { EXITED(EXIT_REACHED_COUNT) }, 1, 0, true, false },
	{ "EXIT_SIGINT", { EXITED(EXIT_SIGINT) }, 1, 0, true, false },
	{ "EXIT_USER_REQUEST", { EXITED(EXIT_USER_REQUEST) }, 1, 0, true, false },
	{ "EXIT_EPOCH_DONE", { EXITED(EXIT_EPOCH_DONE) }, 1, 0, true, false },
	{ "EXIT_MAX_RUNTIME", { EXITED(EXIT_MAX_RUNTIME) }, 1, 0, true, false },

	/* Exempt in every run. */
	{ "EXIT_MAIN_DISAPPEARED", { EXITED(EXIT_MAIN_DISAPPEARED) }, 1, 0, false, false },
	{ "EXIT_NO_SYSCALLS_ENABLED", { EXITED(EXIT_NO_SYSCALLS_ENABLED) }, 1, 0, false, false },

	/* Not a young death with a failure status.  SIGKILL is 9, which a
	 * child exits with for EXIT_REPARENT_PROBLEM: read as a positive
	 * status, the signal would count. */
	{ "a clean exit", { EXITED(EXIT_SUCCESS) }, 1, 0, false, false },
	{ "a death by SIGKILL", { KILLED(SIGKILL) }, 1, 0, false, false },
	{ "failures after 2 s", { EXITED(EXIT_REPARENT_PROBLEM) }, 1, 2, false, false },
	{ "failures after 1 s", { EXITED(EXIT_REPARENT_PROBLEM) }, 1, 1, true, true },

	/* The ring trips only when every entry in it is such a death. */
	{ "failures among clean exits",
	  { EXITED(EXIT_REPARENT_PROBLEM), EXITED(EXIT_SUCCESS) }, 2, 0, false, false },
	{ "failures among EXIT_REACHED_COUNT",
	  { EXITED(EXIT_REACHED_COUNT), EXITED(EXIT_REPARENT_PROBLEM) }, 2, 0, true, false },
};

/*
 * Reap @s in a task of its own, as a @mode run, and report how the run
 * ended.  The bail dumps /proc/self/status, which has no business in the
 * test log.
 */
static enum verdict run_stream(const struct stream *s, enum run_mode mode)
{
	int status;
	pid_t pid;

	fflush(stdout);
	pid = fork();
	if (pid < 0)
		BUG("fast die: fork failed");
	if (pid == 0) {
		int devnull = open("/dev/null", O_WRONLY);
		enum exit_reasons reason;
		time_t born;
		unsigned int i;

		if (devnull < 0 || dup2(devnull, STDERR_FILENO) < 0)
			_exit(NOT_RUN);

		fake_parent_reset();
		fake_clock_start();
		do_specific_syscall = (mode == SYSCALL_RUN);
		random_selection = (mode == RANDOM_RUN);
		desired_group = (mode == GROUP_RUN) ? GROUP_VM : GROUP_NONE;

		born = (time_t)(mono_ns() / 1000000000ULL) - s->lifetime;
		for (i = 0; i < FAKE_NR_CHILDREN; i++)
			spawn_times[i] = born;
		for (i = 0; i < REAPS; i++)
			__real_record_reap(i % FAKE_NR_CHILDREN,
					   s->status[i % s->nr]);

		reason = __atomic_load_n(&shm->exit_reason, __ATOMIC_RELAXED);
		if (reason == STILL_RUNNING)
			_exit(QUIET);
		_exit(reason == EXIT_SHM_CORRUPTION ? TRIPPED : OTHER_REASON);
	}

	if (waitpid_eintr(pid, &status, 0) != pid)
		BUG("fast die: cannot wait for the task");
	if (!WIFEXITED(status) || WEXITSTATUS(status) > NOT_RUN) {
		fprintf(stderr, "%s, %s: wait status %#x\n", s->what,
			mode_names[mode], status);
		BUG("fast die: the task did not report");
	}
	return WEXITSTATUS(status);
}

void reap_fastdie_self_check(void);
void reap_fastdie_self_check(void)
{
	unsigned int i;
	int mode;

	for (i = 0; i < ARRAY_SIZE(streams); i++) {
		const struct stream *s = &streams[i];

		for (mode = DEFAULT_RUN; mode < NR_MODES; mode++) {
			bool trips = (mode == DEFAULT_RUN) ? s->trips_default :
							     s->trips_targeted;
			enum verdict want = trips ? TRIPPED : QUIET;
			enum verdict got = run_stream(s, mode);

			if (got == want)
				continue;
			fprintf(stderr, "%s, %s: the ring %s, where it should have %s\n",
				s->what, mode_names[mode], verdict_names[got],
				verdict_names[want]);
			BUG("fast die: the ring answered the wrong way");
		}
	}
}
