/*
 * Self-check for how a published exit reason is decided.  panic()
 * (main/loop.c) says which of several raised reasons the run reports, and
 * exit_reason_is_clean() (include/exit.h) is the line it draws: a stop
 * never relabels a failure, a stop replaces an earlier stop, and an epoch
 * end, which restarts the fleet, claims only a running run.  Also that no
 * raw wait status reap-fastdie.c feeds the predicate counts clean.
 */

#include <stdbool.h>
#include <stdio.h>

#include "debug.h"		/* BUG */
#include "exit.h"
#include "shm.h"
#include "trinity.h"		/* panic */
#include "utils-macros.h"	/* ARRAY_SIZE */

#include "fake_parent.h"

/*
 * What a limit, a terminal or the operator raises: -N, ctrl-c, the
 * operator's stop and --max-runtime end the run, and an epoch limit ends
 * only the epoch.  Every other reason is a failure the run reports.
 */
static const enum exit_reasons stops[] = {
	EXIT_REACHED_COUNT,
	EXIT_SIGINT,
	EXIT_USER_REQUEST,
	EXIT_MAX_RUNTIME,
	EXIT_EPOCH_DONE,
};

static bool is_stop(enum exit_reasons reason)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(stops); i++) {
		if (stops[i] == reason)
			return true;
	}
	return false;
}

/*
 * Raise @first and then @then on a fresh run, as a tick that raises one
 * reason and a later one does, and check that @then lands exactly when
 * @lands says: panic() reports it, and it is what the run publishes.  A
 * @first of STILL_RUNNING raises nothing before it.
 */
static void check_raise(enum exit_reasons first, enum exit_reasons then,
			bool lands)
{
	enum exit_reasons published;
	bool landed;

	fake_parent_reset();
	if (first != STILL_RUNNING)
		panic(first);
	landed = panic(then);
	published = __atomic_load_n(&shm->exit_reason, __ATOMIC_RELAXED);

	if (landed == lands && published == (lands ? then : first))
		return;
	fprintf(stderr, "%s, then %s: panic() returned %d and the run reports %s\n",
		decode_exit(first), decode_exit(then), landed,
		decode_exit(published));
	BUG("exit reason: panic() let the wrong reason win");
}

/* Nothing published yet: whatever is raised first is what the run reports. */
static void every_reason_lands_on_a_running_run(void)
{
	enum exit_reasons reason;

	for (reason = STILL_RUNNING + 1; reason < NUM_EXIT_REASONS; reason++)
		check_raise(STILL_RUNNING, reason, true);
}

/*
 * A stop that lands after a failure must leave it: relabelling it would
 * exit 0 and run the warm-start saves on a shm the failure may have
 * poisoned.  Held for every reason that is not a stop, so a failure
 * counted clean by mistake is caught.
 */
static void a_stop_never_relabels_a_failure(void)
{
	enum exit_reasons failure;
	unsigned int i;

	for (failure = STILL_RUNNING + 1; failure < NUM_EXIT_REASONS; failure++) {
		if (is_stop(failure))
			continue;
		for (i = 0; i < ARRAY_SIZE(stops); i++)
			check_raise(failure, stops[i], false);
	}
}

/* A failure replaces whatever the run published before it: a stop, an epoch
 * end or another failure. */
static void a_failure_always_lands(void)
{
	enum exit_reasons failure, other;
	unsigned int i;

	for (failure = STILL_RUNNING + 1; failure < NUM_EXIT_REASONS; failure++) {
		if (is_stop(failure))
			continue;
		other = (failure == EXIT_KERNEL_TAINTED) ?
			EXIT_SHM_CORRUPTION : EXIT_KERNEL_TAINTED;
		check_raise(other, failure, true);
		for (i = 0; i < ARRAY_SIZE(stops); i++)
			check_raise(stops[i], failure, true);
	}
}

/*
 * A stop that lands after another, an operator's after a ctrl-c or either
 * after an epoch limit ended the epoch, is the one the run must report.
 */
static void a_stop_replaces_an_earlier_stop(void)
{
	unsigned int i, j;

	for (i = 0; i < ARRAY_SIZE(stops); i++) {
		for (j = 0; j < ARRAY_SIZE(stops); j++) {
			if (i == j || stops[j] == EXIT_EPOCH_DONE)
				continue;
			check_raise(stops[i], stops[j], true);
		}
	}
}

/* An epoch end restarts the fleet, so it must not land after anything
 * that ends the run, or after another epoch end. */
static void an_epoch_end_claims_only_a_running_run(void)
{
	enum exit_reasons reason;

	for (reason = STILL_RUNNING + 1; reason < NUM_EXIT_REASONS; reason++)
		check_raise(reason, EXIT_EPOCH_DONE, false);
}

/*
 * A picker that finds no syscall enabled stamps EXIT_NO_SYSCALLS_ENABLED
 * itself, not through panic(), so nothing has stopped the spawning.  The
 * limit check that follows is refused, and must still stop it.
 */
static void a_refused_panic_still_stops_the_spawning(void)
{
	fake_parent_reset();
	__atomic_store_n(&shm->exit_reason, EXIT_NO_SYSCALLS_ENABLED,
			 __ATOMIC_RELAXED);

	if (panic(EXIT_EPOCH_DONE))
		BUG("exit reason: an epoch end replaced a stamped failure");
	if (!__atomic_load_n(&shm->spawn_no_more, __ATOMIC_RELAXED))
		BUG("exit reason: a refused panic left the fleet spawning");
}

void exit_reason_clean_self_check(void);
void exit_reason_clean_self_check(void)
{
	static const int raw_statuses[] = { -9, -1, NUM_EXIT_REASONS, 255 };
	unsigned int i;

	every_reason_lands_on_a_running_run();
	a_stop_never_relabels_a_failure();
	a_failure_always_lands();
	a_stop_replaces_an_earlier_stop();
	an_epoch_end_claims_only_a_running_run();
	a_refused_panic_still_stops_the_spawning();

	/* Leave no stopping run for the suites that follow. */
	fake_parent_reset();

	for (i = 0; i < ARRAY_SIZE(raw_statuses); i++) {
		if (exit_reason_is_clean((enum exit_reasons)raw_statuses[i])) {
			fprintf(stderr, "status %d\n", raw_statuses[i]);
			BUG("exit_reason_is_clean: a non-reason status counted clean");
		}
	}
}
