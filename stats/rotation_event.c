/*
 * Durable per-rotation-window event stream (include/rotation_event.h): one
 * JSONL record per closed window from the CAS-winning child of
 * maybe_rotate_strategy(), written through lib/jsonl.c to a sink the parent
 * opens before fork().  OBSERVATION-ONLY: byte-identical under fixed seed in
 * a non-saturated regime; no shm writes, no RNG, only already-loaded counters.
 */

#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "fd.h"
#include "jsonl.h"
#include "params.h"
#include "pids.h"
#include "rotation_event.h"
#include "shm.h"
#include "stats.h"
#include "strategy.h"
#include "trinity.h"
#include "utils-proc.h"

/*
 * Sink fd.  <0 means the file is not open (either --stats was off, or
 * the open failed).  All emit calls short-circuit on this predicate so
 * the fast path stays a single compare + branch when the sink is off.
 *
 * Deliberately inherited across fork(): unlike stats_timeseries_fp
 * (parent-only writer, dropped in children), the rotation-event writer
 * is the CAS-winning fuzz child.  No drop-in-child helper is provided
 * for this reason -- see include/rotation_event.h.  A child can still
 * reach the number with a fuzzed close_range/dup2/ftruncate/write, so
 * the protected-fd registry names it via stats_rotation_event_fd() and
 * each child moves its copy high.
 */
static int rotation_event_fd = -1;

/* The "reason" of the truncation marker that ends a stream which stopped
 * early, by enum rotation_event_stop. */
static const char *const rotation_event_stop_reason[NR_ROTATION_EVENT_STOPS] = {
	[ROTATION_EVENT_STOP_SIZE_CAP] = "size_cap",
	[ROTATION_EVENT_STOP_WRITE_ERROR] = "write_error",
};

void stats_rotation_event_open(void)
{
	char path[96];
	time_t now;

	if (show_stats == false)
		return;

	/* Same filename shape as stats_timeseries_open(): seconds +
	 * pid + CLOCK_MONOTONIC-ns so two runs launched inside one
	 * wall-clock second (or under an NTP step) do not collide on
	 * the same file and interleave records.  Kept short enough
	 * that a typical launch CWD fits the whole family. */
	now = time(NULL);
	snprintf(path, sizeof(path),
		 "rotation-events-%lld-p%d-%llu.jsonl",
		 (long long)now, (int)mypid(),
		 (unsigned long long)mono_ns());

	rotation_event_fd = jsonl_open(path);
	if (rotation_event_fd < 0) {
		outputerr("failed to open rotation event file %s: %s\n",
			  path, strerror(errno));
		return;
	}
}

int stats_rotation_event_fd(void)
{
	return rotation_event_fd;
}

void stats_rotation_event_relocate_in_child(void)
{
	rotation_event_fd = fd_relocate_high(rotation_event_fd);
}

void stats_rotation_event_close(void)
{
	char marker[96];
	int stop;

	if (rotation_event_fd < 0)
		return;

	/* Terminal record so a downstream reader can distinguish a clean
	 * end-of-run from a mid-run sink death.  A sink that stopped early
	 * dropped records, so its stream ends on a truncation marker
	 * instead; the leading newline keeps the marker on a line of its
	 * own after a record that was cut short.  jsonl_write() emits the
	 * truncation marker internally on failure; we still close and
	 * null the fd either way. */
	stop = __atomic_load_n(&shm->rotation_event_stop, __ATOMIC_RELAXED);
	if (stop == ROTATION_EVENT_RUNNING) {
		if (jsonl_write(rotation_event_fd,
				"{\"type\":\"terminal\"}") < 0)
			outputerr("rotation event: terminal record write failed\n");
	} else {
		snprintf(marker, sizeof(marker),
			 "\n{\"truncated\":true,\"reason\":\"%s\"}",
			 stop > 0 && stop < NR_ROTATION_EVENT_STOPS ?
			 rotation_event_stop_reason[stop] : "unknown");
		if (jsonl_write(rotation_event_fd, marker) < 0)
			outputerr("rotation event: truncation marker write failed\n");
	}

	close(rotation_event_fd);
	rotation_event_fd = -1;
}

/*
 * Assemble the JSON line into a stack buffer sized well above the
 * expected record length (all numeric fields, no unbounded strings) so
 * we never allocate on this path.  If snprintf would truncate we drop
 * the record silently rather than emit an ill-formed line -- the sink
 * is observation-only and a downstream consumer already tolerates gaps
 * (a child killed mid-CAS drops its record too).
 */
#define ROTATION_EVENT_JSON_BUFSIZE 1024

void stats_rotation_event_emit(const struct rotation_event *ev)
{
	char buf[ROTATION_EVENT_JSON_BUFSIZE];
	const char *pim_name = "";
	struct stat st;
	int none = ROTATION_EVENT_RUNNING;
	int n;

	if (rotation_event_fd < 0 || ev == NULL)
		return;

	/* Another task stopped the sink; this one's descriptor cannot say. */
	if (__atomic_load_n(&shm->rotation_event_stop, __ATOMIC_RELAXED) !=
	    ROTATION_EVENT_RUNNING)
		return;

	/* Size backstop, as the timeseries sink has: every writer finds the
	 * file at the cap, and the first says so.  fstat() failing leaves
	 * the cap unenforced rather than killing the sink. */
	if (fstat(rotation_event_fd, &st) == 0 &&
	    (unsigned long long)st.st_size >= STATS_JSONL_MAX_BYTES) {
		if (__atomic_compare_exchange_n(&shm->rotation_event_stop,
						&none,
						ROTATION_EVENT_STOP_SIZE_CAP,
						false, __ATOMIC_RELAXED,
						__ATOMIC_RELAXED))
			outputerr("rotation event: JSONL hit the %llu byte cap; sink disabled.\n",
				  STATS_JSONL_MAX_BYTES);
		return;
	}

	if (ev->pim_mode >= 0 && ev->pim_mode < NR_PIM_MODES)
		pim_name = plateau_intervention_mode_name(
			(enum plateau_intervention_mode)ev->pim_mode);

	n = snprintf(buf, sizeof(buf),
		"{\"t_close_mono_ns\":%" PRIu64
		",\"start_mono_ns\":%" PRIu64
		",\"op_count_start\":%lu,\"op_count_end\":%lu"
		",\"syscalls_in_window\":%lu"
		",\"strategy_prev\":%d,\"strategy_prev_name\":\"%s\""
		",\"strategy_next\":%d,\"strategy_next_name\":\"%s\""
		",\"selection_reason_prev\":%d,\"selection_reason_prev_name\":\"%s\""
		",\"selection_reason_next\":%d,\"selection_reason_next_name\":\"%s\""
		",\"pim_mode\":%d,\"pim_mode_name\":\"%s\""
		",\"pc_edge_calls_in_window\":%lu"
		",\"pc_edges_in_window\":%lu"
		",\"cmp_wins_in_window\":%lu"
		",\"warn_fires_in_window\":%lu"
		",\"was_chaos\":%s"
		",\"plateau_active\":%s"
		",\"distinct_edges_now\":%lu"
		"}",
		ev->t_close_mono_ns,
		ev->start_mono_ns,
		ev->op_count_start, ev->op_count_end,
		ev->syscalls_in_window,
		ev->strategy_prev, strategy_name(ev->strategy_prev),
		ev->strategy_next, strategy_name(ev->strategy_next),
		ev->selection_reason_prev,
		strategy_selection_reason_name(
			(enum strategy_selection_reason)ev->selection_reason_prev),
		ev->selection_reason_next,
		strategy_selection_reason_name(
			(enum strategy_selection_reason)ev->selection_reason_next),
		ev->pim_mode, pim_name,
		ev->pc_edge_calls_in_window,
		ev->pc_edges_in_window,
		ev->cmp_wins_in_window,
		ev->warn_fires_in_window,
		ev->was_chaos ? "true" : "false",
		ev->plateau_active ? "true" : "false",
		ev->distinct_edges_now);

	if (n < 0 || (size_t)n >= sizeof(buf))
		return;

	/* Mirror the timeseries error-transaction: check the return,
	 * latch the sink closed on failure so future calls are no-ops
	 * (the fd<0 guard at the top of every entry point), and latch it
	 * for every other task too: their descriptors still work. */
	if (jsonl_write(rotation_event_fd, buf) < 0) {
		int saved_errno = errno;

		__atomic_compare_exchange_n(&shm->rotation_event_stop, &none,
					    ROTATION_EVENT_STOP_WRITE_ERROR,
					    false, __ATOMIC_RELAXED,
					    __ATOMIC_RELAXED);
		close(rotation_event_fd);
		rotation_event_fd = -1;
		outputerr("rotation event write failed, disabling sink: %s\n",
			  strerror(saved_errno));
	}
}
