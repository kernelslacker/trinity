#pragma once

/*
 * Durable per-rotation-block intervention event stream.
 *
 * Appends one JSON-Lines record per completed strategy-rotation window
 * (one call per maybe_rotate_strategy() close) to a dedicated file in
 * the operator's launch CWD.  This is the raw per-block substrate the
 * intervention-experiment analysis needs: the periodic --stats JSONL
 * carries cumulative counters at a coarser cadence, and the cumulative
 * per-PIM-mode totals in shm cannot answer per-block confirmation
 * questions ("did this specific PIM_ANTI_PRIOR block clear both the
 * yield floor and the control block").
 *
 * OBSERVATION-ONLY.  Nothing in the fuzz loop reads these records;
 * emission has no side effects on picker/dispatch state and does not
 * draw from any RNG.  Byte-identical to the pre-record run under a
 * fixed seed in a non-saturated regime.
 *
 * File-handle lifecycle mirrors stats/log.c's timeseries sink except
 * that the sink is intentionally SHARED with children -- the CAS-
 * winning child is the writer, so the fd stays open across fork() and
 * every child inherits the same O_APPEND file description.  Children
 * do NOT drop the fd on fork; concurrent writers rely on the O_APPEND
 * writev() atomic-seek-to-end contract in lib/jsonl.c.  What keeps a
 * fuzzed syscall off the shared description is the protected-fd
 * registry, which names the fd through stats_rotation_event_fd(), and
 * each child moving its copy out of the low fd range.
 */

#include <stdbool.h>
#include <stdint.h>

/*
 * Per-block snapshot assembled by the CAS-winning child at rotation
 * close, BEFORE the next arm is published.  All fields are captured
 * from shm/kcov_shm loads the caller already performed on the close
 * path -- this struct is a transport shape, not a new counter surface.
 *
 * Kept in the header so the caller in random_syscall/strategy-rotate.c
 * can populate it inline without pulling stats/rotation_event.c into
 * its dependency graph beyond the emit call.
 */
struct rotation_event {
	uint64_t t_close_mono_ns;	/* CLOCK_MONOTONIC at close */
	uint64_t start_mono_ns;		/* run anchor (env fingerprint) */
	unsigned long op_count_start;	/* fleet_op_count at window open */
	unsigned long op_count_end;	/* fleet_op_count at window close */
	unsigned long syscalls_in_window;
	int strategy_prev;		/* just-closed arm */
	int strategy_next;		/* published next arm */
	int selection_reason_prev;	/* enum strategy_selection_reason */
	int selection_reason_next;
	int pim_mode;			/* enum plateau_intervention_mode
					 * effective for the just-closed
					 * window; -1 when the window was
					 * not SR_PLATEAU_FORCE */
	unsigned long pc_edge_calls_in_window;	/* productive calls */
	unsigned long pc_edges_in_window;	/* new distinct PC edges */
	unsigned long cmp_wins_in_window;	/* CMP novel constants */
	unsigned long warn_fires_in_window;	/* kmsg WARN deltas */
	bool was_chaos;			/* chaos-mode cohort of closed win */
	bool plateau_active;		/* kcov_shm plateau latch at close */
	unsigned long distinct_edges_now;	/* coverage fingerprint --
						 * cumulative kcov distinct
						 * edges at close, so consumers
						 * can join events to a
						 * coverage progress point */
};

/*
 * Cap on the sink's size, so a run that goes on for weeks cannot fill the
 * launch directory with windows; the timeseries sink (stats/log.c) stops
 * at the same size for the same reason.  A writer that finds the file at
 * the cap drops its record, and the shutdown ends the stream on a
 * truncation marker in place of the terminal record.
 */
#define ROTATION_EVENT_MAX_BYTES	(4ULL * 1024 * 1024 * 1024)

/*
 * Why the sink stopped taking records, kept in shm->rotation_event_stop.
 * Every child holds a copy of the descriptor, so a writer whose write
 * fails cannot stop its siblings by closing its own: each checks this
 * before it writes.  The parent's shutdown, which ends the stream, holds
 * a copy too and no memory of what a child saw: it reads this to end on a
 * truncation marker rather than the terminal record of a clean run, even
 * when the marker the failed writer tried to leave could not be written.
 * The first reason stored stays.
 */
enum rotation_event_stop {
	ROTATION_EVENT_RUNNING = 0,
	ROTATION_EVENT_STOP_SIZE_CAP,
	ROTATION_EVENT_STOP_WRITE_ERROR,
	NR_ROTATION_EVENT_STOPS,
};

/*
 * Open the append-only per-rotation-block JSONL sink.  Called from the
 * parent BEFORE fork() so every child inherits the same open file
 * description; opening later would leave post-fork children with an
 * unopened fd and lose their emissions.  No-op when --stats was not
 * passed (matches stats_timeseries_open()'s gating so an operator who
 * turned off the timeseries also gets no rotation-event file).
 *
 * Failure logs a warning and leaves the sink disabled; the emit path
 * is a no-op when the fd is < 0.
 */
void stats_rotation_event_open(void);

/*
 * The sink's fd number in this process, or -1 when it is not open:
 * --stats was off, the open failed, or this process latched the sink
 * closed after a write error.  Consulted by fd_is_protected() and
 * lowest_protected_fd_in_range() so a fuzzed close_range / dup2 /
 * ftruncate / write cannot reach the file every child shares.
 */
int stats_rotation_event_fd(void);

/*
 * Move this process's copy of the sink to the first free fd at or above
 * PROTECTED_FD_HIGH_BASE (see fd_relocate_high()) and close the low
 * number it inherited.  Called early in every child, before any fuzzed
 * syscall.  The parent keeps the number it opened: it fuzzes nothing,
 * and a high fd there would make every fork copy a ~60k-slot fd table.
 * Best-effort: when no slot at or above the base is available (soft
 * RLIMIT_NOFILE not above it) the low number stays and only the
 * registry guards it.  No-op when the sink is not open.
 */
void stats_rotation_event_relocate_in_child(void);

/*
 * Close the sink from the parent at shutdown.  Safe to call when open
 * was skipped or failed.  Ends the stream with the terminal record, or,
 * once the sink has stopped, with a truncation marker naming why.
 */
void stats_rotation_event_close(void);

/*
 * Append one rotation event.  Formats the struct as a single-line JSON
 * object and hands it to jsonl_write() (O_APPEND writev() gives us the
 * concurrent-child atomic-record contract without a lock).  No-op when
 * the sink was never opened or has stopped: the file is at
 * ROTATION_EVENT_MAX_BYTES, or a write failed.
 */
void stats_rotation_event_emit(const struct rotation_event *ev);
