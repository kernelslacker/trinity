#pragma once

#include <sys/types.h>
#include <time.h>

#include "pre_crash_ring.h"	/* pre_crash_emit_fn */

/*
 * Structured tag for a /dev/kmsg report that kmsg-monitor noticed.
 * Emitted alongside the raw banner string so downstream log parsers
 * can switch on a stable integer instead of grepping banner text.
 *
 * KMSG_EVENT_UNKNOWN is deliberately zero so zero-initialised storage
 * means "no classification".  New kinds get appended; the integer
 * values are part of the on-the-wire format.
 */
enum kmsg_event_kind {
	KMSG_EVENT_UNKNOWN = 0,
	KMSG_WARN,		/* generic WARN_ON / WARNING: splat */
	KMSG_WARN_RECLOCK,	/* lockdep "possible recursive locking" */
	KMSG_WARN_CIRCULAR,	/* lockdep "possible circular locking" */
	KMSG_RCU,		/* RCU self-detected stall */
	KMSG_BUG,		/* BUG()/BUG_ON, KASAN/KMSAN/KCSAN/UBSAN, refcount_t */
	KMSG_OOPS,		/* Oops, #GP, unhandled paging fault */
	KMSG_MM_CORRUPT,	/* mm refcount/state corruption: bad rss-counter, bad page state/map, unsplittable folio */
	KMSG_WARN_RCU_SUSPICIOUS, /* lockdep "suspicious RCU usage" warning */
	KMSG_WARN_BAD_UNLOCK,	/* lockdep bad-unlock-balance */
	KMSG_WARN_HELD_LOCK_FREED, /* lockdep held-lock-freed */
};

/*
 * On x86-64, arm64, riscv and the other __WARN_FLAGS arches a WARN()
 * prints its "cut here" line and its message before __warn()'s
 * "WARNING:" banner, each its own record (lib/bug.c __report_bug();
 * kernel/panic.c __warn_printk() where the bug table holds no format),
 * so the message arrives before any trigger has fired.  The records
 * after a "cut here" line are held, this many at most, cut to this
 * length, until the next trigger fires.
 */
#define KMSG_HOLD_MAX_RECORDS	8
#define KMSG_HOLD_RECORD_LEN	1024

/*
 * Seconds between the pre-crash dumps of RCU stalls.  A stall that
 * persists is reported again every 3 * rcu_cpu_stall_timeout + 3 jiffies
 * (kernel/rcu/tree_stall.h), about 63 s at the default timeout of 21 s,
 * so this spans several repeats.
 */
#define KMSG_RCU_DUMP_INTERVAL_S	300

/*
 * Seconds of CLOCK_MONOTONIC silence that close the follow window a
 * report opened.  The records of one report reach /dev/kmsg within
 * moments of each other, so a quiet spell this long means the report is
 * over and the next trigger is an event of its own, which gets its
 * banner and its pre-crash dump.
 */
#define KMSG_FOLLOW_SILENCE_S		5

/* What the helper carries from one /dev/kmsg record to the next. */
struct kmsg_follow {
	unsigned int follow_remaining;	/* records left in the window a trigger opened */
	time_t follow_last_at;		/* CLOCK_MONOTONIC second the window last took a record */
	unsigned int held;		/* records in hold[]; 0 when nothing is held */
	time_t rcu_dumped_at;		/* CLOCK_MONOTONIC second of the last RCU stall's dump; 0 before the first */
	char hold[KMSG_HOLD_MAX_RECORDS][KMSG_HOLD_RECORD_LEN];
};

/*
 * Take one trimmed record body: open, extend or close a report, emitting
 * through @emit what belongs to one.  The helper runs it on every record;
 * public for the self-check.
 */
void kmsg_follow_record(struct kmsg_follow *st, const char *body,
			pre_crash_emit_fn emit);

void kmsg_monitor_start(void);
void kmsg_monitor_stop(void);

/*
 * Notify the kmsg monitor that reap_dead_kids has waitpid'd a pid the
 * parent didn't have in pids[].  If the pid matches the helper, clear
 * the cached helper pid (so a later kmsg_monitor_stop does not signal
 * a now-recycled pid) and log the unexpected exit.  No-op for any
 * other pid.
 */
void kmsg_monitor_note_reaped(pid_t pid, int status);
