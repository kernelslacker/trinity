#pragma once

#include <stdbool.h>
#include <stdint.h>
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
 * Seconds between the kernel's own timestamps of two records that close
 * the follow window a report opened.  The records of one report are
 * printed within moments of each other, so a quiet spell this long means
 * the report is over and the next trigger is an event of its own, which
 * gets its banner and its pre-crash dump.  The spell is the kernel's, not
 * the helper's: a helper that is not scheduled for longer than this, with
 * a report half read, finds its records still moments apart.
 */
#define KMSG_FOLLOW_SILENCE_S		5

/*
 * Records the window still takes after "end trace".  An x86 oops_end()
 * prints the executive summary of the registers after the marker, about
 * fifteen records, and under panic_on_oops the panic line follows it, so
 * the marker is not the last record of what a report is for.  A trigger
 * in the tail is a report of its own and ends it.
 */
#define KMSG_FOLLOW_TAIL_RECORDS	32

/* What the helper carries from one /dev/kmsg record to the next. */
struct kmsg_follow {
	unsigned int follow_remaining;	/* records left in the window a trigger opened */
	uint64_t follow_last_us;	/* kernel timestamp of the last record the window took */
	bool follow_tail;		/* the report has ended: only a short tail of non-triggers follows */
	unsigned int held;		/* records in hold[]; 0 when nothing is held */
	time_t rcu_dumped_at;		/* CLOCK_MONOTONIC second of the last RCU stall's dump; 0 before the first */
	char hold[KMSG_HOLD_MAX_RECORDS][KMSG_HOLD_RECORD_LEN];
};

/*
 * Take one trimmed record body, stamped @ts_us, its microseconds since
 * boot from the record's header, or 0 where it had none: open, extend or
 * close a report, emitting through @emit what belongs to one.  The helper
 * runs it on every record; public for the self-check.
 */
void kmsg_follow_record(struct kmsg_follow *st, const char *body,
			uint64_t ts_us, pre_crash_emit_fn emit);

/*
 * The timestamp, in microseconds since boot, in the third field of the
 * "priority,sequence,timestamp,flags" header of a /dev/kmsg record, or 0
 * for a header that does not have one.
 */
uint64_t kmsg_record_timestamp_us(const char *record);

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
