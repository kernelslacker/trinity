/*
 * Self-check for kmsg_follow_record() (health/kmsg-monitor.c).  On the
 * __WARN_FLAGS arches a WARN()'s "cut here" line and its message reach
 * /dev/kmsg before the "WARNING:" banner the trigger fires on: they must
 * come out ahead of the banner, and a message the classifier knows must
 * decide the event's kind.  A "cut here" run that meets no trigger
 * within the hold's bound is dropped, and a record outside any report is
 * not emitted.  An RCU stall that persists is reported again and again:
 * the first report dumps the pre-crash rings, a repeat within
 * KMSG_RCU_DUMP_INTERVAL_S does not, and no other kind waits on it.  A
 * window holds one report: a trigger after an "end trace" record, a
 * "cut here" line or KMSG_FOLLOW_SILENCE_S of quiet is an event of its
 * own, and one inside a report, such as the "Oops:" after the "BUG:" that
 * opened it, is not.
 */

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "debug.h"		/* BUG */
#include "kmsg-monitor.h"

#include "fake_parent.h"	/* fake_clock_start, fake_parent_reset */

#define CUT_HERE	"------------[ cut here ]------------"

static char emitted[8192];
static size_t emitted_len;
static unsigned int dumps;
static struct kmsg_follow st;

static void capture(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void capture(const char *fmt, ...)
{
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(emitted + emitted_len, sizeof(emitted) - emitted_len,
		      fmt, ap);
	va_end(ap);
	if (n > 0 && (size_t) n < sizeof(emitted) - emitted_len)
		emitted_len += n;
}

/* What a report dumps after its banner: counted, not printed. */
void __wrap_pre_crash_ring_dump_all(pre_crash_emit_fn emit);
void __wrap_pre_crash_ring_dump_all(pre_crash_emit_fn emit)
{
	(void) emit;
	dumps++;
}

static void feed(const char *record)
{
	kmsg_follow_record(&st, record, capture);
}

/* What came out since the last check must be @want; start afresh. */
static void expect(const char *what, const char *want)
{
	if (strcmp(emitted, want) != 0) {
		fprintf(stderr, "\n    kmsg follow: %s: emitted\n%s    wanted\n%s",
			what, emitted, want);
		BUG("kmsg follow: a report came out wrong");
	}
	emitted_len = 0;
	emitted[0] = '\0';
	memset(&st, 0, sizeof(st));
	dumps = 0;
}

/* A WARN() as x86-64 prints it: cut here, message, banner, trace. */
static void check_warn(const char *message, enum kmsg_event_kind kind)
{
	static const char banner[] =
		"WARNING: lib/x.c:28 at x+0x13e/0x210, CPU#2: trinity-c3/1234";
	char want[2048];

	feed(CUT_HERE);
	feed(message);
	feed(banner);
	feed("Call Trace:");
	snprintf(want, sizeof(want),
		 "KMSG: " CUT_HERE "\n"
		 "KMSG: %s\n"
		 "KMSG: {event:%d, banner:\"%s\"}\n"
		 "KMSG: Call Trace:\n",
		 message, (int) kind, banner);
	if (dumps != 1)
		BUG("kmsg follow: a WARN did not dump the pre-crash rings once");
	expect(message, want);
}

/*
 * Five reports on a clock that sleep() steers.  An RCU stall dumps; its
 * repeat 63 s on, the kernel's default cadence, does not, nor does one a
 * second short of the interval; a WARN in between dumps whatever the
 * stall's timer says; a stall at the end of the interval dumps again.
 * Each keeps its banner.  The records between two reports, which close
 * the window the first opened, are not fed.
 */
static void check_rcu_stalls(void)
{
	static const char stall[] =
		"rcu: INFO: rcu_preempt self-detected stall on CPU";
	static const char warn[] =
		"WARNING: lib/x.c:28 at x+0x13e/0x210, CPU#2: trinity-c3/1234";
	char want[1024];

	fake_clock_start();

	feed(stall);
	if (dumps != 1)
		BUG("kmsg follow: the first RCU stall did not dump the rings");

	/* The kernel's repeat, at its default cadence. */
	sleep(63);
	st.follow_remaining = 0;
	feed(stall);
	if (dumps != 1)
		BUG("kmsg follow: an RCU stall's repeat within the interval dumped");

	st.follow_remaining = 0;
	feed(warn);
	if (dumps != 2)
		BUG("kmsg follow: a WARN within an RCU stall's interval did not dump");

	sleep(KMSG_RCU_DUMP_INTERVAL_S - 63 - 1);
	st.follow_remaining = 0;
	feed(stall);
	if (dumps != 2)
		BUG("kmsg follow: an RCU stall a second short of the interval dumped");

	sleep(1);
	st.follow_remaining = 0;
	feed(stall);
	if (dumps != 3)
		BUG("kmsg follow: an RCU stall at the end of the interval did not dump");

	snprintf(want, sizeof(want),
		 "KMSG: {event:%d, banner:\"%s\"}\n"
		 "KMSG: {event:%d, banner:\"%s\"}\n"
		 "KMSG: {event:%d, banner:\"%s\"}\n"
		 "KMSG: {event:%d, banner:\"%s\"}\n"
		 "KMSG: {event:%d, banner:\"%s\"}\n",
		 (int) KMSG_RCU, stall, (int) KMSG_RCU, stall,
		 (int) KMSG_WARN, warn, (int) KMSG_RCU, stall,
		 (int) KMSG_RCU, stall);
	expect("RCU stalls and a WARN among them", want);

	/* Stop the fake clock for later suites. */
	fake_parent_reset();
}

/*
 * What a window takes in: back to back WARNs, one without and one with
 * the end of the first's trace between them, give each its own banner and
 * dump; a trigger after the silence that ends a report is one of its own,
 * and after a shorter spell is not; and a "BUG:" followed by its "Oops:"
 * is one report.  The records of a report are spaced on a clock that
 * sleep() steers.
 */
static void check_report_windows(void)
{
	static const char warn[] =
		"WARNING: lib/x.c:28 at x+0x13e/0x210, CPU#2: trinity-c3/1234";
	static const char kasan[] =
		"BUG: KASAN: use-after-free in x+0x13e/0x210";
	static const char end_trace[] = "---[ end trace 0000000000000000 ]---";
	static const char pf[] =
		"BUG: unable to handle page fault for address: 0000000000000008";
	char want[2048];

	fake_clock_start();

	/* No end of trace, so the second WARN's "cut here" is all that
	 * parts the two. */
	feed(CUT_HERE);
	feed(warn);
	feed("Call Trace:");
	feed(CUT_HERE);
	feed(warn);
	feed("Call Trace:");
	snprintf(want, sizeof(want),
		 "KMSG: " CUT_HERE "\n"
		 "KMSG: {event:%d, banner:\"%s\"}\n"
		 "KMSG: Call Trace:\n"
		 "KMSG: " CUT_HERE "\n"
		 "KMSG: {event:%d, banner:\"%s\"}\n"
		 "KMSG: Call Trace:\n",
		 (int) KMSG_WARN, warn, (int) KMSG_WARN, warn);
	if (dumps != 2)
		BUG("kmsg follow: two WARNs back to back did not dump twice");
	expect("two WARNs back to back", want);

	/* The end of one report's trace closes its window: the report
	 * after it needs no "cut here" to be its own. */
	feed(warn);
	feed("Call Trace:");
	feed(end_trace);
	feed(kasan);
	snprintf(want, sizeof(want),
		 "KMSG: {event:%d, banner:\"%s\"}\n"
		 "KMSG: Call Trace:\n"
		 "KMSG: %s\n"
		 "KMSG: {event:%d, banner:\"%s\"}\n",
		 (int) KMSG_WARN, warn, end_trace, (int) KMSG_BUG, kasan);
	if (dumps != 2)
		BUG("kmsg follow: a report after an end trace did not dump");
	expect("a report after an end trace", want);

	/* Quiet for KMSG_FOLLOW_SILENCE_S ends a report, a second less does
	 * not, and every record of a report starts the quiet afresh. */
	feed(warn);
	sleep(KMSG_FOLLOW_SILENCE_S);
	feed(kasan);
	snprintf(want, sizeof(want),
		 "KMSG: {event:%d, banner:\"%s\"}\n"
		 "KMSG: {event:%d, banner:\"%s\"}\n",
		 (int) KMSG_WARN, warn, (int) KMSG_BUG, kasan);
	if (dumps != 2)
		BUG("kmsg follow: a report after the silence did not dump");
	expect("a report after silence", want);

	feed(warn);
	sleep(KMSG_FOLLOW_SILENCE_S - 1);
	feed("Call Trace:");
	sleep(KMSG_FOLLOW_SILENCE_S - 1);
	feed(kasan);
	snprintf(want, sizeof(want),
		 "KMSG: {event:%d, banner:\"%s\"}\n"
		 "KMSG: Call Trace:\n"
		 "KMSG: %s\n",
		 (int) KMSG_WARN, warn, kasan);
	if (dumps != 1)
		BUG("kmsg follow: a report with short gaps dumped twice");
	expect("a report with short gaps", want);

	/* x86-64 reports a page fault's Oops in a second record. */
	feed(pf);
	feed("#PF: supervisor read access in kernel mode");
	feed("Oops: 0000 [#1] SMP PTI");
	feed("Call Trace:");
	snprintf(want, sizeof(want),
		 "KMSG: {event:%d, banner:\"%s\"}\n"
		 "KMSG: #PF: supervisor read access in kernel mode\n"
		 "KMSG: Oops: 0000 [#1] SMP PTI\n"
		 "KMSG: Call Trace:\n",
		 (int) KMSG_OOPS, pf);
	if (dumps != 1)
		BUG("kmsg follow: a BUG: and its Oops: did not make one report");
	expect("a BUG: and its Oops:", want);

	/* Stop the fake clock for later suites. */
	fake_parent_reset();
}

void kmsg_follow_self_check(void);
void kmsg_follow_self_check(void)
{
	static const char banner[] = "WARNING: at f+0x0/0x10, CPU#0: comm/1";
	char want[256];
	unsigned int i;

	check_warn("refcount_t: underflow; use-after-free.", KMSG_BUG);
	check_warn("Tried to split an unsplittable folio", KMSG_MM_CORRUPT);
	check_warn("some driver: state went bad", KMSG_WARN);

	/* A cut here that no trigger follows within the bound. */
	feed(CUT_HERE);
	for (i = 0; i < KMSG_HOLD_MAX_RECORDS; i++)
		feed("filler");
	feed(banner);
	snprintf(want, sizeof(want), "KMSG: {event:%d, banner:\"%s\"}\n",
		 (int) KMSG_WARN, banner);
	expect("a hold past its bound", want);

	/* Outside any report, a record is not emitted. */
	feed("eth0: link up");
	expect("a lone record", "");

	check_rcu_stalls();
	check_report_windows();
}
