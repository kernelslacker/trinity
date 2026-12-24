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
 * "cut here" line or KMSG_FOLLOW_SILENCE_S of quiet between the records'
 * own timestamps is an event of its own, and one inside a report, such as
 * the "Oops:" after the "BUG:" that opened it, is not.  What the kernel
 * prints after the end trace of an oops, its register summary and the
 * panic line of panic_on_oops, still belongs to the report.
 */

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "debug.h"		/* BUG */
#include "kmsg-monitor.h"
#include "utils-macros.h"	/* ARRAY_SIZE */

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

/* Kernel time, in microseconds since boot, that the next record is stamped
 * with.  A record is a millisecond after the last unless the test lets a
 * spell of quiet pass. */
static uint64_t record_us = 100 * 1000000ULL;

static void quiet(unsigned int seconds)
{
	record_us += seconds * 1000000ULL;
}

static void feed(const char *record)
{
	record_us += 1000;
	kmsg_follow_record(&st, record, record_us, capture);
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
 * and after a shorter spell is not, whatever the helper's own clock says;
 * and a "BUG:" followed by its "Oops:" is one report.  The records of a
 * report are spaced by their timestamps.
 */
static void check_report_windows(void)
{
	unsigned int i;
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
	quiet(KMSG_FOLLOW_SILENCE_S);
	feed(kasan);
	snprintf(want, sizeof(want),
		 "KMSG: {event:%d, banner:\"%s\"}\n"
		 "KMSG: {event:%d, banner:\"%s\"}\n",
		 (int) KMSG_WARN, warn, (int) KMSG_BUG, kasan);
	if (dumps != 2)
		BUG("kmsg follow: a report after the silence did not dump");
	expect("a report after silence", want);

	feed(warn);
	quiet(KMSG_FOLLOW_SILENCE_S - 1);
	feed("Call Trace:");
	quiet(KMSG_FOLLOW_SILENCE_S - 1);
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

	/* A helper that was not scheduled for longer than the silence, with
	 * the kernel's records moments apart, has read one report. */
	feed(warn);
	sleep(KMSG_FOLLOW_SILENCE_S + 5);
	feed("Call Trace:");
	snprintf(want, sizeof(want),
		 "KMSG: {event:%d, banner:\"%s\"}\n"
		 "KMSG: Call Trace:\n",
		 (int) KMSG_WARN, warn);
	if (dumps != 1)
		BUG("kmsg follow: a helper starved mid-report split it in two");
	expect("a report read late", want);

	/* An x86-64 oops under panic_on_oops: the register summary and the
	 * panic line come after the end trace, and are the same report. */
	feed(pf);
	feed("Oops: 0000 [#1] SMP PTI");
	feed("Call Trace:");
	feed(end_trace);
	feed("RIP: 0010:x+0x13e/0x210");
	feed("Code: 0f 0b 48 8b 45 f8 c9 c3");
	feed("Kernel panic - not syncing: Fatal exception");
	snprintf(want, sizeof(want),
		 "KMSG: {event:%d, banner:\"%s\"}\n"
		 "KMSG: Oops: 0000 [#1] SMP PTI\n"
		 "KMSG: Call Trace:\n"
		 "KMSG: %s\n"
		 "KMSG: RIP: 0010:x+0x13e/0x210\n"
		 "KMSG: Code: 0f 0b 48 8b 45 f8 c9 c3\n"
		 "KMSG: Kernel panic - not syncing: Fatal exception\n",
		 (int) KMSG_OOPS, pf, end_trace);
	if (dumps != 1)
		BUG("kmsg follow: the panic after an oops made a report of its own");
	expect("an oops and its panic", want);

	/* Records of one report are stamped a little out of order when they
	 * come from other CPUs, and a header may carry no timestamp: neither
	 * is a spell of quiet. */
	feed(warn);
	kmsg_follow_record(&st, "Call Trace:", record_us - 500, capture);
	kmsg_follow_record(&st, "RIP: 0010:x+0x13e/0x210", 0, capture);
	feed("Code: 0f 0b 48 8b 45 f8 c9 c3");
	snprintf(want, sizeof(want),
		 "KMSG: {event:%d, banner:\"%s\"}\n"
		 "KMSG: Call Trace:\n"
		 "KMSG: RIP: 0010:x+0x13e/0x210\n"
		 "KMSG: Code: 0f 0b 48 8b 45 f8 c9 c3\n",
		 (int) KMSG_WARN, warn);
	if (dumps != 1)
		BUG("kmsg follow: records out of order or with no timestamp split a report");
	expect("records out of order", want);

	/* The tail of one report does not carry into the next: the Oops: of
	 * the BUG: that ends it is the same report. */
	feed(warn);
	feed(end_trace);
	feed(pf);
	feed("Oops: 0000 [#1] SMP PTI");
	snprintf(want, sizeof(want),
		 "KMSG: {event:%d, banner:\"%s\"}\n"
		 "KMSG: %s\n"
		 "KMSG: {event:%d, banner:\"%s\"}\n"
		 "KMSG: Oops: 0000 [#1] SMP PTI\n",
		 (int) KMSG_WARN, warn, end_trace, (int) KMSG_OOPS, pf);
	if (dumps != 2)
		BUG("kmsg follow: a report after the tail of another did not dump once");
	expect("a report after a tail", want);

	/* The tail is short: the record after it is not the report's. */
	feed(warn);
	feed(end_trace);
	snprintf(want, sizeof(want),
		 "KMSG: {event:%d, banner:\"%s\"}\nKMSG: %s\n",
		 (int) KMSG_WARN, warn, end_trace);
	for (i = 0; i < KMSG_FOLLOW_TAIL_RECORDS; i++) {
		feed("after");
		strcat(want, "KMSG: after\n");
	}
	feed("unrelated");
	expect("the tail of a report", want);

	/* Stop the fake clock for later suites. */
	fake_parent_reset();
}

/* The third field of a /dev/kmsg header, microseconds since boot. */
static void check_record_timestamps(void)
{
	static const struct {
		const char *record;
		uint64_t want;
	} cases[] = {
		{ "6,1182,1234567,-;WARNING: x", 1234567 },
		{ "4,7,89,c,caller=T123;body", 89 },
		{ "6,1,5;body, with, commas", 5 },
		{ "6,1,0,-;no stamp the kernel prints", 0 },
		{ "6,1182;no timestamp field", 0 },
		{ "6;nothing but a priority", 0 },
		{ "6,1,12x,-;a number that does not end", 0 },
		{ "6,1,,-;an empty one", 0 },
		{ "6,1,99999999999999999999,-;one too big for 64 bits", 0 },
		{ "no header at all, 1, 2", 0 },
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		if (kmsg_record_timestamp_us(cases[i].record) != cases[i].want) {
			fprintf(stderr, "\n    kmsg follow: header of \"%s\"\n",
				cases[i].record);
			BUG("kmsg follow: a record's timestamp was misread");
		}
	}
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
	check_record_timestamps();
}
