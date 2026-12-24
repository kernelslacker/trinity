/*
 * Golden check for the periodic KCOV CMP dump, the end-of-run KCOV
 * block's re-exec rows, the coverage-jump breadcrumb, the corrupt_ptr
 * breadcrumb dump and the core --stats-json emitters: every counter gets
 * a value of its own, the renderers run, and their text must match its
 * golden byte for byte.  Scenarios run in forked children because the
 * renderers keep their window state in function statics.
 */

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "arch.h"		/* biarch */
#include "breadcrumb_ring.h"
#include "child.h"
#include "cmp_hints.h"
#include "debug.h"		/* BUG */
#include "kcov.h"
#include "kcov-internal.h"	/* kcov_covjump_breadcrumb_maybe */
#include "minicorpus.h"
#include "params.h"
#include "picker-context.h"	/* PICKER_CTX_INIT */
#include "pids.h"		/* EMPTY_PIDSLOT */
#include "sequence.h"		/* chain_corpus_shm */
#include "shm.h"
#include "stats.h"
#include "stats-internal.h"	/* DEFENSE_DUMP_INTERVAL_SEC */
#include "stats_ring.h"
#include "strategy.h"		/* STRATEGY_RANDOM */
#include "syscall.h"
#include "tables.h"		/* syscalls, max_nr_syscalls */
#include "utils.h"		/* waitpid_eintr */

#include "stats/json/internal.h"
#include "stats/kcov/cmp/internal.h"
#include "stats/kcov/dump-internal.h"

#include "fake_parent.h"
#include "stats_render_golden.h"

/* ---------- Fakes ---------------------------------------------------- */

/*
 * What the periodic dump writes lands here.  stats_log_write(), wrapped
 * because stats/log.c is linked too, does what production's does minus the
 * log file: format a line and hand it to output().  The output() fake keeps
 * a short buffer of its own, so its text is moved into the capture ahead of
 * every line to keep the direct output() calls in order with the logged
 * ones.
 */
static char capture[1 << 18];
static size_t capture_len;

static void capture_append(const char *s)
{
	size_t n = strlen(s);

	if (n >= sizeof(capture) - capture_len)
		BUG("stats render: capture buffer full");
	memcpy(capture + capture_len, s, n + 1);
	capture_len += n;
}

static void capture_drain_output(void)
{
	capture_append(fake_output_log);
	fake_output_log[0] = '\0';
}

void __wrap_stats_log_write(const char *fmt, ...);
void __wrap_stats_log_write(const char *fmt, ...)
{
	char buf[1024];		/* stats/log.c's line buffer */
	va_list args;

	capture_drain_output();
	va_start(args, fmt);
	vsnprintf(buf, sizeof(buf), fmt, args);
	va_end(args);
	capture_append(buf);
}

/* Whether the kcov diag formatters have a failure to report. */
static bool fake_diag_on;

int kcov_cmp_diag_format(char *buf, size_t bufsz, enum kcov_cmp_diag_part part)
{
	if (!fake_diag_on || part == KCOV_CMP_DIAG_ALL)
		return 0;
	return snprintf(buf, bufsz, " %s=EFAULT/3",
			part == KCOV_CMP_DIAG_INIT ? "init_open" : "runtime_enable");
}

int kcov_pc_diag_format(char *buf, size_t bufsz)
{
	if (!fake_diag_on)
		return 0;
	return snprintf(buf, bufsz, " pc_enable=EBADF/2");
}

/* strategy/strategy.c is not linked: an arm goes by its number. */
const char *strategy_name(int arm)
{
	static char name[16];

	snprintf(name, sizeof(name), "arm%d", arm);
	return name;
}

static bool fake_chaos_active;

bool cmp_hints_chaos_query(void)
{
	return fake_chaos_active;
}

/* ---------- Golden comparison ---------------------------------------- */

static unsigned int golden_failures;

/*
 * Print @text as a paste-ready definition of @name for
 * stats_render_golden.c: after an intentional change to what the
 * renderers print, run the test and paste what it prints for each golden
 * that differs.
 */
static void golden_print(const char *name, const char *text, char split)
{
	const char *p = text;

	fprintf(stderr, "const char %s[] =", name);
	if (*p == '\0')
		fputs("\n\t\"\"", stderr);
	while (*p != '\0') {
		const char *end = strchr(p, split);
		size_t n = end ? (size_t)(end - p) + 1 : strlen(p);
		size_t i;

		fputs("\n\t\"", stderr);
		for (i = 0; i < n; i++) {
			unsigned char c = (unsigned char)p[i];

			if (c == '\n')
				fputs("\\n", stderr);
			else if (c == '"' || c == '\\')
				fprintf(stderr, "\\%c", c);
			else if (c < 0x20 || c > 0x7e)
				fprintf(stderr, "\\%03o", c);
			else
				fputc(c, stderr);
		}
		fputc('"', stderr);
		p += n;
	}
	fputs(";\n\n", stderr);
}

/*
 * Compare one rendering with its golden.  @split is the character each
 * source line of a pasted golden ends after: a newline for text, a comma
 * for the one-line JSON document.
 */
static void golden_expect(const char *what, const char *golden_name,
			  const char *golden, const char *actual, char split)
{
	size_t i = 0;

	if (strcmp(golden, actual) == 0)
		return;

	while (golden[i] != '\0' && golden[i] == actual[i])
		i++;
	golden_failures++;
	fprintf(stderr, "stats render: %s differs from %s at byte %zu\n"
		"  golden: %.80s\n  actual: %.80s\n",
		what, golden_name, i, golden + i, actual + i);
	golden_print(golden_name, actual, split);
}

/* ---------- Filling the counters ------------------------------------- */

#define NFAKE_SYSCALLS	12

static const char * const fake_names[NFAKE_SYSCALLS] = {
	"read", "write", "open", "close", "stat", "fstat",
	"lstat", "poll", "lseek", "mmap", "mprotect", "munmap",
};
static struct syscallentry fake_entry[NFAKE_SYSCALLS];
static struct syscalltable fake_table[NFAKE_SYSCALLS];

/*
 * Give every 64-bit word of a block its own value: base plus 17 per
 * index, plus a step per window that differs from word to word, so no
 * two counters share a total or a delta.
 */
static void fill_block(void *p, size_t bytes, unsigned long base,
		       unsigned int win)
{
	unsigned long *w = p;
	size_t i;

	for (i = 0; i < bytes / sizeof(*w); i++) {
		unsigned long v = base + 17 * i;
		unsigned int k;

		for (k = 1; k <= win; k++)
			v += 3 + (i * 37 + k * 101) % 1999;
		w[i] = v;
	}
}

/*
 * Every counter at window @win.  The 32-bit mode populations share a word
 * with a neighbour, which the word fill would leave at zero, so they get a
 * value of their own.
 */
static void fill_state(unsigned int win)
{
	unsigned int n, e, k;

	fill_block((char *)kcov_shm + sizeof(kcov_shm->bucket_seen),
		   sizeof(*kcov_shm) - sizeof(kcov_shm->bucket_seen),
		   100000, win);
	fill_block(&shm->stats, sizeof(shm->stats), 200000, win);
	fill_block(&parent_stats, sizeof(parent_stats), 9000000, win);

	kcov_shm->child_mode.pc_mode_children = 7 + win;
	kcov_shm->child_mode.cmp_mode_children = 9 + win;

	minicorpus_shm->mut_structured_shadow_samples = 500000 + 4000 * win;
	minicorpus_shm->mut_structured_shadow_divergences = 510000 + 700 * win;

	/* Two occupied pools, so the typed-hypothesis blocks have rows. */
	for (n = 0; n < 2; n++) {
		struct cmp_hyp_pool *p =
			&cmp_hints_shm->hyp_pools[3 + 4 * n][0];

		p->count = 6 + 5 * n;
		for (k = 0; k < CMP_HYP_KIND_NR; k++)
			p->per_kind_count[k] = 1 + k + n;
		for (e = 0; e < p->count; e++) {
			struct cmp_hypothesis *h = &p->entries[e];

			h->pc_wins = 11 * (e + 1) + 100 * n + 1000 * win;
			h->consumed_count = 13 * (e + 1) + 110 * n + 1100 * win;
			h->misses = 17 * (e + 1) + 120 * n + 1200 * win;
			h->corpus_save_wins = 19 * (e + 1) + 130 * n + 1300 * win;
			h->destructive_skips = 23 * (e + 1) + 140 * n + 1400 * win;
			h->context_skips = 29 * (e + 1) + 150 * n + 1500 * win;
		}
	}
}

/*
 * Seven live children and two empty slots that still carry the stamps of
 * children that are gone.  The cohort rows count the arm stamps of the live
 * ones: a = 1, 6, 2, 5 and 4 and b = 6, 1, 5, 2 and 3 for the inject,
 * prop_ring, frontier blend, adaptive remote and structure-aware cohorts, in
 * that order: no split is even and no two are alike, so a swapped or merged
 * count shows.  A stale stamp is on in every cohort, so a row that counted
 * the empty slots would show a bigger b.
 */
#define NLIVE_SLOTS	9
#define NLIVE_CHILDREN	7

static struct childdata live_kid[NLIVE_SLOTS];
static struct childdata *live_children[NLIVE_SLOTS];
static pid_t live_pids[NLIVE_SLOTS];

static void fake_live_children(void)
{
	unsigned int i;

	for (i = 0; i < NLIVE_SLOTS; i++) {
		struct childdata *c = &live_kid[i];
		bool live = i < NLIVE_CHILDREN;

		live_children[i] = c;
		live_pids[i] = live ? (pid_t)(1000 + i) : EMPTY_PIDSLOT;
		c->cmp_hint_inject_arm_b = !live || i < 6;
		c->prop_ring_argop_arm_b = !live || i == 0;
		c->frontier_blend_arm_b = !live || i < 5;
		c->remote_adaptive_arm_b = !live || i < 2;
	}
	children = live_children;
	pids = live_pids;
	max_children = NLIVE_SLOTS;
}

/*
 * What a fresh child sees: a fake clock, a short syscall table, and the
 * shared regions the renderers read, all zero.  The globals the earlier
 * suites left in shm and parent_stats are cleared too.
 */
static void scenario_setup(void)
{
	unsigned int i;

	fake_live_children();

	fake_clock_start();
	fake_sleep_hook = NULL;
	fake_output_log[0] = '\0';
	fake_diag_on = false;
	fake_chaos_active = false;
	/* Not the default policy, so the RedQueen header is seen to name it. */
	redqueen_pending_pick_mode_arg = REDQUEEN_PENDING_PICK_FIRST;

	memset(&shm->stats, 0, sizeof(shm->stats));
	memset(&parent_stats, 0, sizeof(parent_stats));
	kcov_shm = calloc(1, sizeof(*kcov_shm));
	cmp_hints_shm = calloc(1, sizeof(*cmp_hints_shm));
	minicorpus_shm = calloc(1, sizeof(*minicorpus_shm));
	if (kcov_shm == NULL || cmp_hints_shm == NULL || minicorpus_shm == NULL)
		BUG("stats render: cannot allocate the fake shared regions");

	for (i = 0; i < NFAKE_SYSCALLS; i++) {
		fake_entry[i].name = fake_names[i];
		fake_table[i].entry = &fake_entry[i];
	}
	biarch = false;
	syscalls = fake_table;
	max_nr_syscalls = NFAKE_SYSCALLS;
}

/* ---------- Periodic KCOV CMP dump ----------------------------------- */

/*
 * Let @sleep_s seconds pass, run the dump once, and compare what it
 * printed with @golden.
 */
static void periodic_dump(unsigned int sleep_s, const char *what,
			  const char *golden_name, const char *golden)
{
	if (sleep_s != 0)
		sleep(sleep_s);
	capture_len = 0;
	capture[0] = '\0';
	fake_output_log[0] = '\0';
	kcov_cmp_stats_periodic_dump();
	capture_drain_output();
	golden_expect(what, golden_name, golden, capture, '\n');
}

#define DUMP(sleep_s, what, golden) \
	periodic_dump(sleep_s, what, #golden, golden)

/* Every counter moves, each by its own amount. */
static void scenario_cmp_full(void)
{
	scenario_setup();
	fake_diag_on = true;

	fill_state(0);
	DUMP(0, "the arming call", "");
	fill_state(1);
	DUMP(599, "a call inside the interval", "");
	DUMP(1, "the first window", stats_golden_cmp_full_1);
	fill_state(2);
	DUMP(777, "the second window", stats_golden_cmp_full_2);
	DUMP(600, "a window with nothing moving", stats_golden_cmp_idle);
}

/*
 * One counter moves in an otherwise quiet window.  The any-delta gate
 * opens for each of these, and the cohort row each one feeds prints under
 * the header it opens.  A scenario keeps to four windows, so its 600 s
 * apiece stay well inside the fake clock's limit.
 */
static void scenario_cmp_gates_a(void)
{
	struct stats_s *st = &shm->stats;

	scenario_setup();

	DUMP(0, "the arming call", "");
	st->frontier.plateau.blend_samples += 3;
	DUMP(600, "frontier_blend_samples alone", stats_golden_cmp_probe_frontier);
	kcov_shm->cmp_records.cmp_records_collected += 5;
	DUMP(600, "cmp_records_collected alone", stats_golden_cmp_probe_records);
	kcov_shm->reexec_gate.reexec_gate_pass += 7;
	DUMP(600, "reexec_gate_pass alone", stats_golden_cmp_probe_gate_pass);
	kcov_shm->cmp_parent.cmp_parent_new_cmps_control += 9;
	DUMP(600, "cmp_parent_new_cmps_control alone",
	     stats_golden_cmp_probe_parent_ctl);
}

static void scenario_cmp_gates_b(void)
{
	struct stats_s *st = &shm->stats;

	scenario_setup();

	DUMP(0, "the arming call", "");
	kcov_shm->hint_flat.cmp_hint_credit_entry_evicted += 11;
	DUMP(600, "cmp_hint_credit_entry_evicted alone",
	     stats_golden_cmp_probe_credit_evicted);
	minicorpus_shm->mut_structured_shadow_divergences += 2;
	DUMP(600, "mut_structured_shadow_divergences alone",
	     stats_golden_cmp_probe_mut_structured);
	st->remote_adaptive.samples += 4;
	DUMP(600, "remote_adaptive.samples alone",
	     stats_golden_cmp_probe_remote_adaptive);
	kcov_shm->hint_callsite.cmp_hint_callsite_injected[3] += 4;
	DUMP(600, "a callsite's injections alone", stats_golden_cmp_probe_callsite);
}

/* The same, for the rest of the per-callsite and per-arm arrays. */
static void scenario_cmp_gates_c(void)
{
	scenario_setup();

	DUMP(0, "the arming call", "");
	kcov_shm->hint_callsite.cmp_hint_callsite_pc_wins[2] += 6;
	DUMP(600, "a callsite's pc wins alone", stats_golden_cmp_probe_wins);
	kcov_shm->hint_callsite.cmp_hint_callsite_misses[5] += 8;
	DUMP(600, "a callsite's misses alone", stats_golden_cmp_probe_misses);
	kcov_shm->hints_flat.propagation_injected_callsite[1] += 3;
	DUMP(600, "a propagation callsite alone", stats_golden_cmp_probe_prop);
	kcov_shm->reexec_arms.reexec_attempts_by_arm[1] += 12;
	DUMP(600, "an arm's reexec attempts alone", stats_golden_cmp_probe_by_arm);
}

/*
 * Counters the dump only shows as totals do not open the gate; a counter
 * read from parent_stats does, and the chaos counter has a row of its own
 * that reads the chaos toggle.
 */
static void scenario_cmp_totals(void)
{
	struct stats_s *st = &shm->stats;

	scenario_setup();

	DUMP(0, "the arming call", "");
	st->remote_adaptive.would_demote += 5;
	st->arg.meta_addr_with_meta += 5;
	live_kid[0].cmp_hint_inject_arm_b = !live_kid[0].cmp_hint_inject_arm_b;
	DUMP(600, "totals alone", stats_golden_cmp_probe_levels);
	parent_stats.cmp_hints_try_get_attempts += 6;
	DUMP(600, "cmp_hints_try_get_attempts alone",
	     stats_golden_cmp_probe_try_get);
	kcov_shm->hints_flat.cmp_hints_chaos_suppressed += 4;
	DUMP(600, "chaos_suppressed, chaos off", stats_golden_cmp_probe_chaos_off);
	kcov_shm->hints_flat.cmp_hints_chaos_suppressed += 4;
	fake_chaos_active = true;
	DUMP(600, "chaos_suppressed, chaos on", stats_golden_cmp_probe_chaos_on);
}

/*
 * The paths around the gate: no kcov region, a counter that went back
 * since the last window, and no minicorpus region.
 */
static void scenario_cmp_edges(void)
{
	struct kcov_shared *kcov;

	scenario_setup();

	kcov = kcov_shm;
	kcov_shm = NULL;
	DUMP(0, "no kcov region", "");
	kcov_shm = kcov;

	DUMP(0, "the arming call", "");
	kcov_shm->cmp_records.cmp_records_collected += 9;
	DUMP(600, "a counter that moved", stats_golden_cmp_edge_up);
	kcov_shm->cmp_records.cmp_records_collected -= 5;
	DUMP(600, "a counter that went back", stats_golden_cmp_edge_back);
	minicorpus_shm->mut_structured_shadow_divergences += 3;
	DUMP(600, "a divergence count", stats_golden_cmp_edge_divergence);
	minicorpus_shm = NULL;
	DUMP(600, "no minicorpus region", stats_golden_cmp_edge_no_minicorpus);
}

/* ---------- End-of-run KCOV block ------------------------------------ */

/* Run one end-of-run KCOV renderer and compare what it printed with
 * @golden. */
static void kcov_dump_rows(void (*render)(void), const char *what,
			   const char *golden_name, const char *golden)
{
	capture_len = 0;
	capture[0] = '\0';
	fake_output_log[0] = '\0';
	render();
	capture_drain_output();
	golden_expect(what, golden_name, golden, capture, '\n');
}

#define REEXEC_ROWS(what, golden) \
	kcov_dump_rows(dump_stats_render_kcov_reexec, what, #golden, golden)

/* A row prints once its counter moves, the step's early-FAIL skips too. */
static void scenario_kcov_reexec(void)
{
	scenario_setup();

	REEXEC_ROWS("the re-exec rows with nothing counted", "");
	kcov_shm->reexec_step.reexec_step_skip_entry_null += 3;
	kcov_shm->reexec_step.reexec_step_skip_bad_slot += 5;
	REEXEC_ROWS("the re-exec step's skips", stats_golden_kcov_reexec_step);
}

#define SHARED_TIER_ROWS(what, golden) \
	kcov_dump_rows(dump_stats_render_kcov_exit_edge_delta, what, \
		       #golden, golden)

/* The --cmp-shared-tier=combined serve is judged on its serves, their
 * accept-range rejects and the PC outcomes of what it served, so each
 * prints once it moves. */
static void scenario_kcov_shared_tier(void)
{
	struct kcov_cmp_shared_tier *st;

	scenario_setup();
	st = &kcov_shm->cmp_shared_tier;

	SHARED_TIER_ROWS("the shared-tier rows with nothing counted", "");
	st->cmp_shared_tier_serves += 8;
	st->cmp_shared_tier_serve_accept_reject += 1;
	st->cmp_hint_tier_shared_wins += 3;
	st->cmp_hint_tier_shared_misses += 5;
	SHARED_TIER_ROWS("the combined serve's rows",
			 stats_golden_kcov_shared_tier_serve);
}

/* ---------- Per-syscall rows per ABI --------------------------------- */

/*
 * A biarch build's two tables give one number to different syscalls, so
 * each per-syscall row names one table's syscall with its own ABI's
 * counts, and a compat syscall past the native table's end is listed too.
 */
#define ABI_NR	3

/* Tables naming different syscalls at ABI_NR, and a compat one past the
 * native table's end. */
static void biarch_setup(void)
{
	static struct syscallentry native = { .name = "native" };
	static struct syscallentry compat = { .name = "compat" };
	static struct syscallentry compat_only = { .name = "compat_only" };
	static struct syscalltable native_table[ABI_NR + 1];
	static struct syscalltable compat_table[ABI_NR + 2];

	scenario_setup();
	native_table[ABI_NR].entry = &native;
	compat_table[ABI_NR].entry = &compat;
	compat_table[ABI_NR + 1].entry = &compat_only;
	biarch = true;
	syscalls_64bit = native_table;
	syscalls_32bit = compat_table;
	max_nr_64bit_syscalls = ABI_NR + 1;
	max_nr_32bit_syscalls = ABI_NR + 2;
}

/* Run @render, whose window an earlier call armed, and compare what it
 * printed with @want. */
static void abi_rows(void (*render)(long), const char *what,
		     const char *want_name, const char *want)
{
	capture_len = 0;
	capture[0] = '\0';
	render(0);
	capture_drain_output();
	golden_expect(what, want_name, want, capture, '\n');
}

static const char want_redqueen_abi[] =
	"KCOV RedQueen syscalls (top by per-window reexec_attempts delta):\n"
	"  syscall                  arch         attempts+   ambiguous+\n"
	"  compat                   [arch=32]            7            2\n"
	"  native                   [arch=64]            5            1\n"
	"  compat_only              [arch=32]            3            0\n";

static void scenario_redqueen_abi(void)
{
	struct kcov_reexec_pending_hist *h;

	biarch_setup();
	h = &kcov_shm->reexec_pending_hist;
	/* The first call arms the window. */
	kcov_redqueen_observability_block_render(0);
	h->reexec_attempts_by_syscall[ABI_NR][0] = 5;
	h->reexec_ambiguous_by_syscall[ABI_NR][0] = 1;
	h->reexec_attempts_by_syscall[ABI_NR][1] = 7;
	h->reexec_ambiguous_by_syscall[ABI_NR][1] = 2;
	h->reexec_attempts_by_syscall[ABI_NR + 1][1] = 3;
	abi_rows(kcov_redqueen_observability_block_render,
		 "the RedQueen rows of both tables", "want_redqueen_abi",
		 want_redqueen_abi);
}

static const char want_cmp_rich_abi[] =
	"KCOV CMP-rich syscalls (top by per-window cmp_inserts delta):\n"
	"  syscall                  arch            cmp+  injected+   pc-wins+      edge+    rejcap+\n"
	"  compat                   [arch=32]         70          6          2         11          5\n"
	"  native                   [arch=64]         50          4          1          9          3\n"
	"  compat_only              [arch=32]         30          0          0          0          2\n";

static void scenario_cmp_rich_abi(void)
{
	biarch_setup();
	/* The first call arms the window. */
	kcov_cmp_observability_block_render(0);
	kcov_shm->per_syscall_cmp.per_syscall_cmp_inserts[ABI_NR][0] = 50;
	kcov_shm->per_syscall_cmp.per_syscall_cmp_inserts[ABI_NR][1] = 70;
	kcov_shm->per_syscall_cmp.per_syscall_cmp_inserts[ABI_NR + 1][1] = 30;
	kcov_shm->cmp_hint_ps.per_syscall_cmp_injected[ABI_NR][0] = 4;
	kcov_shm->cmp_hint_ps.per_syscall_cmp_injected[ABI_NR][1] = 6;
	kcov_shm->cmp_hint_ps.per_syscall_cmp_hint_pc_wins[ABI_NR][0] = 1;
	kcov_shm->cmp_hint_ps.per_syscall_cmp_hint_pc_wins[ABI_NR][1] = 2;
	kcov_shm->per_syscall.per_syscall_edges[ABI_NR][PICKER_CTX_INIT][0] = 9;
	kcov_shm->per_syscall.per_syscall_edges[ABI_NR][PICKER_CTX_INIT][1] = 11;
	kcov_shm->hint_tier.per_syscall_cmp_reject_cap[ABI_NR][0] = 3;
	kcov_shm->hint_tier.per_syscall_cmp_reject_cap[ABI_NR][1] = 5;
	kcov_shm->hint_tier.per_syscall_cmp_reject_cap[ABI_NR + 1][1] = 2;
	abi_rows(kcov_cmp_observability_block_render,
		 "the CMP-rich rows of both tables", "want_cmp_rich_abi",
		 want_cmp_rich_abi);
}

static const char want_oldpool_abi[] =
	"KCOV CMP per-syscall old-pool vs shadow-hyp pc-wins (top by injected delta; hyp columns sum the live pool):\n"
	"  syscall                  arch            inj+    old-pc+  old-pc%     hyp-pc   hyp-cons   hyp-miss\n"
	"  compat                   [arch=32]         60         30      50%          3          9          5\n"
	"  native                   [arch=64]         40         10      25%          2          6          4\n"
	"  compat_only              [arch=32]         20          0       0%          0          0          0\n";

/* The second window, after the compat pool's one slot was reused. */
static const char want_oldpool_reused[] =
	"KCOV CMP per-syscall old-pool vs shadow-hyp pc-wins (top by injected delta; hyp columns sum the live pool):\n"
	"  syscall                  arch            inj+    old-pc+  old-pc%     hyp-pc   hyp-cons   hyp-miss\n"
	"  compat                   [arch=32]         10          3      47%          1          4          2\n";

/* One hypothesis in syscall ABI_NR's pool of table @do32. */
static void set_hyp(bool do32, uint64_t pc_wins, uint64_t consumed,
		    uint64_t misses)
{
	struct cmp_hyp_pool *p = &cmp_hints_shm->hyp_pools[ABI_NR][do32];

	p->count = 1;
	p->entries[0].pc_wins = pc_wins;
	p->entries[0].consumed_count = consumed;
	p->entries[0].misses = misses;
}

static void scenario_oldpool_abi(void)
{
	struct kcov_cmp_hint_ps *ps;

	biarch_setup();
	ps = &kcov_shm->cmp_hint_ps;
	/* The first call arms the window. */
	kcov_cmp_oldpool_vs_shadow_block_render(0);
	ps->per_syscall_cmp_injected[ABI_NR][0] = 40;
	ps->per_syscall_cmp_hint_pc_wins[ABI_NR][0] = 10;
	ps->per_syscall_cmp_injected[ABI_NR][1] = 60;
	ps->per_syscall_cmp_hint_pc_wins[ABI_NR][1] = 30;
	ps->per_syscall_cmp_injected[ABI_NR + 1][1] = 20;
	set_hyp(false, 2, 6, 4);
	set_hyp(true, 3, 9, 5);
	abi_rows(kcov_cmp_oldpool_vs_shadow_block_render,
		 "the old-pool rows of both tables", "want_oldpool_abi",
		 want_oldpool_abi);

	/* A slot reused for a new hypothesis is zeroed, so the pool's sums
	 * fall.  They are shown as they stand: a window delta would clamp
	 * to zero and drop the credits. */
	ps->per_syscall_cmp_injected[ABI_NR][1] = 70;
	ps->per_syscall_cmp_hint_pc_wins[ABI_NR][1] = 33;
	set_hyp(true, 1, 4, 2);
	abi_rows(kcov_cmp_oldpool_vs_shadow_block_render,
		 "the old-pool rows after a slot was reused",
		 "want_oldpool_reused", want_oldpool_reused);
}

/*
 * The VMA dump sums the counts the live children published and opens no
 * child's maps, which a child wedged holding its mmap lock would never let
 * the parent's loop out of.  One live child has not sampled yet and is left
 * out, and the two empty slots hold counts of children that are gone.  The
 * child's own sampler takes a count on its first tick and then no more
 * until half a dump window has passed.
 */
static void scenario_vma_counts(void)
{
	static const unsigned long published[NLIVE_CHILDREN] = {
		30, 12, 7, 20, 9, 11, 0,
	};
	unsigned long parent = 0;
	char want[128];
	unsigned int i;

	scenario_setup();
	for (i = 0; i < NLIVE_SLOTS; i++)
		live_kid[i].vma_count = i < NLIVE_CHILDREN ? published[i] : 999;

	vma_count_periodic_dump();	/* arms the window */
	sleep(DEFENSE_DUMP_INTERVAL_SEC);
	capture_len = 0;
	capture[0] = '\0';
	vma_count_periodic_dump();
	capture_drain_output();

	/* The parent counts its own maps, so its figure is the test
	 * process's own, whatever that is. */
	if (sscanf(capture, "VMAs: parent=%lu ", &parent) != 1 || parent == 0)
		BUG("stats render: the VMA dump has no parent count");
	snprintf(want, sizeof(want), "VMAs: parent=%lu children_total=89 "
		 "children_max=30 children_min=7\n", parent);
	golden_expect("the VMA dump", "want_vma_dump", want, capture, '\n');

	live_kid[0].vma_count = 1;
	vma_count_child_sample(&live_kid[0]);
	if (live_kid[0].vma_count <= 1)
		BUG("stats render: a child took no first VMA sample");
	live_kid[0].vma_count = 1;
	sleep(DEFENSE_DUMP_INTERVAL_SEC / 2 - 1);
	vma_count_child_sample(&live_kid[0]);
	if (live_kid[0].vma_count != 1)
		BUG("stats render: a child sampled its VMAs again inside half a window");
	sleep(1);
	vma_count_child_sample(&live_kid[0]);
	if (live_kid[0].vma_count <= 1)
		BUG("stats render: a child took no VMA sample after half a window");
}

static const char want_top_syscalls_abi[] =
	"Top 5 syscalls by new edges in last 600s:\n"
	"  bandit (15 total, top 3 = 100%):\n"
	"    compat                   [arch=32] +7\n"
	"    native                   [arch=64] +5\n"
	"    compat_only              [arch=32] +3\n"
	"  explorer (6 total, top 2 = 100%):\n"
	"    compat                   [arch=32] +4\n"
	"    native                   [arch=64] +2\n"
	"Top 5 syscalls by frontier picks in last 600s:\n"
	"  frontier (11 total, top 3 = 100%):\n"
	"    native                   [arch=64] +6\n"
	"    compat                   [arch=32] +4\n"
	"    compat_only              [arch=32] +1\n"
	"Per-syscall frontier yield in last 600s:\n"
	"  frontier-yield kill-list (top 3 by live_misses, 15 total live_misses):\n"
	"    syscall                  arch          live   silent     wins   misses   recent   last_age\n"
	"    compat                   [arch=32]        3        0        0        9        6      never\n"
	"    native                   [arch=64]        8        1        2        5        4          3\n"
	"    compat_only              [arch=32]        1        0        0        1        0      never\n"
	"Top 5 syscalls by RedQueen-sourced saves in last 600s:\n"
	"  rq-saves (6 total, top 3 = 100%):\n"
	"    native                   [arch=64] +3\n"
	"    compat                   [arch=32] +2\n"
	"    compat_only              [arch=32] +1\n"
	"Top 5 syscalls by PC-edge wins from RedQueen-sourced saves in last 600s:\n"
	"  rq-pcedge-wins (5 total, top 2 = 100%):\n"
	"    compat                   [arch=32] +4\n"
	"    native                   [arch=64] +1\n"
	"Top 5 syscalls by deep-but-warm candidates in last 600s:\n"
	"  warm-reserve (7 total, top 2 = 100%):\n"
	"    compat                   [arch=32] +5\n"
	"    native                   [arch=64] +2\n"
	"Top 5 syscalls by deep-but-warm candidates during plateau in last 600s:\n"
	"  warm-reserve-plateau (3 total, top 2 = 100%):\n"
	"    compat_only              [arch=32] +2\n"
	"    compat                   [arch=32] +1\n";

/* The periodic top-syscalls block, whose window is DEFENSE_DUMP_INTERVAL_SEC. */
static void scenario_top_syscalls_abi(void)
{
	struct picker_bandit_stats *pb;
	struct frontier_per_syscall_stats *fp;

	biarch_setup();
	pb = &shm->stats.picker_bandit;
	fp = &shm->stats.frontier.per_syscall;
	/* The first call arms the window. */
	top_syscalls_periodic_dump();
	pb->edges_per_syscall_bandit[ABI_NR][0] = 5;
	pb->edges_per_syscall_bandit[ABI_NR][1] = 7;
	pb->edges_per_syscall_bandit[ABI_NR + 1][1] = 3;
	pb->edges_per_syscall_explorer[ABI_NR][0] = 2;
	pb->edges_per_syscall_explorer[ABI_NR][1] = 4;
	fp->picks_per_syscall[ABI_NR][0] = 6;
	fp->picks_per_syscall[ABI_NR][1] = 4;
	fp->picks_per_syscall[ABI_NR + 1][1] = 1;
	fp->live_picks_per_syscall[ABI_NR][0] = 8;
	fp->silent_picks_per_syscall[ABI_NR][0] = 1;
	fp->productive_wins_per_syscall[ABI_NR][0] = 2;
	fp->live_misses_per_syscall[ABI_NR][0] = 5;
	fp->last_productive_window_per_syscall[ABI_NR][0] = 7;
	fp->live_picks_per_syscall[ABI_NR][1] = 3;
	fp->live_misses_per_syscall[ABI_NR][1] = 9;
	fp->live_picks_per_syscall[ABI_NR + 1][1] = 1;
	fp->live_misses_per_syscall[ABI_NR + 1][1] = 1;
	shm->bandit_window_count = 10;
	memset(shm->frontier_recent_count_cached[ABI_NR], 0,
	       sizeof(shm->frontier_recent_count_cached[ABI_NR]));
	shm->frontier_recent_count_cached[ABI_NR][PICKER_CTX_INIT][0] = 4;
	shm->frontier_recent_count_cached[ABI_NR][PICKER_CTX_INIT][1] = 6;
	shm->stats.pc_edge_source.rq_saves[ABI_NR][0] = 3;
	shm->stats.pc_edge_source.rq_saves[ABI_NR][1] = 2;
	shm->stats.pc_edge_source.rq_saves[ABI_NR + 1][1] = 1;
	shm->stats.pc_edge_source.rq_pcedge_wins[ABI_NR][0] = 1;
	shm->stats.pc_edge_source.rq_pcedge_wins[ABI_NR][1] = 4;
	pb->warm_reserve_candidates[ABI_NR][0] = 2;
	pb->warm_reserve_candidates[ABI_NR][1] = 5;
	pb->warm_reserve_during_plateau[ABI_NR][1] = 1;
	pb->warm_reserve_during_plateau[ABI_NR + 1][1] = 2;
	sleep(DEFENSE_DUMP_INTERVAL_SEC);
	capture_len = 0;
	capture[0] = '\0';
	top_syscalls_periodic_dump();
	capture_drain_output();
	golden_expect("the top-syscalls rows of both tables",
		      "want_top_syscalls_abi", want_top_syscalls_abi,
		      capture, '\n');
}

/* ---------- Core --stats-json sections ------------------------------- */

/*
 * The sections of the "stats" object that stats/json/core.c owns, in the
 * order dump_stats_json() emits them, as stdout carries them.
 */
static void scenario_json_core(void)
{
	static char json[1 << 18];
	struct stat st;
	ssize_t n;
	int saved, fd;

	fill_block(&shm->stats, sizeof(shm->stats), 1000, 0);
	fill_block(&parent_stats, sizeof(parent_stats), 9000000, 0);

	fd = memfd_create("stats-render", 0);
	if (fd < 0)
		BUG("stats render: memfd_create failed");
	fflush(stdout);
	saved = dup(STDOUT_FILENO);
	if (saved < 0 || dup2(fd, STDOUT_FILENO) < 0)
		BUG("stats render: cannot redirect stdout");

	fputs("{\"stats\":{", stdout);
	json_stats_sep_reset();
	dump_stats_json_fault_and_fd_lifecycle();
	dump_stats_json_oracle();
	dump_stats_json_basic_subsystems();
	dump_stats_json_iouring_and_zombies();
	dump_stats_json_corruption_and_audit();
	dump_stats_json_lifecycle_and_storms();
	fputs("}}\n", stdout);
	fflush(stdout);
	dup2(saved, STDOUT_FILENO);

	if (fstat(fd, &st) != 0 || (size_t)st.st_size >= sizeof(json))
		BUG("stats render: the json capture does not fit");
	n = pread(fd, json, (size_t)st.st_size, 0);
	if (n != st.st_size)
		BUG("stats render: cannot read back the json capture");
	json[n] = '\0';
	golden_expect("the core json sections", "stats_golden_json_core",
		      stats_golden_json_core, json, ',');
}

/* ---------- Coverage-jump breadcrumb --------------------------------- */

extern struct childdata *fake_this_child;	/* fake_shm.c */

/*
 * kcov_covjump_breadcrumb_maybe(): the first call opens a window and a
 * call inside it does nothing; a window whose distinct edges grew by the
 * threshold logs one COVJUMP line of what moved in it, the recent
 * syscalls newest first and the childops that ran most.  A jump inside
 * the rate cap and a window under the threshold log nothing, but each
 * opens the next window, so what moved in them is not logged later.
 */
static const char want_covjump[] =
	"COVJUMP: distinct_edges +2007 over 10000 calls (>=2000) prev=500 "
	"now=2507 hypothesis=NONE arm=arm1 syscalls=[read,mmap,close] "
	"childops=[?:30,?:9,?:7,?:2] saves(pc/cmp)=+3/+1 "
	"chain(save/replay)=+4/+2\n"
	"COVJUMP: distinct_edges +2001 over 40000 calls (>=2000) prev=5007 "
	"now=7008 hypothesis=NONE arm=arm1 syscalls=[read,mmap,close] "
	"childops=[?:4] saves(pc/cmp)=+5/+0 chain(save/replay)=+0/+1\n"
	"COVJUMP: distinct_edges +2002 over 40000 calls (>=2000) prev=7108 "
	"now=9110 hypothesis=NONE arm=arm1 syscalls=[read,mmap,close] "
	"childops=[?:11] saves(pc/cmp)=+0/+0 chain(save/replay)=+0/+0\n";

static void scenario_covjump(void)
{
	static const unsigned int recent[] = { 3, 9, 0 };	/* close, mmap, read */
	static const unsigned long ran[] = { 30, 9, 7, 2, 1 };
	const unsigned long window = KCOV_COVJUMP_WINDOW_CALLS;
	const unsigned long jump = KCOV_COVJUMP_DELTA_THRESHOLD;
	unsigned long *edges, *saves;
	struct childdata *child = fake_childdata_calloc();
	struct chain_corpus_ring *chain = calloc(1, sizeof(*chain));
	unsigned int i;

	if (child == NULL || chain == NULL)
		BUG("stats render: cannot allocate the breadcrumb's child");
	scenario_setup();
	__atomic_store_n(&shm->current_strategy, STRATEGY_RANDOM, __ATOMIC_RELEASE);
	strategy_plateau_hypothesis_enter();
	for (i = 0; i < ARRAY_SIZE(recent); i++) {
		child->syscall_ring.recent[i].nr = recent[i];
		child->syscall_ring.recent[i].valid = true;
	}
	child->syscall_ring.head = ARRAY_SIZE(recent);
	fake_this_child = child;
	chain_corpus_shm = chain;
	chain->save_count = 10;
	chain->replay_count = 20;
	saves = minicorpus_shm->saves_by_reason;
	saves[CORPUS_SAVE_REASON_PC] = 10;
	saves[CORPUS_SAVE_REASON_CMP] = 20;
	edges = &kcov_shm->coverage.distinct_edges;
	*edges = 500;
	capture_len = 0;
	capture[0] = '\0';

	kcov_covjump_breadcrumb_maybe(1000);
	kcov_covjump_breadcrumb_maybe(1000 + window - 1);

	*edges += jump + 7;
	saves[CORPUS_SAVE_REASON_PC] += 3;
	saves[CORPUS_SAVE_REASON_CMP] += 1;
	chain->save_count += 4;
	chain->replay_count += 2;
	for (i = 0; i < ARRAY_SIZE(ran); i++)
		shm->stats.childop.invocations[i] += ran[i];
	kcov_covjump_breadcrumb_maybe(1000 + window);

	/* Inside the rate cap. */
	*edges += jump + 500;
	chain->save_count += 8;
	kcov_covjump_breadcrumb_maybe(1000 + 2 * window);

	*edges += jump + 1;
	saves[CORPUS_SAVE_REASON_PC] += 5;
	chain->replay_count += 1;
	shm->stats.childop.invocations[1] += 4;
	kcov_covjump_breadcrumb_maybe(1000 + window + KCOV_COVJUMP_RATE_CAP_CALLS);

	/* Under the threshold. */
	*edges += 100;
	saves[CORPUS_SAVE_REASON_CMP] += 6;
	kcov_covjump_breadcrumb_maybe(1000 + 2 * window + KCOV_COVJUMP_RATE_CAP_CALLS);

	*edges += jump + 2;
	shm->stats.childop.invocations[2] += 11;
	kcov_covjump_breadcrumb_maybe(1000 + window + 2 * KCOV_COVJUMP_RATE_CAP_CALLS);

	capture_drain_output();
	golden_expect("the coverage-jump breadcrumb", "want_covjump",
		      want_covjump, capture, '\n');
	chain_corpus_shm = NULL;
	fake_this_child = NULL;
	free(chain);
	free(child);
}

/* ---------- Corrupt-pointer breadcrumb dump -------------------------- */

/*
 * corrupt_ptr_breadcrumb_dump(): the first call opens a window, and one a
 * full window later prints the slots of every child's ring, newest first.
 * A slot is the child's to write, so a tag it fills to the last byte has no
 * NUL, and the line prints what the dump copied of it and no byte of the
 * parent's stack beyond.  The slot's do32bit and valid bytes, which follow
 * the tag, are non-zero here, as a printf that ran on would show.
 */
static const char want_breadcrumbs[] =
	"corrupt_ptr breadcrumbs (last 8, child-scan order, newest first per child):\n"
	"  nr=2(32) arg=1 bad=0x7f0000001000 label=heap-shaped "
	"site=AAAAAAAAAAAAAAA name=open iter=77\n"
	"  nr=1(64) arg=0 bad=0x0 label=NULL-ish site=tag0 name=write iter=5\n";

static void scenario_breadcrumb_site_tag(void)
{
	/* BREADCRUMB_DUMP_INTERVAL_SEC in health/breadcrumb_ring.c. */
	const unsigned int window = 600;
	struct corrupt_ptr_breadcrumb_ring *ring;
	struct corrupt_ptr_breadcrumb *b;

	fake_parent_reset();
	scenario_setup();
	ring = &children[3]->breadcrumb_ring;
	b = &ring->slots[0];
	b->bad_ptr = 0;
	b->iter_at_fire = 5;
	b->syscall_nr = 1;			/* write */
	b->arg_idx = 0;
	strcpy(b->site_tag, "tag0");
	b->do32bit = 0;
	b->valid = true;
	b = &ring->slots[1];
	b->bad_ptr = 0x7f0000001000UL;
	b->iter_at_fire = 77;
	b->syscall_nr = 2;			/* open */
	b->arg_idx = 1;
	memset(b->site_tag, 'A', sizeof(b->site_tag));
	b->do32bit = 1;
	b->valid = true;
	ring->head = 2;
	capture_len = 0;
	capture[0] = '\0';

	corrupt_ptr_breadcrumb_dump(8);
	sleep(window);
	corrupt_ptr_breadcrumb_dump(8);

	capture_drain_output();
	golden_expect("the corrupt_ptr breadcrumb dump", "want_breadcrumbs",
		      want_breadcrumbs, capture, '\n');
}

/* ---------- corrupt_ptr attribution caps ------------------------------ */

/*
 * The attribution dumps run in the parent's main loop out of rings the
 * children can write, and each PC costs a fork and an exec of addr2line, so
 * they stop at ten handlers and ten PCs under each, and at ten callers.  A
 * ring of twenty handlers, the four loudest with fifteen PCs each, and one of
 * thirty callers are dumped; PATH holds no addr2line, so each resolution
 * fails at once.
 */
static void expect_rows(const char *what, const char *dump,
			unsigned int want_handlers, unsigned int want_pcs)
{
	unsigned int handlers = 0, pcs = 0;
	const char *line;

	for (line = dump; *line != '\0'; line = strchr(line, '\n') ?
						strchr(line, '\n') + 1 :
						line + strlen(line)) {
		if (strncmp(line, "    ", 4) == 0)
			pcs++;
		else if (strncmp(line, "  ", 2) == 0)
			handlers++;
	}
	if (handlers != want_handlers || pcs != want_pcs) {
		fprintf(stderr, "stats render: %s: %u rows and %u PCs, wanted %u and %u\n",
			what, handlers, pcs, want_handlers, want_pcs);
		golden_failures++;
	}
}

static void scenario_corrupt_ptr_dump_caps(void)
{
	struct childdata *kid;
	unsigned int h, p;

	scenario_setup();
	setenv("PATH", "/nonexistent", 1);
	kid = children[0];
	for (h = 0; h < 20; h++) {
		kid->local_corrupt_ptr_attr[h].nr = h;
		kid->local_corrupt_ptr_attr[h].count = 1000 - 10 * h;
	}
	for (h = 0; h < 4; h++) {
		for (p = 0; p < 15; p++) {
			struct corrupt_ptr_pc_entry *e =
				&kid->local_corrupt_ptr_pc[h * 15 + p];

			e->nr = h;
			e->pc = (char *) scenario_corrupt_ptr_dump_caps + 1 + h * 15 + p;
			e->count = 100 - p;
		}
	}
	for (p = 0; p < 30; p++) {
		kid->local_deferred_free_reject_pc[p].pc =
			(char *) scenario_corrupt_ptr_dump_caps + 100 + p;
		kid->local_deferred_free_reject_pc[p].count = 50 - p;
	}

	capture_len = 0;
	capture[0] = '\0';
	corrupt_ptr_attr_dump();
	capture_drain_output();
	expect_rows("the per-handler dump", capture, 10, 40);

	capture_len = 0;
	capture[0] = '\0';
	deferred_free_reject_pc_dump();
	capture_drain_output();
	expect_rows("the deferred-free caller dump", capture, 10, 0);
}

/* ---------- Driver --------------------------------------------------- */

static unsigned int scenarios_failed;

static void run_scenario(void (*scenario)(void))
{
	int status;
	pid_t pid;

	fflush(stdout);
	fflush(stderr);
	pid = fork();
	if (pid < 0)
		BUG("stats render: fork failed");
	if (pid == 0) {
		scenario();
		_exit(golden_failures != 0);
	}
	if (waitpid_eintr(pid, &status, 0) != pid ||
	    !WIFEXITED(status) || WEXITSTATUS(status) != 0)
		scenarios_failed++;
}

void stats_render_self_check(void);
void stats_render_self_check(void)
{
	run_scenario(scenario_cmp_full);
	run_scenario(scenario_cmp_gates_a);
	run_scenario(scenario_cmp_gates_b);
	run_scenario(scenario_cmp_gates_c);
	run_scenario(scenario_cmp_totals);
	run_scenario(scenario_cmp_edges);
	run_scenario(scenario_kcov_reexec);
	run_scenario(scenario_kcov_shared_tier);
	run_scenario(scenario_redqueen_abi);
	run_scenario(scenario_cmp_rich_abi);
	run_scenario(scenario_oldpool_abi);
	run_scenario(scenario_vma_counts);
	run_scenario(scenario_top_syscalls_abi);
	run_scenario(scenario_json_core);
	run_scenario(scenario_covjump);
	run_scenario(scenario_breadcrumb_site_tag);
	run_scenario(scenario_corrupt_ptr_dump_caps);

	/* Every scenario runs, so one pass prints each golden to bless. */
	if (scenarios_failed != 0)
		BUG("stats render: output differs from the golden, see above");
}
