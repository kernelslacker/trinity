/*
 * The canary queue's window close (child/child-canary-state.c): the
 * verdict close_window_and_decide() reaches from a window's deltas --
 * demote on crashes, promote on clean edges, retire an op the outer
 * bracket cannot wrap, re-canary a window whose every eligible bracket
 * a CMP-mode child refused, else demote under the refusal that explains
 * the dry window -- and the shadow tally it keeps alongside.
 */

#include <sched.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "child.h"
#include "child/child-canary-internal.h"
#include "debug.h"		/* BUG */
#include "fake_parent.h"	/* fake_output_log */
#include "kcov.h"		/* kcov_shm */
#include "params.h"		/* canary_window_iters */
#include "shm.h"

/* ---------- What the state machine reaches outside its own TUs -------- */

/* child/child-altop-table.c's answers, faked for the op under test
 * alone: every other op keeps the table's shape, so a picker walk in
 * a counter case cannot find a fleet of counter ops. */
static bool fake_outer_bracket = true;
static unsigned int slot_kills;
static unsigned int promotions_pushed;
/* The last flag dormant_op_set() was given, -1 for none. */
static int dormant_seen;

bool op_uses_outer_bracket(enum child_op_type op)
{
	if (op == CHILD_OP_INODE_SPEWER)
		return fake_outer_bracket;
	return op != CHILD_OP_SYSCALL;
}

/* The same table's judge field.  Edges unless a case says otherwise,
 * so every case that predates the counter judge is its regression
 * proof. */
static enum childop_judge fake_judge = CHILDOP_JUDGE_EDGES;

enum childop_judge op_canary_judge(enum child_op_type op)
{
	return op == CHILD_OP_INODE_SPEWER ? fake_judge
					   : CHILDOP_JUDGE_EDGES;
}

/* bind_cpu_test.c's sched_getaffinity() wrap. */
void fake_sched_affinity(const cpu_set_t *mask);

void dormant_op_set(enum child_op_type op, bool dormant)
{
	(void)op;
	dormant_seen = dormant;
}

void kill_canary_slot_children(void)
{
	slot_kills++;
}

void push_promotion(enum child_op_type op)
{
	(void)op;
	promotions_pushed++;
}

const char *canary_crash_sig_render(enum child_op_type op, char *buf,
				    size_t buflen)
{
	(void)op;
	snprintf(buf, buflen, "none");
	return buf;
}

/* ---------- A window --------------------------------------------------- */

#define OP	CHILD_OP_INODE_SPEWER

/* Where enter_canarying() found the op's counters when the window
 * opened: a verdict read off a cumulative count instead of the window's
 * delta shows against it. */
#define BASE	1000UL

/* How far each counter moved over the window.  kcov_base is where the
 * per-op bracket counters stood at the open: every verdict reads the
 * window's deltas, so refusals counted before the open explain
 * nothing. */
struct window {
	unsigned long invocations, setup_ok, clean, noisy, wedges, wall_ns;
	unsigned int crashes, prior_demotions, retries;
	unsigned long kcov_base;
	unsigned long attempts, skipped_cmp, skipped_nested, skipped_sample;
	unsigned long skipped_inactive;
	unsigned long judged, data_path, bad_exits;
	bool no_outer_bracket;
	bool counter_judged;
};

static void stage_window(const struct window *w)
{
	struct canary_op_state *s = &canary_ops[OP];
	struct childop_stats *c = &shm->stats.childop;
	unsigned long kb = w->kcov_base;

	memset(s, 0, sizeof(*s));
	s->op = OP;
	s->name = "op";
	s->state = CANARY_STATE_CANARYING;
	s->window_crashes = w->crashes;
	s->last_canary_window_start = monotonic_seconds();
	s->total_demotions = w->prior_demotions;
	s->consecutive_no_pc_bracket = w->retries;
	s->window_start_invocations = BASE;
	s->window_start_edges = BASE;
	s->window_start_noisy_edges = BASE;
	s->window_start_wedges = BASE;
	s->window_start_setup_accepted = BASE;
	s->window_start_wall_ns = BASE;
	s->window_start_judged_runs = BASE;
	s->window_start_data_path = BASE;
	s->window_start_bad_exits = BASE;
	/* Derived at the open as enter_canarying() derives it, so the
	 * tick's setup-broken delta is the window's own. */
	s->window_start_setup_failures = 0;
	s->window_start_kcov_op_attempts = kb;
	s->window_start_kcov_op_skipped_cmp = kb;
	s->window_start_kcov_op_skipped_nested = kb;
	s->window_start_kcov_op_skipped_inactive = kb;
	s->window_start_kcov_op_skipped_sample = kb;

	c->invocations[OP] = BASE + w->invocations;
	c->setup_accepted[OP] = BASE + w->setup_ok;
	c->edges_clean[OP] = BASE + w->clean;
	c->edges_discovered[OP] = BASE + w->clean + BASE + w->noisy;
	c->wedge_count[OP] = BASE + w->wedges;
	c->wall_ns[OP] = BASE + w->wall_ns;
	c->would_promote[OP] = 0;
	c->would_demote[OP] = 0;
	c->judged_runs[OP] = BASE + w->judged;
	c->data_path[OP] = BASE + w->data_path;
	c->bad_exits[OP] = BASE + w->bad_exits;

	kcov_shm->childop_kcov.childop_kcov_op_attempts[OP] = kb + w->attempts;
	kcov_shm->childop_kcov.childop_kcov_op_skipped_cmp[OP] =
		kb + w->skipped_cmp;
	kcov_shm->childop_kcov.childop_kcov_op_skipped_nested[OP] =
		kb + w->skipped_nested;
	kcov_shm->childop_kcov.childop_kcov_op_skipped_sample[OP] =
		kb + w->skipped_sample;
	kcov_shm->childop_kcov.childop_kcov_op_skipped_inactive[OP] =
		kb + w->skipped_inactive;

	fake_outer_bracket = !w->no_outer_bracket;
	fake_judge = w->counter_judged ? CHILDOP_JUDGE_COUNTERS
				       : CHILDOP_JUDGE_EDGES;
	fake_output_log[0] = '\0';
	slot_kills = 0;
	promotions_pushed = 0;
	dormant_seen = -1;
}

static void close_window(const struct window *w)
{
	stage_window(w);
	close_window_and_decide(OP);
}

static bool logged(const char *what)
{
	return strstr(fake_output_log, what) != NULL;
}

static void canary_fail(const char *what, unsigned int line)
{
	fprintf(stderr, "canary window: line %u: %s\n  logged: %s\n",
		line, what, fake_output_log);
	BUG("canary window: a window closed the wrong way, see above");
}

#define CANARY_CHECK(cond) \
	do { \
		if (!(cond)) \
			canary_fail(#cond, __LINE__); \
	} while (0)

#define CLOSE(...)	close_window(&(struct window){ __VA_ARGS__ })

/* ---------- The live verdict ------------------------------------------ */

static void check_verdicts(void)
{
	struct canary_op_state *s = &canary_ops[OP];

	/* Crashes outrank a productive window. */
	CLOSE(.invocations = 500, .clean = 80, .crashes = 2);
	CANARY_CHECK(s->state == CANARY_STATE_DEMOTED &&
		     s->total_demotions == 1 && dormant_seen == 1 &&
		     logged("demoted (reason: crash_threshold;"));

	/* Clean edges at the threshold promote, one fewer does not. */
	CLOSE(.invocations = 500, .clean = 50, .crashes = 1);
	CANARY_CHECK(s->state == CANARY_STATE_PROMOTED &&
		     s->total_promotions == 1 && promotions_pushed == 1 &&
		     dormant_seen == 0 && logged("canary: op promoted"));
	CLOSE(.invocations = 500, .clean = 49);
	CANARY_CHECK(s->state == CANARY_STATE_DEMOTED &&
		     logged("demoted (reason: zero_edges; edges=49 "
			    "noisy_edges_seen=0 crashes=0 in 500 iters;"));

	/* An op the outer bracket cannot wrap has no clean edges to judge:
	 * it is retired without a demotion. */
	CLOSE(.invocations = 500, .no_outer_bracket = true);
	CANARY_CHECK(s->state == CANARY_STATE_CONFIG_BLOCKED &&
		     s->blocked_reason ==
			CANARY_BLOCKED_REASON_NO_OUTER_BRACKET &&
		     s->total_demotions == 0 && dormant_seen == 1 &&
		     logged("canary-ineligible"));
}

/* ---------- The PC-trial retry ---------------------------------------- */

static void check_pc_trial_retry(void)
{
	struct canary_op_state *s = &canary_ops[OP];

	/* Every eligible bracket refused in CMP mode, the sampled-out ones
	 * aside: the window opens again, and the slot children respawn to
	 * redraw their kcov mode. */
	CLOSE(.invocations = 500, .kcov_base = BASE,
	      .attempts = 10, .skipped_cmp = 6, .skipped_sample = 4);
	CANARY_CHECK(s->state == CANARY_STATE_CANARYING &&
		     s->consecutive_no_pc_bracket == 1 &&
		     s->total_demotions == 0 && slot_kills == 1 &&
		     canary_pending_op == OP &&
		     logged("pre-demote PC-trial retry 1/3: "
			    "6 eligible attempts"));

	/* Out of retries, the window is demoted and the streak clears. */
	CLOSE(.invocations = 500, .kcov_base = BASE,
	      .attempts = 10, .skipped_cmp = 10, .retries = 3);
	CANARY_CHECK(s->state == CANARY_STATE_DEMOTED &&
		     s->consecutive_no_pc_bracket == 0 && slot_kills == 0 &&
		     logged("demoted (reason: zero_edges;"));

	/* A nested refusal is a caller's bug, which no redraw fixes: it is
	 * reported and the window demoted. */
	CLOSE(.invocations = 500, .kcov_base = BASE,
	      .attempts = 10, .skipped_cmp = 5, .skipped_nested = 5);
	CANARY_CHECK(s->state == CANARY_STATE_DEMOTED && slot_kills == 0 &&
		     logged("nested-rejection observed: "
			    "skipped_nested_delta=5 attempts_delta=10"));

	/* Brackets that opened, or attempts all sampled out, leave nothing
	 * a redraw could change. */
	CLOSE(.invocations = 500, .kcov_base = BASE, .attempts = 10);
	CANARY_CHECK(s->state == CANARY_STATE_DEMOTED && slot_kills == 0);
	CLOSE(.invocations = 500, .kcov_base = BASE,
	      .attempts = 4, .skipped_sample = 4);
	CANARY_CHECK(s->state == CANARY_STATE_DEMOTED && slot_kills == 0);
}

/* A dry window that still saw noisy edges is demoted under the bracket
 * refusal that hid its clean ones, inactive before CMP mode before
 * nested, when the refusals took every attempt the sampler let through.
 * One with no noisy edges really was dry, and so was one whose
 * brackets opened, or whose refusals came before it opened. */
static void check_demote_reasons(void)
{
	CLOSE(.invocations = 500, .noisy = 7, .attempts = 7,
	      .skipped_sample = 4, .skipped_inactive = 1, .skipped_cmp = 1,
	      .skipped_nested = 1);
	CANARY_CHECK(logged("demoted (reason: kcov_bracket_inactive;"));
	CLOSE(.invocations = 500, .noisy = 7, .attempts = 2,
	      .skipped_cmp = 1, .skipped_nested = 1);
	CANARY_CHECK(logged("demoted (reason: kcov_mode_cmp;"));
	CLOSE(.invocations = 500, .noisy = 7, .attempts = 1,
	      .skipped_nested = 1);
	CANARY_CHECK(logged("demoted (reason: kcov_bracket_nested;"));
	CLOSE(.invocations = 500, .noisy = 7);
	CANARY_CHECK(logged("demoted (reason: zero_edges;"));
	CLOSE(.invocations = 500, .attempts = 2, .skipped_cmp = 1,
	      .skipped_nested = 1);
	CANARY_CHECK(logged("demoted (reason: zero_edges;"));
	CLOSE(.invocations = 500, .noisy = 7, .attempts = 10,
	      .skipped_cmp = 3, .skipped_nested = 1);
	CANARY_CHECK(logged("demoted (reason: zero_edges;"));
	CLOSE(.invocations = 500, .noisy = 7, .kcov_base = BASE,
	      .attempts = 10);
	CANARY_CHECK(logged("demoted (reason: zero_edges;"));

	/* The open snapshots the inactive arm with the rest, so the
	 * refusals a window opens on are not taken for its own. */
	stage_window(&(struct window){ .invocations = 0 });
	kcov_shm->childop_kcov.childop_kcov_op_skipped_inactive[OP] = BASE;
	enter_canarying(OP);
	shm->stats.childop.invocations[OP] += 500;
	shm->stats.childop.edges_discovered[OP] += 7;
	kcov_shm->childop_kcov.childop_kcov_op_attempts[OP] += 10;
	fake_output_log[0] = '\0';
	close_window_and_decide(OP);
	CANARY_CHECK(logged("demoted (reason: zero_edges;"));
}

/* ---------- The shadow tally ------------------------------------------ */

static void check_shadow(void)
{
	struct childop_stats *c = &shm->stats.childop;

	CLOSE(.invocations = 500, .setup_ok = 450, .clean = 20, .noisy = 7,
	      .wedges = 1, .wall_ns = 7777, .crashes = 1);
	CANARY_CHECK(logged("canary_shadow: op window-close clean_edges=20 "
			    "noisy_edges_seen=7 wall_ns=7777 wedges=1 "
			    "setup_ok=450 setup_failures=50 crashes=1 "
			    "recommended_state=CANARY_CLEAN\n") &&
		     c->would_promote[OP] == 0 && c->would_demote[OP] == 0);

	CLOSE(.clean = 50);
	CANARY_CHECK(logged("recommended_state=PROMOTED_CLEAN") &&
		     c->would_promote[OP] == 1 && c->would_demote[OP] == 0);
	CLOSE(.crashes = 2);
	CANARY_CHECK(logged("recommended_state=THROTTLED") &&
		     c->would_promote[OP] == 0 && c->would_demote[OP] == 1);
	CLOSE(.crashes = 2, .prior_demotions = 1);
	CANARY_CHECK(logged("recommended_state=QUARANTINED") &&
		     c->would_demote[OP] == 1);
	CLOSE(.wedges = 1);
	CANARY_CHECK(logged("recommended_state=THROTTLED") &&
		     c->would_demote[OP] == 1);
	CLOSE(.no_outer_bracket = true);
	CANARY_CHECK(logged("recommended_state=NO_OUTER_BRACKET") &&
		     c->would_demote[OP] == 1);

	/* Noisy edges alone would promote, though the live verdict demotes;
	 * with every eligible bracket of the window refused they say
	 * nothing either way.  A bracket that opened, or a refusal from
	 * before the window, leaves them promoting. */
	CLOSE(.noisy = 7);
	CANARY_CHECK(logged("recommended_state=PROMOTED_INTERFERENCE") &&
		     c->would_promote[OP] == 1 &&
		     canary_ops[OP].state == CANARY_STATE_DEMOTED);
	CLOSE(.noisy = 7, .attempts = 2, .skipped_cmp = 1,
	      .skipped_nested = 1);
	CANARY_CHECK(logged("recommended_state=UNATTRIBUTED_EDGES") &&
		     c->would_promote[OP] == 0 && c->would_demote[OP] == 0);
	CLOSE(.noisy = 7, .attempts = 10, .skipped_cmp = 9);
	CANARY_CHECK(logged("recommended_state=PROMOTED_INTERFERENCE") &&
		     c->would_promote[OP] == 1);
	CLOSE(.noisy = 7, .kcov_base = BASE, .attempts = 10);
	CANARY_CHECK(logged("recommended_state=PROMOTED_INTERFERENCE") &&
		     c->would_promote[OP] == 1);
}

/* ---------- The counter judge ----------------------------------------- */

static void check_counter_judge(void)
{
	struct canary_op_state *s = &canary_ops[OP];
	struct childop_stats *c = &shm->stats.childop;

	/* One perfect customer of six, the rest host-refused, under
	 * 10000 invocations of instant refusals: about 43 setups in
	 * 256 judged runs promotes, bracketless and not retired as
	 * ineligible, with no shadow tally for a signal it never
	 * claimed.  An invocation fraction could never pass this. */
	CLOSE(.invocations = 10000, .judged = 256, .setup_ok = 43,
	      .data_path = 43, .crashes = 1, .no_outer_bracket = true,
	      .counter_judged = true);
	CANARY_CHECK(s->state == CANARY_STATE_PROMOTED &&
		     dormant_seen == 0 && c->would_promote[OP] == 0 &&
		     c->would_demote[OP] == 0 &&
		     logged("promoted (window data_path=43 setup_ok=43 "
			    "bad_exits=0 crashes=1 in 256 judged runs;"));

	/* The absolute setup floor, either side. */
	CLOSE(.judged = 256, .setup_ok = 16, .data_path = 16,
	      .counter_judged = true);
	CANARY_CHECK(s->state == CANARY_STATE_PROMOTED);
	CLOSE(.judged = 256, .setup_ok = 15, .data_path = 15,
	      .counter_judged = true);
	CANARY_CHECK(s->state == CANARY_STATE_DEMOTED &&
		     logged("demoted (reason: counter_setup;"));

	/* Two thirds of accepted setups on the data path, either side. */
	CLOSE(.judged = 256, .setup_ok = 48, .data_path = 32,
	      .counter_judged = true);
	CANARY_CHECK(s->state == CANARY_STATE_PROMOTED);
	CLOSE(.judged = 256, .setup_ok = 48, .data_path = 31,
	      .counter_judged = true);
	CANARY_CHECK(s->state == CANARY_STATE_DEMOTED &&
		     logged("demoted (reason: counter_yield;"));

	/* One bad exit in sixteen judged runs, either side.  The bad
	 * runs are pre-ready, in neither setup nor data: a ceiling
	 * over setup alone would demote the first window too. */
	CLOSE(.judged = 256, .setup_ok = 43, .data_path = 43,
	      .bad_exits = 16, .counter_judged = true);
	CANARY_CHECK(s->state == CANARY_STATE_PROMOTED);
	CLOSE(.judged = 256, .setup_ok = 43, .data_path = 43,
	      .bad_exits = 17, .counter_judged = true);
	CANARY_CHECK(s->state == CANARY_STATE_DEMOTED &&
		     logged("demoted (reason: bad_exits;"));

	/* Five good customers and one whose prologue always fails:
	 * the broken one accepted setup and the data ratio passes, so
	 * only counting prologue failure as bad catches it.  Three
	 * accepted with one broken, the rest refused, likewise. */
	CLOSE(.judged = 256, .setup_ok = 256, .data_path = 213,
	      .bad_exits = 43, .counter_judged = true);
	CANARY_CHECK(s->state == CANARY_STATE_DEMOTED &&
		     logged("demoted (reason: bad_exits;"));
	CLOSE(.judged = 256, .setup_ok = 129, .data_path = 86,
	      .bad_exits = 43, .counter_judged = true);
	CANARY_CHECK(s->state == CANARY_STATE_DEMOTED &&
		     logged("demoted (reason: bad_exits;"));

	/* The child's own crashes outrank a good window, and edges say
	 * nothing either way. */
	CLOSE(.judged = 256, .setup_ok = 256, .data_path = 256,
	      .crashes = 2, .counter_judged = true);
	CANARY_CHECK(s->state == CANARY_STATE_DEMOTED &&
		     logged("demoted (reason: crash_threshold;"));
	CLOSE(.judged = 256, .setup_ok = 256, .data_path = 10,
	      .clean = 1000, .counter_judged = true);
	CANARY_CHECK(s->state == CANARY_STATE_DEMOTED &&
		     logged("demoted (reason: counter_yield;"));
	CLOSE(.judged = 256, .setup_ok = 256, .data_path = 256,
	      .clean = 0, .counter_judged = true);
	CANARY_CHECK(s->state == CANARY_STATE_PROMOTED);
}

static void check_counter_window_length(void)
{
	unsigned int saved = canary_window_iters;

	canary_window_iters = 10000;
	kcov_shm->plateau.plateau_active = true;
	fake_judge = CHILDOP_JUDGE_COUNTERS;
	CANARY_CHECK(window_iters_for_op(OP) == 256);
	fake_judge = CHILDOP_JUDGE_EDGES;
	CANARY_CHECK(window_iters_for_op(OP) == 5000);
	canary_window_iters = 1000000;
	kcov_shm->plateau.plateau_active = false;
	fake_judge = CHILDOP_JUDGE_COUNTERS;
	CANARY_CHECK(window_iters_for_op(OP) == 256);
	fake_judge = CHILDOP_JUDGE_EDGES;
	CANARY_CHECK(window_iters_for_op(OP) == 1000000);
	canary_window_iters = saved;
}

/* Entering a counter window leaves the dormant gate alone, so only
 * the dedicated slots run it; an edge op still flips it. */
static void check_counter_entry(void)
{
	struct canary_op_state *s = &canary_ops[OP];
	cpu_set_t one_cpu;

	/* One CPU can never prove overlap: the first counter window
	 * says so, a retry does not repeat it. */
	CPU_ZERO(&one_cpu);
	CPU_SET(3, &one_cpu);
	fake_sched_affinity(&one_cpu);

	memset(s, 0, sizeof(*s));
	s->op = OP;
	s->name = "op";
	fake_judge = CHILDOP_JUDGE_COUNTERS;
	dormant_seen = -1;
	slot_kills = 0;
	fake_output_log[0] = '\0';
	enter_canarying(OP);
	CANARY_CHECK(s->state == CANARY_STATE_CANARYING &&
		     dormant_seen == -1 && slot_kills == 1 &&
		     logged("cannot prove overlap: parent affinity has "
			    "1 CPU(s)") &&
		     logged("entering window 1/256 judged runs"));

	memset(s, 0, sizeof(*s));
	s->op = OP;
	s->name = "op";
	fake_output_log[0] = '\0';
	enter_canarying(OP);
	CANARY_CHECK(!logged("cannot prove overlap"));
	fake_sched_affinity(NULL);

	memset(s, 0, sizeof(*s));
	s->op = OP;
	s->name = "op";
	fake_judge = CHILDOP_JUDGE_EDGES;
	dormant_seen = -1;
	enter_canarying(OP);
	CANARY_CHECK(dormant_seen == 0);
}

/* The tick wiring the close cases cannot reach: when a counter
 * window closes, and which demote a zero-setup one takes.  Every
 * other op is blocked, so the picker parks instead of staging a
 * nameless op. */
static void stage_tick(const struct window *w)
{
	unsigned int i;

	stage_window(w);
	for (i = 0; i < NR_CHILD_OP_TYPES; i++) {
		if (i != OP)
			canary_ops[i].state = CANARY_STATE_CONFIG_BLOCKED;
	}
	canary_active_op_cell = OP;
	canary_active_op_set = true;
	canary_slots_parked = false;
	canary_op_setup_broken[OP] = false;
}

static void check_counter_tick(void)
{
	static struct canary_op_state saved_ops[NR_CHILD_OP_TYPES];
	struct canary_op_state *s = &canary_ops[OP];
	unsigned int saved_window = canary_window_iters;

	memcpy(saved_ops, canary_ops, sizeof(saved_ops));
	canary_window_iters = 10000;
	canary_queue_live = true;
	canary_slots_parked = false;
	canary_priority_cursor = 0;
	canary_priority_list_count = 0;
	canary_last_plateau = false;

#define TICK_STAGE(...) stage_tick(&(struct window){ __VA_ARGS__ })
	/* Instant refusals are not a clock: 10000 invocations with no
	 * judged run neither close the window nor trip the edge
	 * setup-broken bail, and the progress line names judged runs
	 * and data, not edges. */
	TICK_STAGE(.invocations = 10000, .counter_judged = true);
	canary_queue_tick();
	CANARY_CHECK(s->state == CANARY_STATE_CANARYING &&
		     logged("in window 0/256 judged runs "
			    "(data_path=0 crashes=0)"));

	TICK_STAGE(.invocations = 10000, .judged = 255, .setup_ok = 43,
		   .data_path = 43, .counter_judged = true);
	canary_queue_tick();
	CANARY_CHECK(s->state == CANARY_STATE_CANARYING &&
		     logged("in window 255/256 judged runs "
			    "(data_path=43 crashes=0)"));
	shm->stats.childop.judged_runs[OP] = BASE + 256;
	canary_queue_tick();
	CANARY_CHECK(s->state == CANARY_STATE_PROMOTED &&
		     canary_slots_parked);

	/* No setup at all in 256 judged runs: a plain demote, never
	 * the setup-broken latch a host refusal would otherwise earn. */
	TICK_STAGE(.invocations = 10000, .judged = 256,
		   .counter_judged = true);
	canary_queue_tick();
	CANARY_CHECK(s->state == CANARY_STATE_DEMOTED &&
		     !canary_op_setup_broken[OP] &&
		     logged("demoted (reason: counter_setup;"));

	/* The wall bound.  Returns with no judged runs were refused,
	 * not wedged; no return at all is the wedge, latch included.
	 * Less than half a window is stalled however perfect, half is
	 * judged on what ran -- one customer of six included. */
	TICK_STAGE(.invocations = 10000, .counter_judged = true);
	s->last_canary_window_start = monotonic_seconds() - 601;
	canary_queue_tick();
	CANARY_CHECK(s->state == CANARY_STATE_DEMOTED &&
		     !canary_op_setup_broken[OP] &&
		     logged("demoted (reason: counter_stalled;"));

	TICK_STAGE(.counter_judged = true);
	s->last_canary_window_start = monotonic_seconds() - 601;
	canary_queue_tick();
	CANARY_CHECK(s->state == CANARY_STATE_DEMOTED &&
		     canary_op_setup_broken[OP] &&
		     logged("WEDGED: no op_fn return"));

	TICK_STAGE(.invocations = 10000, .judged = 127, .setup_ok = 127,
		   .data_path = 127, .counter_judged = true);
	s->last_canary_window_start = monotonic_seconds() - 601;
	canary_queue_tick();
	CANARY_CHECK(s->state == CANARY_STATE_DEMOTED &&
		     logged("demoted (reason: counter_stalled;"));

	TICK_STAGE(.invocations = 10000, .judged = 128, .setup_ok = 21,
		   .data_path = 21, .counter_judged = true);
	s->last_canary_window_start = monotonic_seconds() - 601;
	canary_queue_tick();
	CANARY_CHECK(s->state == CANARY_STATE_PROMOTED);

	/* An edge window still bails at 500, not its budget. */
	TICK_STAGE(.invocations = 499);
	canary_queue_tick();
	CANARY_CHECK(s->state == CANARY_STATE_CANARYING);
	shm->stats.childop.invocations[OP] = BASE + 500;
	canary_queue_tick();
	CANARY_CHECK(s->state == CANARY_STATE_DEMOTED &&
		     canary_op_setup_broken[OP]);

#undef TICK_STAGE
	memcpy(canary_ops, saved_ops, sizeof(saved_ops));
	canary_window_iters = saved_window;
	canary_queue_live = false;
	canary_active_op_set = false;
}

/* An edge window opened as the queue opens one, on the fake clock
 * started here, with no counter moved yet. */
static void open_edge_window(void)
{
	fake_clock_start();
	stage_tick(&(struct window){ .invocations = 0 });
	enter_canarying(OP);
	fake_output_log[0] = '\0';
}

/* What closes an edge window short of its budget: op_fn returns that
 * stop for the wedge bound, from the window's open or its last return,
 * and children the op crashed, which end before op_fn returns at all. */
static void check_edge_stall_tick(void)
{
	static struct canary_op_state saved_ops[NR_CHILD_OP_TYPES];
	struct canary_op_state *s = &canary_ops[OP];
	unsigned int saved_window = canary_window_iters;
	unsigned int i;

	memcpy(saved_ops, canary_ops, sizeof(saved_ops));
	fake_parent_reset();
	canary_window_iters = 10000;
	canary_queue_live = true;
	canary_priority_cursor = 0;
	canary_priority_list_count = 0;
	canary_last_plateau = false;

	/* One return and then every child killed inside op_fn: 600 s on
	 * from that return the window is wedged, latch included, and
	 * the log counts the return it did see. */
	open_edge_window();
	shm->stats.childop.invocations[OP] = BASE + 1;
	sleep(10);
	canary_queue_tick();
	sleep(599);
	canary_queue_tick();
	CANARY_CHECK(s->state == CANARY_STATE_CANARYING);
	sleep(1);
	canary_queue_tick();
	CANARY_CHECK(s->state == CANARY_STATE_DEMOTED &&
		     canary_op_setup_broken[OP] && canary_slots_parked &&
		     logged("WEDGED: no op_fn return in the last 600s after 1 "
			    "earlier in the window"));

	/* Returns that keep coming hold the window open past the bound. */
	open_edge_window();
	for (i = 1; i <= 4; i++) {
		sleep(300);
		shm->stats.childop.invocations[OP] = BASE + i;
		canary_queue_tick();
	}
	CANARY_CHECK(s->state == CANARY_STATE_CANARYING);

	/* No return at all is wedged from the open, as before. */
	open_edge_window();
	sleep(600);
	canary_queue_tick();
	CANARY_CHECK(s->state == CANARY_STATE_DEMOTED &&
		     canary_op_setup_broken[OP] &&
		     logged("WEDGED: no op_fn return in 600s (every child"));

	/* The second crash closes the window under the crash demote at
	 * the next tick, returns or not; the first does not. */
	open_edge_window();
	s->window_crashes = 1;
	canary_queue_tick();
	CANARY_CHECK(s->state == CANARY_STATE_CANARYING);
	s->window_crashes = 2;
	canary_queue_tick();
	CANARY_CHECK(s->state == CANARY_STATE_DEMOTED &&
		     !canary_op_setup_broken[OP] && canary_slots_parked &&
		     logged("demoted (reason: crash_threshold;"));

	/* A counter window too: it would otherwise wait out its judged
	 * runs or its wall bound. */
	stage_tick(&(struct window){ .invocations = 3, .judged = 3,
				     .crashes = 2, .counter_judged = true });
	canary_queue_tick();
	CANARY_CHECK(s->state == CANARY_STATE_DEMOTED &&
		     logged("demoted (reason: crash_threshold;"));

	fake_parent_reset();
	memcpy(canary_ops, saved_ops, sizeof(saved_ops));
	canary_window_iters = saved_window;
	canary_queue_live = false;
	canary_active_op_set = false;
	fake_judge = CHILDOP_JUDGE_EDGES;
}

void canary_window_self_check(void);
void canary_window_self_check(void)
{
	static struct childop_stats saved_stats;
	struct kcov_shared *saved_kcov = kcov_shm;

	memcpy(&saved_stats, &shm->stats.childop, sizeof(saved_stats));
	kcov_shm = calloc(1, sizeof(*kcov_shm));
	if (kcov_shm == NULL)
		BUG("canary window: cannot allocate kcov_shm");

	check_verdicts();
	check_pc_trial_retry();
	check_demote_reasons();
	check_shadow();
	check_counter_judge();
	check_counter_window_length();
	check_counter_entry();
	check_counter_tick();
	check_edge_stall_tick();

	free(kcov_shm);
	kcov_shm = saved_kcov;
	memcpy(&shm->stats.childop, &saved_stats, sizeof(saved_stats));
	memset(&canary_ops[OP], 0, sizeof(canary_ops[OP]));
	canary_op_setup_broken[OP] = false;
	canary_pending_op = CHILD_OP_SYSCALL;
	canary_pending_op_set = false;
	canary_slots_parked = false;
	fake_outer_bracket = true;
	fake_judge = CHILDOP_JUDGE_EDGES;
}
