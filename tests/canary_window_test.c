/*
 * The canary queue's window close (child/child-canary-state.c): the
 * verdict close_window_and_decide() reaches from a window's deltas --
 * demote on crashes, promote on clean edges, retire an op the outer
 * bracket cannot wrap, re-canary a window whose every eligible bracket
 * a CMP-mode child refused, else demote under the refusal that explains
 * the dry window -- and the shadow tally it keeps alongside.
 */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "child.h"
#include "child/child-canary-internal.h"
#include "debug.h"		/* BUG */
#include "fake_parent.h"	/* fake_output_log */
#include "kcov.h"		/* kcov_shm */
#include "shm.h"

/* ---------- What the state machine reaches outside its own TUs -------- */

/* child/child-altop-table.c's answer for the op under test. */
static bool fake_outer_bracket = true;
static unsigned int slot_kills;
static unsigned int promotions_pushed;
/* The last flag dormant_op_set() was given, -1 for none. */
static int dormant_seen;

bool op_uses_outer_bracket(enum child_op_type op)
{
	(void)op;
	return fake_outer_bracket;
}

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
 * per-op bracket counters stood at the open; the refusal that names a
 * demote reads their lifetime totals, so a case that needs none keeps
 * kcov_base at 0. */
struct window {
	unsigned long invocations, setup_ok, clean, noisy, wedges, wall_ns;
	unsigned int crashes, prior_demotions, retries;
	unsigned long kcov_base;
	unsigned long attempts, skipped_cmp, skipped_nested, skipped_sample;
	unsigned long skipped_inactive;
	bool no_outer_bracket;
};

static void close_window(const struct window *w)
{
	struct canary_op_state *s = &canary_ops[OP];
	struct childop_stats *c = &shm->stats.childop;
	unsigned long kb = w->kcov_base;

	memset(s, 0, sizeof(*s));
	s->op = OP;
	s->name = "op";
	s->state = CANARY_STATE_CANARYING;
	s->window_crashes = w->crashes;
	s->total_demotions = w->prior_demotions;
	s->consecutive_no_pc_bracket = w->retries;
	s->window_start_invocations = BASE;
	s->window_start_edges = BASE;
	s->window_start_noisy_edges = BASE;
	s->window_start_wedges = BASE;
	s->window_start_setup_accepted = BASE;
	s->window_start_wall_ns = BASE;
	s->window_start_kcov_op_attempts = kb;
	s->window_start_kcov_op_skipped_cmp = kb;
	s->window_start_kcov_op_skipped_nested = kb;
	s->window_start_kcov_op_skipped_sample = kb;

	c->invocations[OP] = BASE + w->invocations;
	c->setup_accepted[OP] = BASE + w->setup_ok;
	c->edges_clean[OP] = BASE + w->clean;
	c->edges_discovered[OP] = BASE + w->clean + BASE + w->noisy;
	c->wedge_count[OP] = BASE + w->wedges;
	c->wall_ns[OP] = BASE + w->wall_ns;
	c->would_promote[OP] = 0;
	c->would_demote[OP] = 0;

	kcov_shm->childop_kcov.childop_kcov_op_attempts[OP] = kb + w->attempts;
	kcov_shm->childop_kcov.childop_kcov_op_skipped_cmp[OP] =
		kb + w->skipped_cmp;
	kcov_shm->childop_kcov.childop_kcov_op_skipped_nested[OP] =
		kb + w->skipped_nested;
	kcov_shm->childop_kcov.childop_kcov_op_skipped_sample[OP] =
		kb + w->skipped_sample;
	kcov_shm->childop_kcov.childop_kcov_op_skipped_inactive[OP] =
		w->skipped_inactive;

	fake_outer_bracket = !w->no_outer_bracket;
	fake_output_log[0] = '\0';
	slot_kills = 0;
	promotions_pushed = 0;
	dormant_seen = -1;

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
 * nested; one with no noisy edges really was dry. */
static void check_demote_reasons(void)
{
	CLOSE(.invocations = 500, .noisy = 7, .skipped_inactive = 1,
	      .skipped_cmp = 1, .skipped_nested = 1);
	CANARY_CHECK(logged("demoted (reason: kcov_bracket_inactive;"));
	CLOSE(.invocations = 500, .noisy = 7, .skipped_cmp = 1,
	      .skipped_nested = 1);
	CANARY_CHECK(logged("demoted (reason: kcov_mode_cmp;"));
	CLOSE(.invocations = 500, .noisy = 7, .skipped_nested = 1);
	CANARY_CHECK(logged("demoted (reason: kcov_bracket_nested;"));
	CLOSE(.invocations = 500, .noisy = 7);
	CANARY_CHECK(logged("demoted (reason: zero_edges;"));
	CLOSE(.invocations = 500, .skipped_cmp = 1);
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
	 * with a bracket refusal on record they say nothing either way. */
	CLOSE(.noisy = 7);
	CANARY_CHECK(logged("recommended_state=PROMOTED_INTERFERENCE") &&
		     c->would_promote[OP] == 1 &&
		     canary_ops[OP].state == CANARY_STATE_DEMOTED);
	CLOSE(.noisy = 7, .skipped_cmp = 1);
	CANARY_CHECK(logged("recommended_state=UNATTRIBUTED_EDGES") &&
		     c->would_promote[OP] == 0 && c->would_demote[OP] == 0);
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

	free(kcov_shm);
	kcov_shm = saved_kcov;
	memcpy(&shm->stats.childop, &saved_stats, sizeof(saved_stats));
	memset(&canary_ops[OP], 0, sizeof(canary_ops[OP]));
	canary_op_setup_broken[OP] = false;
	canary_pending_op = CHILD_OP_SYSCALL;
	canary_pending_op_set = false;
	canary_slots_parked = false;
	fake_outer_bracket = true;
}
