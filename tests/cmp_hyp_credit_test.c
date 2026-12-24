/*
 * Self-check for the typed-hypothesis credit the consume stash feeds: a
 * pull the live inject arm produced is credited to the hypothesis it was
 * derived from, however many others its value fits, and a raw pull or a
 * slot that no longer holds that hypothesis credits none.  A credit is
 * recorded where its outcome belongs, rescores the hypothesis and moves
 * it through its states.
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "child.h"
#include "cmp_hints.h"
#include "cmp_hints-internal.h"
#include "debug.h"		/* BUG */
#include "fake_parent.h"
#include "kcov.h"
#include "utils-macros.h"	/* ARRAY_SIZE */

extern struct childdata *fake_this_child;	/* fake_shm.c */

#define CREDIT_NR	9U
#define CREDIT_IP	0x4242UL
#define CREDIT_VALUE	0x40UL

static const struct cmp_hyp_ref from_exact = { 0, CMP_HYP_EXACT };
/* Slot 1 holds the ENUM_FAMILY, slot 2 is past the published pool. */
static const struct cmp_hyp_ref stale_kind = { 1, CMP_HYP_EXACT };
static const struct cmp_hyp_ref unpublished = { 2, CMP_HYP_EXACT };

static struct cmp_hypothesis *add_hyp(enum cmp_hypothesis_kind kind,
				      uint64_t lo, uint64_t hi)
{
	struct cmp_hyp_pool *pool = &cmp_hints_shm->hyp_pools[CREDIT_NR][0];
	struct cmp_hypothesis *h = &pool->entries[pool->count++];

	h->kind = kind;
	h->cmp_ip = CREDIT_IP;
	h->width = 4;
	h->exemplar = lo;
	h->lo = lo;
	h->hi = hi;
	return h;
}

static void stash(unsigned long value, const struct cmp_hyp_ref *hyp)
{
	cmp_hints_stash_consumed(CREDIT_NR, false, CMP_HINT_POOL_PER_SYSCALL,
				 CMP_HINT_CALLSITE_ARG_OP, CREDIT_IP, value, 4,
				 CMP_HINT_EXACT, false, 0, hyp, false);
}

#define SCORE_NR	17U
#define SCORE_IP	0x5150UL

static struct cmp_hint_consumed_entry score_from;

/* A hypothesis no credit has reached, alone in SCORE_NR's compat pool,
 * and the stash entry a live inject derived from it leaves. */
static struct cmp_hypothesis *fresh_hyp(enum cmp_hypothesis_kind kind)
{
	struct cmp_hyp_pool *pool = &cmp_hints_shm->hyp_pools[SCORE_NR][1];
	struct cmp_hypothesis *h = &pool->entries[0];

	memset(h, 0, sizeof(*h));
	h->kind = kind;
	h->cmp_ip = SCORE_IP;
	h->width = 4;
	pool->count = 1;

	memset(&score_from, 0, sizeof(score_from));
	score_from.cmp_ip = SCORE_IP;
	score_from.nr = SCORE_NR;
	score_from.do32 = 1;
	score_from.size = 4;
	score_from.hyp.kind = kind;
	return h;
}

static void credit(enum cmp_hyp_outcome outcome, unsigned int times)
{
	while (times-- > 0)
		cmp_hyp_credit_outcome(&score_from, outcome);
}

/*
 * Each outcome bumps its own counter on the hypothesis and its flat
 * rollup; five of them also bump the syscall's partition, at the
 * syscall and ABI the pull was for, and all but DISABLED the kind's.
 * Nothing else among those moves.
 */
static void check_outcome_records(void)
{
	const enum cmp_hypothesis_kind kind = CMP_HYP_BITMASK;
	struct kcov_shared *k = kcov_shm;
	unsigned long *flat[CMP_HYP_OUTCOME_NR] = {
		[CMP_HYP_OUTCOME_PC_WIN] = &k->hyp_flat.cmp_hyp_pc_wins,
		[CMP_HYP_OUTCOME_TRANSITION_WIN] = &k->hyp_flat.cmp_hyp_transition_wins,
		[CMP_HYP_OUTCOME_CMP_NOVELTY] = &k->hyp_flat.cmp_hyp_cmp_novelty_wins,
		[CMP_HYP_OUTCOME_CORPUS_SAVE] = &k->hyp_flat.cmp_hyp_corpus_save,
		[CMP_HYP_OUTCOME_MISS] = &k->hyp_flat.cmp_hyp_misses,
		[CMP_HYP_OUTCOME_DISABLED] = &k->hyp_flat.cmp_hyp_disabled_skips,
		[CMP_HYP_OUTCOME_DESTRUCTIVE_SKIP] = &k->hyp_flat.cmp_hyp_destructive,
		[CMP_HYP_OUTCOME_CONTEXT_SKIP] = &k->hyp_flat.cmp_hyp_context_skip,
	};
	unsigned long *per_nr[CMP_HYP_OUTCOME_NR] = {
		[CMP_HYP_OUTCOME_TRANSITION_WIN] =
			&k->cmp_hint_ps.per_syscall_cmp_hint_transition_wins[SCORE_NR][1],
		[CMP_HYP_OUTCOME_MISS] =
			&k->cmp_hint_ps.per_syscall_cmp_hint_misses[SCORE_NR][1],
		[CMP_HYP_OUTCOME_CORPUS_SAVE] =
			&k->cmp_hint_ps.per_syscall_cmp_hint_corpus_saves[SCORE_NR][1],
		[CMP_HYP_OUTCOME_DESTRUCTIVE_SKIP] =
			&k->cmp_hint_ps.per_syscall_cmp_hint_destructive_skips[SCORE_NR][1],
		[CMP_HYP_OUTCOME_CMP_NOVELTY] =
			&k->cmp_hint_ps.per_syscall_cmp_hint_cmp_novelty_wins[SCORE_NR][1],
	};
	unsigned long *per_kind[CMP_HYP_OUTCOME_NR] = {
		[CMP_HYP_OUTCOME_PC_WIN] = &k->cmp_hyp_results.cmp_hyp_pc_wins_by_kind[kind],
		[CMP_HYP_OUTCOME_TRANSITION_WIN] =
			&k->cmp_hyp_results.cmp_hyp_transition_wins_by_kind[kind],
		[CMP_HYP_OUTCOME_MISS] = &k->cmp_hyp_results.cmp_hyp_misses_by_kind[kind],
		[CMP_HYP_OUTCOME_CORPUS_SAVE] =
			&k->cmp_hyp_results.cmp_hyp_corpus_save_by_kind[kind],
		[CMP_HYP_OUTCOME_DESTRUCTIVE_SKIP] =
			&k->cmp_hyp_results.cmp_hyp_destructive_by_kind[kind],
		[CMP_HYP_OUTCOME_CONTEXT_SKIP] =
			&k->cmp_hyp_results.cmp_hyp_context_skip_by_kind[kind],
		[CMP_HYP_OUTCOME_CMP_NOVELTY] =
			&k->cmp_hyp_results.cmp_hyp_cmp_novelty_wins_by_kind[kind],
	};
	unsigned long *const *tables[] = { flat, per_nr, per_kind };
	static const char *const table_names[] = { "flat", "per-syscall", "per-kind" };
	unsigned long was[3][CMP_HYP_OUTCOME_NR];
	unsigned int o, t, j;

	for (o = 0; o < CMP_HYP_OUTCOME_NR; o++) {
		struct cmp_hypothesis *h = fresh_hyp(kind);
		uint64_t got[CMP_HYP_OUTCOME_NR];

		for (t = 0; t < 3; t++)
			for (j = 0; j < CMP_HYP_OUTCOME_NR; j++)
				was[t][j] = tables[t][j] != NULL ? *tables[t][j] : 0;
		credit(o, 1);

		got[CMP_HYP_OUTCOME_PC_WIN] = h->pc_wins;
		got[CMP_HYP_OUTCOME_TRANSITION_WIN] = h->transition_wins;
		got[CMP_HYP_OUTCOME_CMP_NOVELTY] = h->cmp_novelty_wins;
		got[CMP_HYP_OUTCOME_CORPUS_SAVE] = h->corpus_save_wins;
		got[CMP_HYP_OUTCOME_MISS] = h->misses;
		got[CMP_HYP_OUTCOME_DISABLED] = h->disabled_skips;
		got[CMP_HYP_OUTCOME_DESTRUCTIVE_SKIP] = h->destructive_skips;
		got[CMP_HYP_OUTCOME_CONTEXT_SKIP] = h->context_skips;
		for (j = 0; j < CMP_HYP_OUTCOME_NR; j++) {
			if (got[j] != (j == o)) {
				fprintf(stderr, "\n    outcome %u: hypothesis counter %u is %lu",
					o, j, (unsigned long) got[j]);
				BUG("cmp hyp credit: an outcome bumped another counter on the hypothesis");
			}
		}
		for (t = 0; t < 3; t++) {
			for (j = 0; j < CMP_HYP_OUTCOME_NR; j++) {
				if (tables[t][j] == NULL ||
				    *tables[t][j] - was[t][j] == (j == o))
					continue;
				fprintf(stderr, "\n    outcome %u: %s counter of outcome %u stepped %lu",
					o, table_names[t], j, *tables[t][j] - was[t][j]);
				BUG("cmp hyp credit: an outcome was recorded in the wrong place");
			}
		}
	}
}

/*
 * The score bucket a credit leaves, from the hypothesis's wins (PC,
 * transition, corpus save) against its penalties (misses and skips),
 * with CMP novelty on neither side; the census counts it.  The cases sit
 * on the bands' edges.
 */
static void check_score_bands(void)
{
	static const struct {
		uint64_t pc_wins, corpus_save_wins, misses;
		enum cmp_hyp_outcome outcome;
		uint8_t bucket;
	} bands[] = {
		{ 0, 0, 0, CMP_HYP_OUTCOME_CMP_NOVELTY, 0 },
		{ 0, 0, 0, CMP_HYP_OUTCOME_MISS, 1 },
		{ 1, 0, 4, CMP_HYP_OUTCOME_DISABLED, 2 },	/* pen == wins + 4 */
		{ 1, 0, 1, CMP_HYP_OUTCOME_MISS, 3 },
		{ 0, 0, 1, CMP_HYP_OUTCOME_PC_WIN, 4 },
		{ 2, 0, 0, CMP_HYP_OUTCOME_TRANSITION_WIN, 5 },	/* wins - pen == 3 */
		{ 3, 0, 0, CMP_HYP_OUTCOME_TRANSITION_WIN, 6 },	/* 4 */
		{ 0, 14, 0, CMP_HYP_OUTCOME_CORPUS_SAVE, 6 },	/* 15 */
		{ 0, 15, 0, CMP_HYP_OUTCOME_CORPUS_SAVE, 7 },	/* 16 */
	};
	unsigned long *census = kcov_shm->cmp_hyp_results.cmp_hyp_score_bucket_census;
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(bands); i++) {
		struct cmp_hypothesis *h = fresh_hyp(CMP_HYP_EXACT);
		unsigned long was = census[bands[i].bucket];

		h->pc_wins = bands[i].pc_wins;
		h->corpus_save_wins = bands[i].corpus_save_wins;
		h->misses = bands[i].misses;
		credit(bands[i].outcome, 1);
		if (h->score_bucket != bands[i].bucket ||
		    census[bands[i].bucket] - was != 1) {
			fprintf(stderr, "\n    case %u: bucket %u, want %u", i,
				h->score_bucket, bands[i].bucket);
			BUG("cmp hyp credit: a credit left the wrong score bucket");
		}
	}
}

typedef unsigned long state_moves[CMP_HYP_STATE_NR][CMP_HYP_STATE_NR];

/* Hold the state transitions counted since @was to @want, and move
 * @was up to now. */
static void expect_moves(state_moves was, const state_moves want, const char *msg)
{
	unsigned long (*now)[CMP_HYP_STATE_NR] =
		kcov_shm->cmp_hyp_results.cmp_hyp_state_transitions;
	unsigned int from, to;
	bool ok = true;

	for (from = 0; from < CMP_HYP_STATE_NR; from++) {
		for (to = 0; to < CMP_HYP_STATE_NR; to++) {
			if (now[from][to] - was[from][to] == want[from][to])
				continue;
			fprintf(stderr, "\n    state %u -> %u stepped %lu, want %lu",
				from, to, now[from][to] - was[from][to],
				want[from][to]);
			ok = false;
		}
	}
	if (!ok)
		BUG(msg);
	memcpy(was, now, sizeof(state_moves));
}

/*
 * A hypothesis is demoted at its eighth miss with no win, revived by a
 * win, promoted by the next, and then kept however it misses; one with
 * no win at its 64th miss is retired, which no later miss or win undoes.
 * The kind's would-promote and would-demote counts follow every credit.
 */
static void check_state_walk(void)
{
	const enum cmp_hypothesis_kind kind = CMP_HYP_LENGTH;
	unsigned long *promote = &kcov_shm->cmp_hyp_results.cmp_hyp_would_promote_by_kind[kind];
	unsigned long *demote = &kcov_shm->cmp_hyp_results.cmp_hyp_would_demote_by_kind[kind];
	unsigned long promote_was = *promote, demote_was = *demote;
	state_moves was, want;
	struct cmp_hypothesis *h;

	memcpy(was, kcov_shm->cmp_hyp_results.cmp_hyp_state_transitions, sizeof(was));

	h = fresh_hyp(kind);
	credit(CMP_HYP_OUTCOME_MISS, 7);
	if (h->state != CMP_HYP_STATE_OBSERVED)
		BUG("cmp hyp credit: a hypothesis left OBSERVED before its eighth miss");
	credit(CMP_HYP_OUTCOME_MISS, 1);
	if (h->state != CMP_HYP_STATE_DEMOTED)
		BUG("cmp hyp credit: a hypothesis was not demoted at its eighth miss");
	credit(CMP_HYP_OUTCOME_PC_WIN, 1);
	if (h->state != CMP_HYP_STATE_OBSERVED)
		BUG("cmp hyp credit: a win did not revive a demoted hypothesis");
	credit(CMP_HYP_OUTCOME_TRANSITION_WIN, 1);
	if (h->state != CMP_HYP_STATE_PROMOTED)
		BUG("cmp hyp credit: a win did not promote an observed hypothesis");
	credit(CMP_HYP_OUTCOME_MISS, 100);
	if (h->state != CMP_HYP_STATE_PROMOTED)
		BUG("cmp hyp credit: misses moved a hypothesis that has won");
	memset(want, 0, sizeof(want));
	want[CMP_HYP_STATE_OBSERVED][CMP_HYP_STATE_DEMOTED] = 1;
	want[CMP_HYP_STATE_DEMOTED][CMP_HYP_STATE_OBSERVED] = 1;
	want[CMP_HYP_STATE_OBSERVED][CMP_HYP_STATE_PROMOTED] = 1;
	expect_moves(was, want,
		     "cmp hyp credit: the demote, revive and promote moves were miscounted");
	/* Every credit from the first win on would promote, and only the
	 * eighth miss would demote. */
	if (*promote - promote_was != 102 || *demote - demote_was != 1)
		BUG("cmp hyp credit: a would-promote or would-demote count is off");

	promote_was = *promote;
	demote_was = *demote;
	h = fresh_hyp(kind);
	credit(CMP_HYP_OUTCOME_MISS, CMP_HYP_RETIRE_MISS_THRESHOLD - 1);
	if (h->state != CMP_HYP_STATE_DEMOTED)
		BUG("cmp hyp credit: a hypothesis was retired before its 64th miss");
	credit(CMP_HYP_OUTCOME_MISS, 1);
	if (h->state != CMP_HYP_STATE_RETIRED)
		BUG("cmp hyp credit: a hypothesis with no win was not retired at its 64th miss");
	credit(CMP_HYP_OUTCOME_MISS, 1);
	credit(CMP_HYP_OUTCOME_PC_WIN, 1);
	if (h->state != CMP_HYP_STATE_RETIRED)
		BUG("cmp hyp credit: a miss or a win moved a retired hypothesis");
	memset(want, 0, sizeof(want));
	want[CMP_HYP_STATE_OBSERVED][CMP_HYP_STATE_DEMOTED] = 1;
	want[CMP_HYP_STATE_DEMOTED][CMP_HYP_STATE_RETIRED] = 1;
	expect_moves(was, want,
		     "cmp hyp credit: the demote and retire moves were miscounted");
	/* Misses 8 to 65 would demote, and the win after them promote. */
	if (*demote - demote_was != CMP_HYP_RETIRE_MISS_THRESHOLD - 6 ||
	    *promote - promote_was != 1)
		BUG("cmp hyp credit: a retired hypothesis's would-promote or would-demote count is off");
}

/* An outcome past the menu credits nothing, and with no kcov_shm a
 * credit still counts, scores and moves the hypothesis. */
static void check_edges(void)
{
	struct kcov_shared *k = kcov_shm;
	struct cmp_hypothesis *h = fresh_hyp(CMP_HYP_EXACT);
	unsigned long census[8];

	memcpy(census, k->cmp_hyp_results.cmp_hyp_score_bucket_census, sizeof(census));
	h->score_bucket = 3;
	credit(CMP_HYP_OUTCOME_NR, 1);
	if (h->score_bucket != 3 ||
	    memcmp(census, k->cmp_hyp_results.cmp_hyp_score_bucket_census,
		   sizeof(census)) != 0)
		BUG("cmp hyp credit: an outcome past the menu was credited");

	kcov_shm = NULL;
	credit(CMP_HYP_OUTCOME_PC_WIN, 1);
	kcov_shm = k;
	if (h->pc_wins != 1 || h->score_bucket != 5 ||
	    h->state != CMP_HYP_STATE_PROMOTED)
		BUG("cmp hyp credit: a credit with no kcov_shm left the hypothesis unscored");
}

void cmp_hyp_credit_self_check(void);
void cmp_hyp_credit_self_check(void)
{
	struct childdata *child;
	struct cmp_hypothesis *exact, *family, *pending;

	kcov_shm = calloc(1, sizeof(*kcov_shm));
	cmp_hints_shm = calloc(1, sizeof(*cmp_hints_shm));
	child = fake_childdata_calloc();
	if (kcov_shm == NULL || cmp_hints_shm == NULL || child == NULL)
		BUG("cmp hyp credit: calloc failed");
	fake_this_child = child;

	/* An ENUM_FAMILY at the same site spans the EXACT's N+1 probe. */
	exact = add_hyp(CMP_HYP_EXACT, CREDIT_VALUE, CREDIT_VALUE);
	family = add_hyp(CMP_HYP_ENUM_FAMILY, CREDIT_VALUE - 1,
			 CREDIT_VALUE + 1);
	/* An EXACT written but not yet counted, as an append leaves it. */
	pending = add_hyp(CMP_HYP_EXACT, CREDIT_VALUE, CREDIT_VALUE);
	cmp_hints_shm->hyp_pools[CREDIT_NR][0].count--;

	/* A raw pull that happens to carry the EXACT's value. */
	stash(CREDIT_VALUE, NULL);
	if (exact->consumed_count != 0)
		BUG("cmp hyp credit: a raw pull counted as a typed consume");

	stash(CREDIT_VALUE + 1, &from_exact);
	if (exact->consumed_count != 1 || family->consumed_count != 0)
		BUG("cmp hyp credit: a consume missed the hypothesis the pull came from");
	cmp_hyp_credit_outcome(&child->cmp_hints_consumed_stash[1],
			       CMP_HYP_OUTCOME_MISS);
	if (exact->misses != 1 || family->misses != 0)
		BUG("cmp hyp credit: an outcome missed the hypothesis the pull came from");

	stash(CREDIT_VALUE, &stale_kind);
	stash(CREDIT_VALUE, &unpublished);
	if (family->consumed_count != 0 || pending->consumed_count != 0)
		BUG("cmp hyp credit: a slot that no longer matches was credited");
	if (kcov_shm->cmp_hyp_results.cmp_hyp_credit_slot_mismatch != 2)
		BUG("cmp hyp credit: a dropped credit went uncounted");

	check_outcome_records();
	check_score_bands();
	check_state_walk();
	check_edges();

	fake_this_child = NULL;
	free(child);
	free(cmp_hints_shm);
	free(kcov_shm);
	cmp_hints_shm = NULL;
	kcov_shm = NULL;
}
