/*
 * Self-check for the data-path cold scorecard of the ranked childop tables
 * (stats/childop/ranked.c).  Its ratio is the invocations whose own KCOV
 * bracket found an edge, scaled up by the one-in-N bracket sample, over
 * those that reached the data path, as a permille: the edges of an op's
 * siblings, which move calls_with_edges[], do not make it read warm, and a
 * ratio past 1000, as an invocation that found its edge before the data
 * path gives, is clamped to it.  With the bracket mode off nothing is
 * bracketed, so no op has a numerator and every one would read cold: the
 * table is not printed.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "child-api.h"		/* enum child_op_type */
#include "debug.h"		/* BUG */
#include "kcov-api.h"		/* childop_kcov_sample_n */
#include "shm.h"
#include "stats-internal.h"	/* dump_stats_childop_ranked_tables */

#include "fake_parent.h"	/* fake_output_log */

#define COLD_GROUP	"childop_data_path_cold_permille"

/* The values of the cold rows of what the tables printed, in order. */
static unsigned int cold_rows(unsigned long *vals, unsigned int max)
{
	const char *p = fake_output_log;
	unsigned int n = 0;

	while ((p = strstr(p, COLD_GROUP)) != NULL && n < max) {
		const char *eol = strchr(p, '\n');
		const char *sp = eol;

		while (sp > p && sp[-1] != ' ')
			sp--;
		vals[n++] = strtoul(sp, NULL, 10);
		p = eol;
	}
	return n;
}

/* Render the tables with one bracket in @sample_n and expect the two cold
 * rows, lowest first. */
static void check_cold_rows(unsigned int sample_n, unsigned long want0,
			    unsigned long want1)
{
	unsigned long vals[4];
	unsigned int n;

	childop_kcov_sample_n = sample_n;
	fake_output_log[0] = '\0';
	dump_stats_childop_ranked_tables();
	n = cold_rows(vals, 4);
	if (n != 2 || vals[0] != want0 || vals[1] != want1) {
		fprintf(stderr, "\n    one bracket in %u: cold rows (%u):",
			sample_n, n);
		for (unsigned int i = 0; i < n && i < 4; i++)
			fprintf(stderr, " %lu", vals[i]);
		fprintf(stderr, ", want %lu %lu\n", want0, want1);
		BUG("childop ranked: the cold ratio is not the own-bracket calls, scaled by the sample, over the data path, clamped");
	}
}

void childop_ranked_self_check(void);
void childop_ranked_self_check(void)
{
	struct childop_stats *c = &shm->stats.childop;
	const enum child_op_type warm = CHILD_OP_PROCFS_WRITER;
	const enum child_op_type early = CHILD_OP_XATTR_THRASH;
	const unsigned int saved = childop_kcov_sample_n;
	const enum childop_kcov_attribution_mode saved_mode =
		childop_kcov_attr_mode;

	/* Ten invocations of the first op reached the data path and one of
	 * its brackets found an edge, while the fleet found edges in fifty
	 * of its windows.  The second found an edge in three brackets and
	 * reached the data path five times. */
	c->data_path[warm] = 10;
	c->clean_edge_calls[warm] = 1;
	c->calls_with_edges[warm] = 50;
	c->data_path[early] = 5;
	c->clean_edge_calls[early] = 3;
	c->calls_with_edges[early] = 5;

	childop_kcov_attr_mode = CHILDOP_KCOV_ATTR_DUAL;

	/* Every invocation bracketed: the counts are the ratio, 100 and
	 * 600 permille. */
	check_cold_rows(1, 100, 600);

	/* One in four bracketed, as by default: the brackets stand for four
	 * times as many invocations, 400 permille, and 2400, clamped. */
	check_cold_rows(4, 400, 1000);

	/* With the bracket mode off no invocation is bracketed and the
	 * numerators stay at zero, which the table would read as every op
	 * cold, so it prints nothing. */
	childop_kcov_attr_mode = CHILDOP_KCOV_ATTR_OFF;
	memset(c->clean_edge_calls, 0, sizeof(c->clean_edge_calls));
	fake_output_log[0] = '\0';
	dump_stats_childop_ranked_tables();
	if (strstr(fake_output_log, COLD_GROUP) != NULL)
		BUG("childop ranked: the cold table printed with the bracket mode off");

	childop_kcov_attr_mode = saved_mode;
	childop_kcov_sample_n = saved;
	memset(c->data_path, 0, sizeof(c->data_path));
	memset(c->clean_edge_calls, 0, sizeof(c->clean_edge_calls));
	memset(c->calls_with_edges, 0, sizeof(c->calls_with_edges));
	fake_output_log[0] = '\0';
}
