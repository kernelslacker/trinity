/*
 * Self-check for how the resource type-graph names the two syscalls of a
 * handoff, in the --stats-json type_graph section (stats/json/type_graph.c)
 * and the text dump (objects/type-graph.c).  A biarch build's two tables
 * give one name to a syscall's 32- and 64-bit twins, so a row that named
 * them alone would read the same for both and a consumer keying on the
 * names would merge the ABIs: each row says which ABI and number its
 * producer and its consumer are.  The tables also give one number to two
 * different syscalls, so the handoffs between each of those and itself
 * are two edges, not one.  The handoffs go through the observer.
 */

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "arch.h"		/* ARCH_IS_BIARCH */
#include "child.h"		/* struct childdata */
#include "debug.h"		/* BUG */
#include "object-types.h"	/* OBJ_FD_PIPE */
#include "syscall.h"
#include "tables.h"
#include "type-graph.h"
#include "utils-macros.h"	/* ARRAY_SIZE */

#include "stats/json/internal.h"

#include "fake_parent.h"	/* fake_stdout_capture, fake_output_log */

extern struct childdata *fake_this_child;	/* fake_shm.c */

#define NATIVE_NR	3
#define COMPAT_NR	5

/* One syscall, numbered differently in the two tables as a syscall's twins
 * are, and another that the native table numbers as the compat table does
 * the twin. */
static struct syscallentry native_entry = {
	.name = "twin", .number = NATIVE_NR,
};
static struct syscallentry compat_entry = {
	.name = "twin", .number = COMPAT_NR,
};
static struct syscallentry native_only_entry = {
	.name = "native", .number = COMPAT_NR,
};
static const struct syscalltable native_table[COMPAT_NR + 1] = {
	[NATIVE_NR] = { .entry = &native_entry },
	[COMPAT_NR] = { .entry = &native_only_entry },
};
static const struct syscalltable compat_table[COMPAT_NR + 1] = {
	[COMPAT_NR] = { .entry = &compat_entry },
};

/* A handoff a test makes @times times: the producer's pipe taken by the
 * consumer at arg 1, in a call that succeeded. */
struct handoff {
	unsigned int producer_nr, consumer_nr;
	bool producer_do32, consumer_do32;
	unsigned int times;
};

/* The two handoffs between the twins, as the JSON rows begin: the native
 * one's pipe taken by the compat one, which happens twice, and the other
 * way round, which happens once and ranks below it. */
static const struct handoff twin_handoffs[] = {
	{ NATIVE_NR, COMPAT_NR, false, true, 2 },
	{ COMPAT_NR, NATIVE_NR, true, false, 1 },
};
static const char *const twin_json[] = {
	"{\"producer\":\"twin\",\"consumer\":\"twin\","
	"\"producer_nr\":3,\"producer_arch\":\"64\","
	"\"consumer_nr\":5,\"consumer_arch\":\"32\","
	"\"arg\":1,\"type\":\"FD_PIPE\",\"observations\":2,",
	"{\"producer\":\"twin\",\"consumer\":\"twin\","
	"\"producer_nr\":5,\"producer_arch\":\"32\","
	"\"consumer_nr\":3,\"consumer_arch\":\"64\","
	"\"arg\":1,\"type\":\"FD_PIPE\",\"observations\":1,",
};

/* And as the text lines begin. */
static const char *const twin_text[] = {
	"type_graph_top[0]: twin [arch=64] -> twin [arch=32] "
	"arg=1 type=FD_PIPE obs=2 ",
	"type_graph_top[1]: twin [arch=32] -> twin [arch=64] "
	"arg=1 type=FD_PIPE obs=1 ",
};

/* The handoffs between the two syscalls numbered COMPAT_NR, the native one
 * and the twin, each way and each to itself, made four, three, two and one
 * times: the same numbers, the same object type and the same arg, told
 * apart by their ABIs alone, the producer's or the consumer's or both. */
static const struct handoff same_nr_handoffs[] = {
	{ COMPAT_NR, COMPAT_NR, false, false, 4 },
	{ COMPAT_NR, COMPAT_NR, false, true, 3 },
	{ COMPAT_NR, COMPAT_NR, true, false, 2 },
	{ COMPAT_NR, COMPAT_NR, true, true, 1 },
};
static const char *const same_nr_json[] = {
	"{\"producer\":\"native\",\"consumer\":\"native\","
	"\"producer_nr\":5,\"producer_arch\":\"64\","
	"\"consumer_nr\":5,\"consumer_arch\":\"64\","
	"\"arg\":1,\"type\":\"FD_PIPE\",\"observations\":4,",
	"{\"producer\":\"native\",\"consumer\":\"twin\","
	"\"producer_nr\":5,\"producer_arch\":\"64\","
	"\"consumer_nr\":5,\"consumer_arch\":\"32\","
	"\"arg\":1,\"type\":\"FD_PIPE\",\"observations\":3,",
	"{\"producer\":\"twin\",\"consumer\":\"native\","
	"\"producer_nr\":5,\"producer_arch\":\"32\","
	"\"consumer_nr\":5,\"consumer_arch\":\"64\","
	"\"arg\":1,\"type\":\"FD_PIPE\",\"observations\":2,",
	"{\"producer\":\"twin\",\"consumer\":\"twin\","
	"\"producer_nr\":5,\"producer_arch\":\"32\","
	"\"consumer_nr\":5,\"consumer_arch\":\"32\","
	"\"arg\":1,\"type\":\"FD_PIPE\",\"observations\":1,",
};
static const char *const same_nr_text[] = {
	"type_graph_top[0]: native [arch=64] -> native [arch=64] "
	"arg=1 type=FD_PIPE obs=4 ",
	"type_graph_top[1]: native [arch=64] -> twin [arch=32] "
	"arg=1 type=FD_PIPE obs=3 ",
	"type_graph_top[2]: twin [arch=32] -> native [arch=64] "
	"arg=1 type=FD_PIPE obs=2 ",
	"type_graph_top[3]: twin [arch=32] -> twin [arch=32] "
	"arg=1 type=FD_PIPE obs=1 ",
};

/* @dump holds @nr rows, each beginning @row_head, and they begin as @rows
 * do, in that order. */
static void check_rows(const char *dump, const char *what,
		       const char *const *rows, unsigned int nr,
		       const char *row_head)
{
	const char *at = dump, *p;
	unsigned int i, seen = 0;

	for (i = 0; i < nr && at != NULL; i++) {
		at = strstr(at, rows[i]);
		if (at != NULL)
			at += strlen(rows[i]);
	}
	for (p = strstr(dump, row_head); p != NULL; p = strstr(p + 1, row_head))
		seen++;
	if (at == NULL || seen != nr) {
		fprintf(stderr, "\n    type graph %s printed:\n%s\n", what, dump);
		BUG("type graph: a handoff is merged with another or does not name its ABI");
	}
}

/* Make @handoffs on an empty graph, each publishing pipes of its own from
 * @seed up, then check the JSON rows and the text lines they come out as. */
static void check_handoffs(const struct handoff *handoffs, unsigned int nr,
			   unsigned int seed, const char *const *json_rows,
			   const char *const *text_rows, unsigned int nr_rows)
{
	char json[4096];
	unsigned int i, t;

	memset(type_graph_shm, 0, sizeof(*type_graph_shm));
	for (i = 0; i < nr; i++) {
		for (t = 0; t < handoffs[i].times; t++) {
			unsigned long id = seed + 100 * (i + 1) + t;

			type_graph_observe_publish(handoffs[i].producer_nr,
						   handoffs[i].producer_do32,
						   OBJ_FD_PIPE, id);
			type_graph_observe_consume(handoffs[i].consumer_nr,
						   handoffs[i].consumer_do32,
						   1, id);
			type_graph_commit_outcome(true, false);
		}
	}

	fake_stdout_capture(type_graph_json_emit_top_handoffs, json,
			    sizeof(json));
	check_rows(json, "JSON", json_rows, nr_rows, "{\"producer\"");

	fake_output_log[0] = '\0';
	type_graph_dump_top_handoffs();
	check_rows(fake_output_log, "dump", text_rows, nr_rows,
		   "type_graph_top[");
	fake_output_log[0] = '\0';
}

/*
 * The win and novel rates of an edge are the EMAs of its wins and of its
 * novel finds over the EMA of all its observations, so an edge that wins
 * three handoffs in four and finds something new in one in four has to
 * read so.  Each EMA decays on every observation and is credited only
 * where the observation earns it: one decayed only when it was credited
 * settles at the same level as the total whatever the rate, and reads 1000.
 */
static void mixed_outcomes_read_as_their_rates(void)
{
	unsigned int win, novel, t;
	const char *at;

	memset(type_graph_shm, 0, sizeof(*type_graph_shm));
	for (t = 0; t < 2000; t++) {
		unsigned long id = 5000 + t;

		type_graph_observe_publish(NATIVE_NR, false, OBJ_FD_PIPE, id);
		type_graph_observe_consume(COMPAT_NR, true, 1, id);
		type_graph_commit_outcome(t % 4 != 3, t % 4 == 0);
	}

	fake_output_log[0] = '\0';
	type_graph_dump_top_handoffs();
	at = strstr(fake_output_log, "win_permille=");
	if (at == NULL ||
	    sscanf(at, "win_permille=%u novel_permille=%u", &win, &novel) != 2 ||
	    win < 700 || win > 800 || novel < 200 || novel > 300) {
		fprintf(stderr, "\n    type graph printed:\n%s\n", fake_output_log);
		BUG("type graph: an edge that wins 3 in 4 and finds 1 in 4 new does not read as one");
	}
	fake_output_log[0] = '\0';
}

void json_type_graph_self_check(void);
void json_type_graph_self_check(void)
{
	static struct childdata child;

#ifndef ARCH_IS_BIARCH
	/* A uniarch build has the one table. */
	return;
#endif
	syscalls_64bit = native_table;
	syscalls_32bit = compat_table;
	max_nr_64bit_syscalls = COMPAT_NR + 1;
	max_nr_32bit_syscalls = COMPAT_NR + 1;
	child.num = 1;
	fake_this_child = &child;
	type_graph_init();

	check_handoffs(twin_handoffs, ARRAY_SIZE(twin_handoffs), 0,
		       twin_json, twin_text, ARRAY_SIZE(twin_json));
	check_handoffs(same_nr_handoffs, ARRAY_SIZE(same_nr_handoffs), 1000,
		       same_nr_json, same_nr_text, ARRAY_SIZE(same_nr_json));
	mixed_outcomes_read_as_their_rates();

	/* Back to the empty tables fake_parent.c provides, and no graph. */
	type_graph_shm = NULL;
	fake_this_child = NULL;
	syscalls_64bit = NULL;
	syscalls_32bit = NULL;
	max_nr_64bit_syscalls = 0;
	max_nr_32bit_syscalls = 0;
}
