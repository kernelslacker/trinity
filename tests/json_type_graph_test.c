/*
 * Self-check for how the resource type-graph names the two syscalls of a
 * handoff, in the --stats-json type_graph section (stats/json/type_graph.c)
 * and the text dump (objects/type-graph.c).  A biarch build's two tables
 * give one name to a syscall's 32- and 64-bit twins, so a row that named
 * them alone would read the same for both and a consumer keying on the
 * names would merge the ABIs: each row says which ABI and number its
 * producer and its consumer are.  The handoffs go through the observer.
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
 * are. */
static struct syscallentry native_entry = {
	.name = "twin", .number = NATIVE_NR,
};
static struct syscallentry compat_entry = {
	.name = "twin", .number = COMPAT_NR,
};
static const struct syscalltable native_table[COMPAT_NR + 1] = {
	[NATIVE_NR] = { .entry = &native_entry },
};
static const struct syscalltable compat_table[COMPAT_NR + 1] = {
	[COMPAT_NR] = { .entry = &compat_entry },
};

/* The two handoffs between the twins, as the JSON rows begin: the native
 * one's pipe taken by the compat one, which happens twice, and the other
 * way round, which happens once and ranks below it. */
static const char want_json_first[] =
	"{\"producer\":\"twin\",\"consumer\":\"twin\","
	"\"producer_nr\":3,\"producer_arch\":\"64\","
	"\"consumer_nr\":5,\"consumer_arch\":\"32\","
	"\"arg\":1,\"type\":\"FD_PIPE\",\"observations\":2,";
static const char want_json_second[] =
	"{\"producer\":\"twin\",\"consumer\":\"twin\","
	"\"producer_nr\":5,\"producer_arch\":\"32\","
	"\"consumer_nr\":3,\"consumer_arch\":\"64\","
	"\"arg\":1,\"type\":\"FD_PIPE\",\"observations\":1,";

/* And as the text lines begin. */
static const char want_text_first[] =
	"type_graph_top[0]: twin [arch=64] -> twin [arch=32] "
	"arg=1 type=FD_PIPE obs=2 ";
static const char want_text_second[] =
	"type_graph_top[1]: twin [arch=32] -> twin [arch=64] "
	"arg=1 type=FD_PIPE obs=1 ";

/* Both of @want in @dump, the first ahead of the second, and no third row
 * after them. */
static void check_rows(const char *dump, const char *what, const char *first,
		       const char *second, const char *third_head)
{
	const char *a = strstr(dump, first);
	const char *b = strstr(dump, second);

	if (a == NULL || b == NULL || a > b ||
	    strstr(b + strlen(second), third_head) != NULL) {
		fprintf(stderr, "\n    type graph %s printed:\n%s\n", what, dump);
		BUG("type graph: a twin's handoff is merged with the other's or does not name its ABI");
	}
}

void json_type_graph_self_check(void);
void json_type_graph_self_check(void)
{
	static struct childdata child;
	static const struct {
		unsigned int producer_nr, consumer_nr;
		bool producer_do32, consumer_do32;
		unsigned int times;
	} handoffs[] = {
		{ NATIVE_NR, COMPAT_NR, false, true, 2 },
		{ COMPAT_NR, NATIVE_NR, true, false, 1 },
	};
	char json[2048];
	unsigned int i, t;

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

	/* Each handoff publishes a pipe and has the consumer splice it in
	 * at arg 1, a call that succeeded. */
	for (i = 0; i < ARRAY_SIZE(handoffs); i++) {
		for (t = 0; t < handoffs[i].times; t++) {
			unsigned long id = 100 * (i + 1) + t;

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
	check_rows(json, "JSON", want_json_first, want_json_second,
		   "{\"producer\"");

	fake_output_log[0] = '\0';
	type_graph_dump_top_handoffs();
	check_rows(fake_output_log, "dump", want_text_first, want_text_second,
		   "type_graph_top[2]");
	fake_output_log[0] = '\0';

	/* Back to the empty tables fake_parent.c provides, and no graph. */
	type_graph_shm = NULL;
	fake_this_child = NULL;
	syscalls_64bit = NULL;
	syscalls_32bit = NULL;
	max_nr_64bit_syscalls = 0;
	max_nr_32bit_syscalls = 0;
}
