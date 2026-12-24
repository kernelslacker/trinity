/*
 * Self-check for the genetlink family counters in the end-of-run text dump
 * (stats/dump/subsystems.c).  Each family has a counter word in struct
 * stats_s, one after the other up to the nfnetlink block, and each has to
 * come out as a row of its own: a family added to the dispatcher with its
 * counter, as the later ones were, must show up in the dump without a
 * renderer to edit.
 */

#include <stdio.h>
#include <string.h>

#include "debug.h"		/* BUG */
#include "shm.h"
#include "stats.h"
#include "stats-internal.h"	/* dump_stats_fuzzer_subsystems */

#include "fake_parent.h"	/* fake_output_log */

/* The first value a counter word gets; the word at index i gets this plus i,
 * so no two rows share a value. */
#define BASE	7001UL

/* Whether the dump holds a genl_family_calls row ending in @value. */
static bool has_row(unsigned long value)
{
	char want[32];
	const char *line = fake_output_log;

	snprintf(want, sizeof(want), "  %lu\n", value);
	while (*line != '\0') {
		const char *eol = strchr(line, '\n');
		size_t len = eol != NULL ? (size_t)(eol - line) + 1 : strlen(line);

		if (strncmp(line, "genl_family_calls", 17) == 0 &&
		    len >= strlen(want) &&
		    memcmp(line + len - strlen(want), want, strlen(want)) == 0)
			return true;
		line += len;
	}
	return false;
}

void genl_family_calls_self_check(void);
void genl_family_calls_self_check(void)
{
	unsigned long *first = &shm->stats.genl_family_calls_devlink;
	unsigned long nr = &shm->stats.nfnl_subsys_calls_ctnetlink - first;
	unsigned long i;

	memset(&shm->stats, 0, sizeof(shm->stats));
	for (i = 0; i < nr; i++)
		first[i] = BASE + i;

	fake_output_log[0] = '\0';
	dump_stats_fuzzer_subsystems();

	for (i = 0; i < nr; i++) {
		if (!has_row(BASE + i)) {
			fprintf(stderr, "\n    genl counter word %lu of %lu has no row\n",
				i, nr);
			BUG("genl family calls: a counter has no row in the text dump");
		}
	}

	memset(&shm->stats, 0, sizeof(shm->stats));
	fake_output_log[0] = '\0';
}
