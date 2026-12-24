/*
 * Self-check for the biarch syscall tables (tables/tables-biarch.c) over two
 * small fake tables, one a width: a group a run sets up is a group to run
 * whichever width holds its members, and the run's selection of widths
 * decides what a name toggles.  -c enables the widths it names and the run
 * selects and marks nothing in the others, as -x, which excludes the 64-bit
 * call a raw syscall site makes whatever -a says, is the one to mark.
 */

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "arch.h"		/* biarch */
#include "debug.h"		/* BUG */
#include "params.h"		/* do_32_arch, do_64_arch */
#include "shm.h"
#include "syscall.h"
#include "syscall-gate.h"	/* syscall_nr_is_excluded */
#include "tables.h"

#include "fake_parent.h"	/* fake_output_log */

/*
 * The activation in table-activate.c, which this binary does not link: the
 * flat active array and its count are all the checks read.
 */
void activate_syscall_in_table(unsigned int calln, unsigned int *nr_active,
			       const struct syscalltable *table,
			       int *active_syscall, bool do32,
			       int *active_cheap, unsigned int *nr_active_cheap,
			       int *active_expensive, unsigned int *nr_active_exp)
{
	struct syscallentry *entry = table[calln].entry;

	(void) do32;
	(void) active_cheap;
	(void) nr_active_cheap;
	(void) active_expensive;
	(void) nr_active_exp;
	if (syscall_rt(entry)->active_number != 0)
		return;
	active_syscall[*nr_active] = calln + 1;
	(*nr_active)++;
	syscall_rt(entry)->active_number = *nr_active;
}

/* What the run's own shutdown paths would remove: nothing here. */
void deactivate_syscall_in_table(unsigned int calln, unsigned int *nr_active,
				 const struct syscalltable *table,
				 int *active_syscall, bool do32,
				 int *active_cheap, unsigned int *nr_active_cheap,
				 int *active_expensive, unsigned int *nr_active_exp)
{
	(void) calln;
	(void) nr_active;
	(void) table;
	(void) active_syscall;
	(void) do32;
	(void) active_cheap;
	(void) nr_active_cheap;
	(void) active_expensive;
	(void) nr_active_exp;
	BUG("tables biarch: a deactivation nothing here asks for");
}

/*
 * Three syscalls a width.  "both" is in each table, "only32" and "only64"
 * in one, and "mixed" in each under a group of its own.
 */
enum { ONLY, BOTH, MIXED, NR_PROBES };

static struct syscall_runtime rt32[NR_PROBES], rt64[NR_PROBES];

static struct syscallentry entry32[NR_PROBES] = {
	[ONLY]  = { .name = "only32", .group = GROUP_IPC,  .rt = &rt32[ONLY] },
	[BOTH]  = { .name = "both",   .group = GROUP_VM,   .rt = &rt32[BOTH] },
	[MIXED] = { .name = "mixed",  .group = GROUP_NET,  .rt = &rt32[MIXED] },
};

static struct syscallentry entry64[NR_PROBES] = {
	[ONLY]  = { .name = "only64", .group = GROUP_BPF,  .rt = &rt64[ONLY] },
	[BOTH]  = { .name = "both",   .group = GROUP_VM,   .rt = &rt64[BOTH] },
	[MIXED] = { .name = "mixed",  .group = GROUP_NET,  .rt = &rt64[MIXED] },
};

static struct syscalltable table32[NR_PROBES] = {
	{ .entry = &entry32[ONLY] }, { .entry = &entry32[BOTH] },
	{ .entry = &entry32[MIXED] },
};

static struct syscalltable table64[NR_PROBES] = {
	{ .entry = &entry64[ONLY] }, { .entry = &entry64[BOTH] },
	{ .entry = &entry64[MIXED] },
};

/* Clean tables, the run's width selection as -a would make it, and the
 * counts of what is active nothing yet. */
static void reset(bool want32, bool want64)
{
	unsigned int i;

	for (i = 0; i < NR_PROBES; i++) {
		entry32[i].flags = 0;
		entry64[i].flags = 0;
	}
	memset(rt32, 0, sizeof(rt32));
	memset(rt64, 0, sizeof(rt64));
	shm->nr_active_32bit_syscalls = 0;
	shm->nr_active_64bit_syscalls = 0;
	syscalls_32bit = table32;
	syscalls_64bit = table64;
	max_nr_32bit_syscalls = NR_PROBES;
	max_nr_64bit_syscalls = NR_PROBES;
	do_32_arch = want32;
	do_64_arch = want64;
	biarch = true;
	fake_output_log[0] = '\0';
}

static void restore(void)
{
	syscalls_32bit = NULL;
	syscalls_64bit = NULL;
	max_nr_32bit_syscalls = 0;
	max_nr_64bit_syscalls = 0;
	shm->nr_active_32bit_syscalls = 0;
	shm->nr_active_64bit_syscalls = 0;
	do_32_arch = true;
	do_64_arch = true;
	biarch = false;
}

/* The group's setup, and the syscalls it left active in each width. */
static bool group_setup(unsigned int group, unsigned int want32,
			unsigned int want64)
{
	bool ok = setup_syscall_group_biarch(group);

	if (shm->nr_active_32bit_syscalls != want32 ||
	    shm->nr_active_64bit_syscalls != want64)
		BUG("tables biarch: a group left the wrong syscalls active");
	return ok;
}

/* A group with members in one width only is still a group to run, as is
 * one the run's width selection leaves only one width of; a group with
 * none is not. */
static void a_group_is_set_up_from_whichever_width_holds_it(void)
{
	reset(true, true);
	if (!group_setup(GROUP_IPC, 1, 0))
		BUG("tables biarch: a group with 32-bit members only was refused");

	reset(true, true);
	if (!group_setup(GROUP_BPF, 0, 1))
		BUG("tables biarch: a group with 64-bit members only was refused");

	reset(true, true);
	if (!group_setup(GROUP_NET, 1, 1))
		BUG("tables biarch: a group with members in both widths was refused");

	/* -a 32: the 64-bit syscall of that name is none the run uses. */
	reset(true, false);
	if (!group_setup(GROUP_VM, 1, 0))
		BUG("tables biarch: a group of a 32-bit run was refused");

	/* -a 64 */
	reset(false, true);
	if (!group_setup(GROUP_VM, 0, 1))
		BUG("tables biarch: a group of a 64-bit run was refused");

	reset(true, true);
	if (group_setup(GROUP_TIME, 0, 0))
		BUG("tables biarch: a group with no members was set up");
}

/* An enable turns on the width it names that the run selects, and leaves
 * the other with no mark: that a syscall is "excluded" is what a raw
 * syscall site asks about the 64-bit call once any -x is given. */
static void an_enable_marks_nothing_in_the_width_it_leaves(void)
{
	do_exclude_syscall = true;

	reset(true, false);
	toggle_syscall("both", true);
	if (!(entry32[BOTH].flags & ACTIVE) || shm->nr_active_32bit_syscalls != 1)
		BUG("tables biarch: -a 32 -c did not enable the 32-bit syscall");
	if (entry64[BOTH].flags & (ACTIVE | TO_BE_DEACTIVATED | EXPLICITLY_EXCLUDED) ||
	    shm->nr_active_64bit_syscalls != 0)
		BUG("tables biarch: -a 32 -c marked the 64-bit syscall");
	if (syscall_nr_is_excluded(BOTH))
		BUG("tables biarch: -a 32 -c excluded the 64-bit call");

	reset(false, true);
	toggle_syscall("both", true);
	if (!(entry64[BOTH].flags & ACTIVE) || shm->nr_active_64bit_syscalls != 1)
		BUG("tables biarch: -a 64 -c did not enable the 64-bit syscall");
	if (entry32[BOTH].flags & (ACTIVE | TO_BE_DEACTIVATED | EXPLICITLY_EXCLUDED) ||
	    shm->nr_active_32bit_syscalls != 0)
		BUG("tables biarch: -a 64 -c marked the 32-bit syscall");

	/* A name that says its width enables that one, whatever the run
	 * selects. */
	reset(true, true);
	toggle_syscall("both@32", true);
	if (!(entry32[BOTH].flags & ACTIVE))
		BUG("tables biarch: -c name@32 did not enable the 32-bit syscall");
	if (entry64[BOTH].flags & (ACTIVE | TO_BE_DEACTIVATED | EXPLICITLY_EXCLUDED) ||
	    syscall_nr_is_excluded(BOTH))
		BUG("tables biarch: -c name@32 marked the 64-bit syscall");

	do_exclude_syscall = false;
}

/* -x marks both widths, selected or not: a raw syscall site issues the
 * 64-bit call under `-a 32` too. */
static void a_disable_excludes_both_widths_whatever_the_run_selects(void)
{
	do_exclude_syscall = true;

	reset(true, false);
	toggle_syscall("both", false);
	if (!(entry64[BOTH].flags & EXPLICITLY_EXCLUDED) ||
	    !syscall_nr_is_excluded(BOTH))
		BUG("tables biarch: -a 32 -x did not exclude the 64-bit call");
	if (!(entry32[BOTH].flags & EXPLICITLY_EXCLUDED))
		BUG("tables biarch: -a 32 -x did not exclude the 32-bit syscall");

	do_exclude_syscall = false;
}

/* A width after the name keeps -x to that width: -x name@32 excludes the
 * 32-bit syscall and not the 64-bit call, -x name@64 the reverse, and a
 * bare name both. */
static void a_width_suffix_excludes_only_that_width(void)
{
	do_exclude_syscall = true;

	reset(true, true);
	toggle_syscall("both@32", false);
	if (!(entry32[BOTH].flags & EXPLICITLY_EXCLUDED))
		BUG("tables biarch: -x name@32 did not exclude the 32-bit syscall");
	if (entry64[BOTH].flags & (TO_BE_DEACTIVATED | EXPLICITLY_EXCLUDED) ||
	    syscall_nr_is_excluded(BOTH))
		BUG("tables biarch: -x name@32 excluded the 64-bit call");

	reset(true, true);
	toggle_syscall("both@64", false);
	if (!(entry64[BOTH].flags & EXPLICITLY_EXCLUDED) ||
	    !syscall_nr_is_excluded(BOTH))
		BUG("tables biarch: -x name@64 did not exclude the 64-bit call");
	if (entry32[BOTH].flags & (TO_BE_DEACTIVATED | EXPLICITLY_EXCLUDED))
		BUG("tables biarch: -x name@64 excluded the 32-bit syscall");

	reset(true, true);
	toggle_syscall("both", false);
	if (!(entry32[BOTH].flags & EXPLICITLY_EXCLUDED) ||
	    !(entry64[BOTH].flags & EXPLICITLY_EXCLUDED))
		BUG("tables biarch: -x name did not exclude both widths");

	do_exclude_syscall = false;
}

/*
 * --print-disabled-syscalls lists a call AVOID_SYSCALL keeps out of the run
 * and counts it disabled, and lists one NEED_ALARM lets run under an alarm
 * and counts it as that, the two apart in each width.  A call with both
 * never runs: it is disabled, and no alarm call.
 */
static void disabled_and_alarmed_are_listed_and_counted_apart(void)
{
	static const char want[] =
		"[32-bit]: 0 syscalls disabled\n"
		"[32-bit] 21 both : NEED_ALARM\n"
		"[32-bit]: 1 syscall run under an alarm\n"
		"[64-bit] 10 only64 : AVOID_SYSCALL\n"
		"[64-bit] 12 mixed : AVOID_SYSCALL\n"
		"[64-bit]: 2 syscalls disabled\n"
		"[64-bit] 11 both : NEED_ALARM\n"
		"[64-bit]: 1 syscall run under an alarm\n";
	unsigned int i;

	reset(true, true);
	entry32[BOTH].number = 21;
	entry32[BOTH].flags = NEED_ALARM;
	entry64[ONLY].number = 10;
	entry64[ONLY].flags = AVOID_SYSCALL;
	entry64[BOTH].number = 11;
	entry64[BOTH].flags = NEED_ALARM;
	entry64[MIXED].number = 12;
	entry64[MIXED].flags = AVOID_SYSCALL | NEED_ALARM;

	print_disabled_syscalls();

	for (i = 0; i < NR_PROBES; i++) {
		entry32[i].number = 0;
		entry64[i].number = 0;
	}
	if (strcmp(fake_output_log, want) != 0) {
		fprintf(stderr, "\nwanted:\n%sgot:\n%s", want, fake_output_log);
		BUG("tables biarch: the disabled and the alarm syscalls were not listed and counted apart");
	}
}

void tables_biarch_self_check(void);
void tables_biarch_self_check(void)
{
	a_group_is_set_up_from_whichever_width_holds_it();
	an_enable_marks_nothing_in_the_width_it_leaves();
	a_disable_excludes_both_widths_whatever_the_run_selects();
	a_width_suffix_excludes_only_that_width();
	disabled_and_alarmed_are_listed_and_counted_apart();
	restore();
}
