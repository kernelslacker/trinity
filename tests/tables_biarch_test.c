/*
 * Self-check for the biarch syscall tables (tables/tables-biarch.c) over two
 * small fake tables, one a width: a group a run sets up is a group to run
 * whichever width holds its members, and the run's selection of widths
 * decides what a name toggles.
 */

#include <stdbool.h>
#include <string.h>

#include "arch.h"		/* biarch */
#include "debug.h"		/* BUG */
#include "params.h"		/* do_32_arch, do_64_arch */
#include "shm.h"
#include "syscall.h"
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

void tables_biarch_self_check(void);
void tables_biarch_self_check(void)
{
	a_group_is_set_up_from_whichever_width_holds_it();
	restore();
}
