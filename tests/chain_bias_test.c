/*
 * Self-check for random_syscall_step_biased() (random_syscall/
 * dispatch-wrappers.c): the consumer the chain executor steers the next
 * link to runs on fresh args, which generate_syscall_args() builds
 * through the consumer's sanitiser as for any call, so a sanitiser is no
 * reason to fall back to a random pick.  And random_syscall_step(),
 * which looks its entry up again once the args are built, must not
 * dispatch a record whose number a stray write moved off the table in
 * the meantime.  The dispatch_step() both end in is a stand-in that
 * records the entry.
 */

#include <stdbool.h>
#include <string.h>

#include "child.h"			/* struct childdata */
#include "child-api.h"			/* random_syscall_step{,_biased} */
#include "debug.h"			/* BUG */
#include "random-syscall-internal.h"	/* dispatch_step, set_syscall_nr */
#include "syscall.h"			/* struct syscallentry */
#include "tables.h"			/* syscalls, max_nr_syscalls */

static const struct syscallentry *dispatched;
static unsigned int dispatch_calls;

bool __wrap_dispatch_step(struct childdata *child, struct syscallentry *entry,
			  bool *found_new, unsigned long *new_cmp_out,
			  unsigned long *new_transition_out);
bool __wrap_dispatch_step(struct childdata *child, struct syscallentry *entry,
			  bool *found_new, unsigned long *new_cmp_out,
			  unsigned long *new_transition_out)
{
	(void) child;
	(void) found_new;
	(void) new_cmp_out;
	(void) new_transition_out;
	dispatched = entry;
	dispatch_calls++;
	return true;
}

/* pickers.c is not linked: random_syscall_step()'s pick lands on slot 0
 * of the native table. */
bool set_syscall_nr(struct syscallrecord *rec, struct childdata *child)
{
	(void) child;
	rec->do32bit = false;
	rec->nr = 0;
	return true;
}

static bool sanitised;

static void note_sanitise(struct syscallrecord *rec)
{
	(void) rec;
	sanitised = true;
}

void chain_bias_self_check(void);
void chain_bias_self_check(void)
{
	static struct childdata child;
	struct syscallentry consumer = {
		.name = "consumer",
		.sanitise = note_sanitise,
	};
	struct syscalltable table = { .entry = &consumer };
	unsigned long new_transition = 0, new_cmp = 0;
	bool found_new = false, ok;

	syscalls = syscalls_32bit = syscalls_64bit = &table;
	max_nr_syscalls = max_nr_32bit_syscalls = max_nr_64bit_syscalls = 1;

	ok = random_syscall_step_biased(&child, 0, false, false, 0, &found_new,
					&new_transition, &new_cmp);

	/* Back to the empty tables fake_parent.c provides. */
	syscalls = syscalls_32bit = syscalls_64bit = NULL;
	max_nr_syscalls = max_nr_32bit_syscalls = max_nr_64bit_syscalls = 0;

	if (!ok || dispatched != &consumer)
		BUG("chain bias: a consumer with a sanitiser was not dispatched");
	if (!sanitised)
		BUG("chain bias: the consumer's args were not built through its sanitiser");
}

/* A stray write landing while the args are built: one past the table. */
static void stomp_nr(struct syscallrecord *rec)
{
	rec->nr = 1;
}

void random_step_entry_self_check(void);
void random_step_entry_self_check(void)
{
	static struct childdata child;
	struct syscallentry stomped = {
		.name = "stomped",
		.sanitise = stomp_nr,
	};
	struct syscalltable table = { .entry = &stomped };
	unsigned long new_transition = 0, new_cmp = 0;
	bool found_new = false, ok;

	syscalls = syscalls_32bit = syscalls_64bit = &table;
	max_nr_syscalls = max_nr_32bit_syscalls = max_nr_64bit_syscalls = 1;
	dispatch_calls = 0;

	ok = random_syscall_step(&child, false, 0, &found_new,
				 &new_transition, &new_cmp);

	syscalls = syscalls_32bit = syscalls_64bit = NULL;
	max_nr_syscalls = max_nr_32bit_syscalls = max_nr_64bit_syscalls = 0;

	if (dispatch_calls != 0)
		BUG("random step: a record whose number left the table was dispatched");
	if (ok)
		BUG("random step: a record with no entry was not refused");
}
