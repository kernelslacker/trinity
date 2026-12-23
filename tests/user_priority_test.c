/*
 * Self-check that setpriority and ioprio_set never act on a uid
 * (syscalls/sched/setpriority.c, ioprio_set.c): PRIO_USER and
 * IOPRIO_WHO_USER apply the value to every task of the uid, the operator's
 * whole account in a non-root run, and a same-uid caller may lower a
 * priority or pick the idle I/O class without a capability, which it then
 * cannot undo.  Neither sanitiser draws the user class, and
 * validate_arg_coupling() refuses one a rewrite after it (chain
 * substitution, a RedQueen pin) puts back, reading the class as the
 * kernel's int.
 */

#include <linux/ioprio.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>

#include "arg_coupling.h"	/* validate_arg_coupling */
#include "debug.h"		/* BUG */
#include "rnd.h"		/* rnd_modulo_u32 */
#include "syscall.h"		/* struct syscallrecord */
#include "syscalls/syscalls.h"	/* syscall_setpriority, syscall_ioprio_set */
#include "utils-macros.h"	/* ARRAY_SIZE */

/* @entry's sanitiser over which classes its ARG_OP list offers, as the
 * generic fill draws them: none of the calls it builds names @user_class,
 * and every one passes the validator. */
static void user_class_never_drawn(struct syscallentry *entry, int user_class)
{
	const struct arglist *list = &entry->arg_params[0].list;
	unsigned int i;

	for (i = 0; i < list->num; i++)
		if ((int) list->values[i] == user_class)
			BUG("priority: a setter's class list offers the user class");

	for (i = 0; i < 4000; i++) {
		struct syscallrecord rec;

		memset(&rec, 0, sizeof(rec));
		rec.a1 = list->values[rnd_modulo_u32(list->num)];
		rec.a2 = 0;
		entry->sanitise(&rec);
		if ((int) rec.a1 == user_class) {
			fprintf(stderr, "priority: %s\n", entry->name);
			BUG("priority: a setter's sanitiser drew the user class");
		}
		if (validate_arg_coupling(&rec, entry) != 0) {
			fprintf(stderr, "priority: %s\n", entry->name);
			BUG("priority: a call a setter's sanitiser drew was refused");
		}
	}
}

/* The user class, however its upper bits read, is refused; the process and
 * group classes pass. */
static void user_class_rewrite_refused(struct syscallentry *entry,
				       int process_class, int pgrp_class,
				       int user_class)
{
	const struct {
		unsigned long which;
		bool refused;
	} cases[] = {
		{ (unsigned long) user_class, true },
		{ (1UL << 32) | (unsigned int) user_class, true },
		{ (unsigned long) process_class, false },
		{ (unsigned long) pgrp_class, false },
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		struct syscallrecord rec;

		memset(&rec, 0, sizeof(rec));
		rec.a1 = cases[i].which;
		if ((validate_arg_coupling(&rec, entry) != 0) != cases[i].refused) {
			fprintf(stderr, "priority: %s which=%#lx\n", entry->name,
				cases[i].which);
			BUG(cases[i].refused ?
			    "priority: a rewrite onto the user class was passed" :
			    "priority: a rewrite onto a process or group class was refused");
		}
	}
}

void user_priority_self_check(void);
void user_priority_self_check(void)
{
	user_class_never_drawn(&syscall_setpriority, PRIO_USER);
	user_class_never_drawn(&syscall_ioprio_set, IOPRIO_WHO_USER);
	user_class_rewrite_refused(&syscall_setpriority, PRIO_PROCESS,
				   PRIO_PGRP, PRIO_USER);
	user_class_rewrite_refused(&syscall_ioprio_set, IOPRIO_WHO_PROCESS,
				   IOPRIO_WHO_PGRP, IOPRIO_WHO_USER);
}
