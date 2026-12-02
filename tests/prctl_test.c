/*
 * Self-check for prctl's sanitiser: the arms that build an option's sub-op
 * and its arguments, held to models of what the kernel takes
 * (kernel/sys.c), and vet_final_prctl() holding a rewrite to what they
 * built.  Each draw starts from junk in arg2 to arg5, as the generic fill
 * leaves them, so an arm that leaves a slot alone shows.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "arch.h"		/* page_size */
#include "arg_coupling.h"	/* validate_arg_coupling */
#include "debug.h"		/* BUG */
#include "kernel/prctl.h"
#include "prctl_seccomp.h"	/* free_prctl_seccomp_program */
#include "sanitise.h"		/* writable pool */
#include "syscall.h"		/* struct syscallrecord */
#include "syscalls/syscalls.h"	/* syscall_prctl */

extern bool fake_pid_draws;	/* dup_pool_test.c */

#define JUNK	0x5a5a5a5a5a5aUL

/* Draws of each option to judge its arm by. */
#define DRAWS	256

/* Run prctl's sanitiser until it draws @option. */
static void draw(struct syscallrecord *rec, int option)
{
	unsigned int tries;

	for (tries = 0; tries < (1u << 20); tries++) {
		memset(rec, 0, sizeof(*rec));
		rec->entry = &syscall_prctl;
		rec->a2 = rec->a3 = rec->a4 = rec->a5 = JUNK;
		syscall_prctl.sanitise(rec);
		if (rec->a1 == (unsigned long) option)
			return;
		free_prctl_seccomp_program(rec);
		free((void *) rec->post_state);
	}
	BUG("prctl: the sanitiser never drew the option");
}

/* PR_MCE_KILL's checks: arg4 and arg5 0, and CLEAR with arg3 0 or SET
 * with one of the three policies. */
static bool mce_kill_takes(const struct syscallrecord *rec)
{
	if (rec->a4 != 0 || rec->a5 != 0)
		return false;
	switch (rec->a2) {
	case PR_MCE_KILL_CLEAR:
		return rec->a3 == 0;
	case PR_MCE_KILL_SET:
		return rec->a3 == PR_MCE_KILL_LATE ||
		       rec->a3 == PR_MCE_KILL_EARLY ||
		       rec->a3 == PR_MCE_KILL_DEFAULT;
	default:
		return false;
	}
}

/* Every draw is one the kernel takes, or one it refuses for an
 * out-of-range command alone, and both commands get through. */
static void mce_kill_cases(void)
{
	static struct syscallrecord rec;
	unsigned int i, cleared = 0, set = 0;

	for (i = 0; i < DRAWS; i++) {
		draw(&rec, PR_MCE_KILL);
		if (mce_kill_takes(&rec)) {
			if (rec.a2 == PR_MCE_KILL_CLEAR)
				cleared++;
			else
				set++;
		} else if (rec.a2 == PR_MCE_KILL_CLEAR ||
			   rec.a2 == PR_MCE_KILL_SET ||
			   rec.a3 != 0 || rec.a4 != 0 || rec.a5 != 0) {
			BUG("prctl: a PR_MCE_KILL draw the kernel refuses for more than its command");
		}
		free((void *) rec.post_state);
	}
	if (cleared == 0 || set == 0)
		BUG("prctl: PR_MCE_KILL never sent a CLEAR or a SET the kernel takes");
}

/* A PR_SET_MM_MAP struct holding this process's bounds as the kernel
 * keeps them, which it takes: each pair in order, brk where brk(0) puts
 * it, and the code and the command line each holding what lies in them;
 * no auxv and no exe change. */
static bool mm_map_is_current(const struct prctl_mm_map *map)
{
	unsigned long code = (unsigned long) mm_map_is_current;
	unsigned long arg = (unsigned long) program_invocation_name;

	if (map->start_code >= map->end_code ||
	    map->start_data > map->end_data ||
	    map->start_brk > map->brk || map->arg_start > map->arg_end ||
	    map->env_start > map->env_end)
		return false;
	if (map->brk != (unsigned long) syscall(SYS_brk, 0))
		return false;
	if (code < map->start_code || code >= map->end_code ||
	    arg < map->arg_start || arg >= map->arg_end)
		return false;
	return map->auxv == NULL && map->auxv_size == 0 &&
	       map->exe_fd == (__u32) -1;
}

/* A PR_SET_MM draw sends MAP the current bounds, MAP_SIZE a buffer for
 * the size, or another sub-op the zero arg4 that takes it as far as the
 * CAP_SYS_RESOURCE check; arg5 is always zero.  A MAP whose code bounds
 * are swapped is the arm's reject probe. */
static void set_mm_cases(void)
{
	static struct syscallrecord rec;
	unsigned int i, maps = 0;

	for (i = 0; i < DRAWS; i++) {
		draw(&rec, PR_SET_MM);
		if (rec.a5 != 0)
			BUG("prctl: a PR_SET_MM draw left arg5 set");
		switch (rec.a2) {
		case PR_SET_MM_MAP: {
			struct prctl_mm_map map;

			if (rec.a4 != sizeof(map) || rec.a3 == 0)
				BUG("prctl: a PR_SET_MM_MAP draw sent no struct or the wrong size");
			memcpy(&map, (const void *) rec.a3, sizeof(map));
			if (map.start_code > map.end_code) {
				unsigned long code = map.start_code;

				map.start_code = map.end_code;
				map.end_code = code;
			} else {
				maps++;
			}
			if (!mm_map_is_current(&map))
				BUG("prctl: a PR_SET_MM_MAP draw sent other bounds than the process has");
			break;
		}
		case PR_SET_MM_MAP_SIZE:
			if (rec.a3 == 0 || !starts_in_call_pools(rec.a3) ||
			    rec.a4 != 0)
				BUG("prctl: a PR_SET_MM_MAP_SIZE draw sent no buffer for the size");
			break;
		default:
			if (rec.a2 < PR_SET_MM_START_CODE ||
			    rec.a2 > PR_SET_MM_EXE_FILE || rec.a4 != 0)
				BUG("prctl: a PR_SET_MM draw sent a sub-op the kernel does not have");
			break;
		}
		free((void *) rec.post_state);
	}
	if (maps == 0)
		BUG("prctl: PR_SET_MM never sent a MAP the kernel takes");
}

/* Run prctl's sanitiser until it draws PR_SET_MM with @sub_op. */
static void draw_set_mm(struct syscallrecord *rec, unsigned long sub_op)
{
	for (;;) {
		draw(rec, PR_SET_MM);
		if (rec->a2 == sub_op)
			return;
		free((void *) rec->post_state);
	}
}

/* A PR_SET_MM_MAP reads the bounds it writes from wherever arg3 points,
 * so vet_final_prctl() passes one only on the struct the sanitiser
 * filled: not a copy of it elsewhere, nor a MAP_SIZE draw's buffer
 * rewritten to MAP, nor another option rewritten to it. */
static void set_mm_rewrites_refused(void)
{
	static struct syscallrecord rec;
	struct prctl_mm_map *copy;

	draw_set_mm(&rec, PR_SET_MM_MAP);
	if (validate_arg_coupling(&rec, rec.entry) != 0)
		BUG("prctl: the PR_SET_MM_MAP the sanitiser built was refused");
	copy = get_writable_address(sizeof(*copy));
	memcpy(copy, (const void *) rec.a3, sizeof(*copy));
	rec.a3 = (unsigned long) copy;
	if (validate_arg_coupling(&rec, rec.entry) == 0)
		BUG("prctl: a PR_SET_MM_MAP rewritten to another struct was passed");
	free((void *) rec.post_state);

	draw_set_mm(&rec, PR_SET_MM_MAP_SIZE);
	rec.a2 = PR_SET_MM_MAP;
	rec.a4 = sizeof(struct prctl_mm_map);
	if (validate_arg_coupling(&rec, rec.entry) == 0)
		BUG("prctl: a PR_SET_MM_MAP_SIZE rewritten to MAP was passed");
	/* The kernel reads the sub-op as an int. */
	rec.a2 = (1UL << 32) | PR_SET_MM_MAP;
	if (validate_arg_coupling(&rec, rec.entry) == 0)
		BUG("prctl: a sub-op the kernel reads as PR_SET_MM_MAP was passed");
	free((void *) rec.post_state);

	draw(&rec, PR_MCE_KILL);
	rec.a1 = PR_SET_MM;
	rec.a2 = PR_SET_MM_MAP;
	rec.a3 = (unsigned long) copy;
	rec.a4 = sizeof(struct prctl_mm_map);
	rec.a5 = 0;
	if (validate_arg_coupling(&rec, rec.entry) == 0)
		BUG("prctl: another option rewritten to a PR_SET_MM_MAP was passed");
	free((void *) rec.post_state);
}

void prctl_self_check(void);
void prctl_self_check(void)
{
	/* The pool is made once per process: take it as an earlier suite
	 * left it. */
	if (get_writable_address(page_size) == NULL)
		writable_pool_init();

	/* PR_SET_PTRACER, drawn on the way, names a pid. */
	fake_pid_draws = true;
	mce_kill_cases();
	set_mm_cases();
	set_mm_rewrites_refused();
	fake_pid_draws = false;
}
