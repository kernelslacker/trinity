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
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "arch.h"		/* page_size */
#include "arg_coupling.h"	/* validate_arg_coupling */
#include "debug.h"		/* BUG */
#include "kernel/prctl.h"
#include "maps.h"		/* struct map, CHILD_ANON, MMAPED_FILE */
#include "objects.h"		/* struct object */
#include "prctl_seccomp.h"	/* free_prctl_seccomp_program */
#include "sanitise.h"		/* writable pool */
#include "syscall.h"		/* struct syscallrecord */
#include "syscalls/syscalls.h"	/* syscall_prctl */

extern bool fake_pid_draws;	/* dup_pool_test.c */
extern struct map *fake_map_drawn;	/* post_oracle_test.c */

#define JUNK	0x5a5a5a5a5a5aUL

/* Draws of each option to judge its arm by. */
#define DRAWS	256

/* Run prctl's sanitiser until it draws @option, on a compat call for
 * @compat. */
static void draw(struct syscallrecord *rec, int option, bool compat)
{
	unsigned int tries;

	for (tries = 0; tries < (1u << 20); tries++) {
		memset(rec, 0, sizeof(*rec));
		rec->entry = &syscall_prctl;
		rec->do32bit = compat;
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
		draw(&rec, PR_MCE_KILL, false);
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

/* Options whose case in kernel/sys.c or cap_task_prctl() refuses a
 * non-zero trailing slot: the slots the sanitiser must leave zero, bit 0
 * for arg2 to bit 3 for arg5. */
static const struct {
	int option;
	unsigned int zero;
} zero_slots[] = {
	{ PR_MCE_KILL_GET, 0xf },
	{ PR_GET_NO_NEW_PRIVS, 0xf },
	{ PR_PAC_GET_ENABLED_KEYS, 0xf },
	{ PR_GET_TAGGED_ADDR_CTRL, 0xf },
	{ PR_GET_MEMORY_MERGE, 0xf },
	{ PR_SET_MEMORY_MERGE, 0xe },
	{ PR_LOCK_SHADOW_STACK_STATUS, 0xe },
	{ PR_GET_SHADOW_STACK_STATUS, 0xe },
	{ PR_GET_SPECULATION_CTRL, 0xe },
#ifdef PR_TAGGED_ADDR_ENABLE
	{ PR_SET_TAGGED_ADDR_CTRL, 0xe },
#endif
	{ PR_GET_AUXV, 0xc },
	{ PR_CAP_AMBIENT, 0xc },
	/* arg2 PR_CFI_BRANCH_LANDING_PADS, which is 0. */
	{ PR_GET_CFI, 0xd },
};

/* Every draw of those options leaves its checked slots zero, and
 * PR_CAP_AMBIENT's CLEAR_ALL arg3 as well.  PR_GET_CFI writes through
 * arg3, so it does not ride the RedQueen re-exec gate. */
static void zero_slot_cases(void)
{
	static struct syscallrecord rec;
	unsigned long slot[4];
	unsigned int o, i, k;

	for (o = 0; o < ARRAY_SIZE(zero_slots); o++) {
		for (i = 0; i < DRAWS / 8; i++) {
			draw(&rec, zero_slots[o].option, false);
			slot[0] = rec.a2;
			slot[1] = rec.a3;
			slot[2] = rec.a4;
			slot[3] = rec.a5;
			for (k = 0; k < 4; k++) {
				if (((zero_slots[o].zero >> k) & 1) &&
				    slot[k] != 0)
					BUG("prctl: a draw left a slot its option refuses non-zero");
			}
			if (zero_slots[o].option == PR_CAP_AMBIENT &&
			    rec.a2 == PR_CAP_AMBIENT_CLEAR_ALL && rec.a3 != 0)
				BUG("prctl: a PR_CAP_AMBIENT_CLEAR_ALL draw left arg3 set");
			if (zero_slots[o].option == PR_GET_CFI &&
			    (rec.flags & REEXEC_OK))
				BUG("prctl: PR_GET_CFI, which writes through arg3, rides the re-exec gate");
			free((void *) rec.post_state);
		}
	}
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
		draw(&rec, PR_SET_MM, false);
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
		draw(rec, PR_SET_MM, false);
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

	draw(&rec, PR_MCE_KILL, false);
	rec.a1 = PR_SET_MM;
	rec.a2 = PR_SET_MM_MAP;
	rec.a3 = (unsigned long) copy;
	rec.a4 = sizeof(struct prctl_mm_map);
	rec.a5 = 0;
	if (validate_arg_coupling(&rec, rec.entry) == 0)
		BUG("prctl: another option rewritten to a PR_SET_MM_MAP was passed");
	free((void *) rec.post_state);
}

/* The pool mapping get_map() hands the sanitiser, at an address nothing
 * maps: no call it builds is sent. */
#define VMA_MAP		0x7e0000000000UL
#define VMA_PAGES	8UL
static struct object vma_obj;

static void vma_pool_mapping(int flags, unsigned char type, bool holed)
{
	memset(&vma_obj, 0, sizeof(vma_obj));
	vma_obj.map.ptr = (void *) VMA_MAP;
	vma_obj.map.size = VMA_PAGES * page_size;
	vma_obj.map.tracked_size = vma_obj.map.size;
	vma_obj.map.flags = flags;
	vma_obj.map.type = type;
	vma_obj.map.holed = holed;
	fake_map_drawn = &vma_obj.map;
}

/* set_anon_vma_name()'s check of a name: printable ASCII but \ ` $ [ ],
 * ending within the 80 bytes strndup_user() takes. */
static bool anon_name_takes(const char *name)
{
	unsigned int i;

	for (i = 0; i < 80; i++) {
		if (name[i] == '\0')
			return true;
		if (name[i] < 0x20 || name[i] > 0x7e ||
		    strchr("\\`$[]", name[i]) != NULL)
			return false;
	}
	return false;
}

/* Whether a PR_SET_VMA draw names any pages, which must lie in the pool
 * mapping and start on a page; an empty range the kernel takes and acts
 * on nothing. */
static bool vma_range_named(const struct syscallrecord *rec)
{
	if (rec->a4 == 0)
		return false;
	if ((rec->a3 & (page_size - 1)) != 0 ||
	    (rec->a4 & (page_size - 1)) != 0 || rec->a3 < VMA_MAP ||
	    rec->a3 + rec->a4 > VMA_MAP + VMA_PAGES * page_size)
		BUG("prctl: a PR_SET_VMA draw named pages outside the pool mapping");
	return true;
}

/* A PR_SET_VMA draw names pages of a shared anonymous pool mapping with
 * a name the kernel takes, or clears it; the arm's probes are the one
 * out-of-range sub-op and a name ending in time but holding a character
 * the kernel refuses. */
static void set_vma_cases(void)
{
	static struct syscallrecord rec;
	unsigned int i, named = 0, taken = 0, cleared = 0;

	vma_pool_mapping(MAP_SHARED | MAP_ANONYMOUS, CHILD_ANON, false);
	for (i = 0; i < DRAWS; i++) {
		draw(&rec, PR_SET_VMA, false);
		if (rec.a2 != PR_SET_VMA_ANON_NAME && rec.a2 != 1)
			BUG("prctl: a PR_SET_VMA draw sent a sub-op past the probe");
		if (vma_range_named(&rec))
			named++;
		if (rec.a5 == 0) {
			cleared++;
		} else if (anon_name_takes((const char *) rec.a5)) {
			taken++;
		} else if (memchr((const char *) rec.a5, '\0', 80) == NULL) {
			BUG("prctl: a PR_SET_VMA name runs past what strndup_user() takes");
		}
		free((void *) rec.post_state);
	}
	if (named == 0 || taken == 0 || cleared == 0)
		BUG("prctl: PR_SET_VMA never named pages, sent a name the kernel takes, or cleared one");
}

/* heap_bounds_init() takes any writable private "[anon:...]" VMA for an
 * allocator's, so a private mapping is never named, nor a file mapping,
 * whose name the kernel refuses, nor a holed one, nor one past the
 * 32 bits a compat call reaches, nor anything with no mapping drawn. */
static void set_vma_unnamed_cases(void)
{
	static const struct {
		int flags;
		unsigned char type;
		bool holed, compat;
	} pools[] = {
		{ MAP_PRIVATE | MAP_ANONYMOUS, CHILD_ANON, false, false },
		{ MAP_SHARED, MMAPED_FILE, false, false },
		{ MAP_SHARED | MAP_ANONYMOUS, CHILD_ANON, true, false },
		{ MAP_SHARED | MAP_ANONYMOUS, CHILD_ANON, false, true },
	};
	static struct syscallrecord rec;
	unsigned int p, i;

	for (p = 0; p <= ARRAY_SIZE(pools); p++) {
		if (p < ARRAY_SIZE(pools))
			vma_pool_mapping(pools[p].flags, pools[p].type,
					 pools[p].holed);
		else
			fake_map_drawn = NULL;
		for (i = 0; i < DRAWS / 4; i++) {
			draw(&rec, PR_SET_VMA,
			     p < ARRAY_SIZE(pools) && pools[p].compat);
			if (vma_range_named(&rec))
				BUG("prctl: PR_SET_VMA named pages of a mapping it must leave alone");
			free((void *) rec.post_state);
		}
	}
	fake_map_drawn = NULL;
}

/* vet_final_prctl() holds a rewritten PR_SET_VMA to the pages its draw
 * named, and one with none, or another option rewritten to it, to an
 * empty range. */
static void set_vma_rewrites_refused(void)
{
	static struct syscallrecord rec;
	unsigned long end = VMA_MAP + VMA_PAGES * page_size;

	vma_pool_mapping(MAP_SHARED | MAP_ANONYMOUS, CHILD_ANON, false);
	for (;;) {
		draw(&rec, PR_SET_VMA, false);
		if (rec.a4 != 0)
			break;
		free((void *) rec.post_state);
	}
	if (validate_arg_coupling(&rec, rec.entry) != 0)
		BUG("prctl: the PR_SET_VMA the sanitiser built was refused");
	rec.a4 = page_size;
	if (validate_arg_coupling(&rec, rec.entry) != 0)
		BUG("prctl: a PR_SET_VMA cut to a page of its range was refused");
	rec.a3 = end;
	if (validate_arg_coupling(&rec, rec.entry) == 0)
		BUG("prctl: a PR_SET_VMA moved past its mapping was passed");
	rec.a3 = VMA_MAP;
	rec.a4 = end - VMA_MAP + page_size;
	if (validate_arg_coupling(&rec, rec.entry) == 0)
		BUG("prctl: a PR_SET_VMA grown past its mapping was passed");
	free((void *) rec.post_state);

	fake_map_drawn = NULL;
	draw(&rec, PR_SET_VMA, false);
	if (validate_arg_coupling(&rec, rec.entry) != 0)
		BUG("prctl: a PR_SET_VMA with an empty range was refused");
	rec.a3 = VMA_MAP;
	rec.a4 = page_size;
	if (validate_arg_coupling(&rec, rec.entry) == 0)
		BUG("prctl: a PR_SET_VMA drawn empty and rewritten to name pages was passed");
	free((void *) rec.post_state);

	draw(&rec, PR_MCE_KILL, false);
	rec.a1 = PR_SET_VMA;
	rec.a2 = PR_SET_VMA_ANON_NAME;
	rec.a3 = VMA_MAP;
	rec.a4 = 0;
	if (validate_arg_coupling(&rec, rec.entry) != 0)
		BUG("prctl: another option rewritten to an empty PR_SET_VMA was refused");
	rec.a4 = page_size;
	if (validate_arg_coupling(&rec, rec.entry) == 0)
		BUG("prctl: another option rewritten to a PR_SET_VMA naming pages was passed");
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
	zero_slot_cases();
	set_mm_cases();
	set_mm_rewrites_refused();
	set_vma_cases();
	set_vma_unnamed_cases();
	set_vma_rewrites_refused();
	fake_pid_draws = false;
}
