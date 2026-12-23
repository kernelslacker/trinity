/*
 * Self-check for the limits prlimit64 and setrlimit may change
 * (syscalls/process/prlimit64.c, setrlimit.c): check_prlimit_permission()
 * asks only for a uid/gid match, so only this process and its siblings
 * take new limits, and never a fragile one; the parent and every other pid
 * get a pure read, and setrlimit, always on this process, never sets a
 * fragile limit.  The sanitisers build the calls that way, and
 * validate_arg_coupling() holds a rewrite after them (chain substitution,
 * a RedQueen pin) to it, reading the pid as the kernel's pid_t and the
 * resource as its unsigned int.
 */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>

#include "arg_coupling.h"	/* validate_arg_coupling */
#include "debug.h"		/* BUG */
#include "pids.h"		/* mypid, mainpid, pids, EMPTY_PIDSLOT */
#include "sanitise.h"		/* get_writable_address */
#include "syscall.h"		/* struct syscallrecord */
#include "syscalls/syscalls.h"	/* syscall_prlimit64, syscall_setrlimit */
#include "utils-macros.h"	/* ARRAY_SIZE */

#include "kernel/resource.h"

extern unsigned int max_children;	/* fake_parent.c */

/* Pids no task of the test holds: a sibling in pids[], the parent, and one
 * that is neither. */
#define SIBLING		((pid_t) 0x7ffffff0)
#define PARENT		((pid_t) 0x7ffffff1)
#define FOREIGN		((pid_t) 0x7ffffff2)

static pid_t fake_pids[2] = { SIBLING, EMPTY_PIDSLOT };
static pid_t *saved_pids;
static unsigned int saved_max_children;
static pid_t saved_mainpid;

static void fake_fleet(void)
{
	saved_pids = pids;
	saved_max_children = max_children;
	saved_mainpid = mainpid;
	pids = fake_pids;
	max_children = ARRAY_SIZE(fake_pids);
	mainpid = PARENT;
}

static void real_fleet(void)
{
	pids = saved_pids;
	max_children = saved_max_children;
	mainpid = saved_mainpid;
}

static bool fragile(unsigned int resource)
{
	switch (resource) {
	case RLIMIT_CPU: case RLIMIT_NOFILE: case RLIMIT_AS: case RLIMIT_DATA:
	case RLIMIT_STACK: case RLIMIT_RSS: case RLIMIT_MEMLOCK:
		return true;
	default:
		return false;
	}
}

/* The sanitiser hands new limits only to this process and its siblings,
 * never a fragile one, and leaves new_rlim NULL for the parent and any
 * other pid; every call it builds passes the validator. */
static void prlimit64_sanitiser_sets_only_own_limits(void)
{
	const pid_t targets[] = { 0, mypid(), SIBLING, PARENT, FOREIGN };
	unsigned int i, sets = 0, reads = 0;

	for (i = 0; i < 4000; i++) {
		struct syscallrecord rec;
		pid_t pid;

		memset(&rec, 0, sizeof(rec));
		rec.a1 = (unsigned long) targets[i % ARRAY_SIZE(targets)];
		rec.a2 = RLIMIT_FSIZE;
		rec.a4 = (unsigned long) get_writable_address(sizeof(struct rlimit64));
		syscall_prlimit64.sanitise(&rec);
		pid = (pid_t) rec.a1;
		if (rec.a3 != 0) {
			if (pid != 0 && pid != mypid() && pid != SIBLING) {
				fprintf(stderr, "prlimit64: pid %d\n", (int) pid);
				BUG("prlimit64: the sanitiser set limits of a pid not ours");
			}
			if (fragile((unsigned int) rec.a2))
				BUG("prlimit64: the sanitiser set a fragile limit of ours");
			sets++;
		} else {
			reads++;
		}
		if (validate_arg_coupling(&rec, &syscall_prlimit64) != 0)
			BUG("prlimit64: a call the sanitiser built was refused");
		free((void *) rec.post_state);
	}
	if (sets == 0 || reads == 0)
		BUG("prlimit64: the sanitiser built no new limits, or no read");
}

/* A rewrite onto the parent, another pid or a fragile resource of ours is
 * refused when it would set a limit, and passed as a read. */
static void prlimit64_rewrites_held(void)
{
	static struct rlimit64 limit = { 0, 0 };
	const struct {
		const char *name;
		unsigned long pid, resource;
		bool set, refused;
	} cases[] = {
		{ "parent's FSIZE", (unsigned long) PARENT, RLIMIT_FSIZE, true, true },
		{ "parent's NPROC", (unsigned long) PARENT, RLIMIT_NPROC, true, true },
		{ "parent's FSIZE, pid high bits",
		  (1UL << 32) | (unsigned int) PARENT, RLIMIT_FSIZE, true, true },
		{ "parent's FSIZE, read", (unsigned long) PARENT, RLIMIT_FSIZE,
		  false, false },
		{ "foreign CORE", (unsigned long) FOREIGN, RLIMIT_CORE, true, true },
		{ "foreign CPU, read", (unsigned long) FOREIGN, RLIMIT_CPU,
		  false, false },
		{ "own FSIZE", 0, RLIMIT_FSIZE, true, false },
		{ "own CORE, by pid", (unsigned long) mypid(), RLIMIT_CORE,
		  true, false },
		{ "own CORE, pid high bits", 1UL << 32, RLIMIT_CORE, true, false },
		{ "own CPU", 0, RLIMIT_CPU, true, true },
		{ "own NOFILE, resource high bits", 0,
		  (1UL << 32) | RLIMIT_NOFILE, true, true },
		{ "sibling's CORE", (unsigned long) SIBLING, RLIMIT_CORE,
		  true, false },
		{ "sibling's AS", (unsigned long) SIBLING, RLIMIT_AS, true, true },
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		struct syscallrecord rec;

		memset(&rec, 0, sizeof(rec));
		rec.a1 = cases[i].pid;
		rec.a2 = cases[i].resource;
		rec.a3 = cases[i].set ? (unsigned long) &limit : 0;
		if ((validate_arg_coupling(&rec, &syscall_prlimit64) != 0) !=
		    cases[i].refused) {
			fprintf(stderr, "prlimit64: %s\n", cases[i].name);
			BUG(cases[i].refused ?
			    "prlimit64: a rewrite setting a limit not ours to set was passed" :
			    "prlimit64: a rewrite within what may be set was refused");
		}
	}
}

/* setrlimit's calls all pass, and a rewrite onto a fragile resource is
 * refused. */
static void setrlimit_rewrites_held(void)
{
	static struct rlimit limit = { 0, 0 };
	const struct {
		unsigned long resource;
		bool refused;
	} cases[] = {
		{ RLIMIT_FSIZE, false },
		{ RLIMIT_CORE, false },
		{ RLIMIT_NOFILE, true },
		{ RLIMIT_MEMLOCK, true },
		{ (1UL << 32) | RLIMIT_CPU, true },
	};
	unsigned int i;

	for (i = 0; i < 2000; i++) {
		struct syscallrecord rec;

		memset(&rec, 0, sizeof(rec));
		rec.a1 = RLIMIT_CPU;
		syscall_setrlimit.sanitise(&rec);
		if (validate_arg_coupling(&rec, &syscall_setrlimit) != 0)
			BUG("setrlimit: a call the sanitiser built was refused");
	}

	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		struct syscallrecord rec;

		memset(&rec, 0, sizeof(rec));
		rec.a1 = cases[i].resource;
		rec.a2 = (unsigned long) &limit;
		if ((validate_arg_coupling(&rec, &syscall_setrlimit) != 0) !=
		    cases[i].refused) {
			fprintf(stderr, "setrlimit: resource %#lx\n",
				cases[i].resource);
			BUG(cases[i].refused ?
			    "setrlimit: a rewrite onto a fragile resource was passed" :
			    "setrlimit: a rewrite onto a resource the harness runs under was refused");
		}
	}
}

void prlimit_self_check(void);
void prlimit_self_check(void)
{
	fake_fleet();
	prlimit64_sanitiser_sets_only_own_limits();
	prlimit64_rewrites_held();
	real_fleet();
	setrlimit_rewrites_held();
}
