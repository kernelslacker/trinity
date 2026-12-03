/*
 * Self-check for remote_adaptive_decide() (random_syscall/
 * remote-adaptive.c).  A biarch build's two tables give one number to
 * different syscalls, so the remote-mode verdict on one must come from
 * its own ABI's local and remote samples: a twin's remote edges must not
 * keep a syscall whose remote samples never yielded on the remote fd,
 * nor a twin's local yield hold back a promote the syscall earned.
 */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "debug.h"		/* BUG */
#include "kcov.h"
#include "random_syscall/strategy-accounting-internal.h"	/* remote_adaptive_decide */
#include "shm.h"
#include "strategy.h"		/* PLATEAU_HYPOTHESIS_NONE */
#include "syscall.h"		/* struct syscallentry, KCOV_REMOTE_HEAVY */

#define NR	3

static void set_samples(bool do32, unsigned long lcalls, unsigned long ledgec,
			unsigned long rcalls, unsigned long redgec)
{
	struct kcov_pc_ctx *pc = &kcov_shm->pc_ctx;

	pc->local_pc_calls[NR][do32] = lcalls;
	pc->local_pc_edge_calls[NR][do32] = ledgec;
	pc->remote_pc_calls[NR][do32] = rcalls;
	pc->remote_pc_edge_calls[NR][do32] = redgec;
}

static void check_mode(struct syscallentry *entry, bool static_remote,
		       bool do32, bool want, const char *what)
{
	bool got = remote_adaptive_decide(NR, do32, entry, static_remote);

	if (got != want) {
		fprintf(stderr, "\n    remote adaptive: %s: remote_mode %d, want %d",
			what, got, want);
		BUG("remote adaptive: one ABI's samples decided its twin");
	}
}

void remote_adaptive_self_check(void);
void remote_adaptive_self_check(void)
{
	struct syscallentry heavy = { .name = "heavy", .flags = KCOV_REMOTE_HEAVY };
	struct syscallentry plain = { .name = "plain" };

	kcov_shm = calloc(1, sizeof(*kcov_shm));
	if (kcov_shm == NULL)
		BUG("remote adaptive: calloc failed");

	/* No plateau, so no plateau-forced remote mode either. */
	__atomic_store_n(&shm->plateau_current_hypothesis,
			 PLATEAU_HYPOTHESIS_NONE, __ATOMIC_RELAXED);

	/* The native HEAVY syscall's remote samples never found an edge,
	 * so it goes local; its twin's did, so it stays remote. */
	set_samples(false, 0, 0, REMOTE_ADAPTIVE_MIN_REMOTE_CALLS, 0);
	set_samples(true, 0, 0, REMOTE_ADAPTIVE_MIN_REMOTE_CALLS, 100);
	check_mode(&heavy, true, false, false, "dead native beside a yielding twin");
	check_mode(&heavy, true, true, true, "yielding compat beside a dead twin");

	/* The native plain syscall's remote rate, 1 in 8, beats its local
	 * 1 in 64 by far more than the margin; its twin finds an edge on
	 * every local call, which only the twin's verdict may weigh. */
	memset(kcov_shm, 0, sizeof(*kcov_shm));
	set_samples(false, 1024, 16, 1024, 128);
	set_samples(true, 1024, 1024, 1024, 128);
	check_mode(&plain, false, false, true, "promote beside a locally rich twin");
	check_mode(&plain, false, true, false, "locally rich compat syscall");

	free(kcov_shm);
	kcov_shm = NULL;
}
