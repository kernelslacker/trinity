/*
 * The 1-in-N noisy-edge sampler (dispatch/syscall-exec.c): a sampled
 * call's window runs from just before its kcov enable to just after
 * kcov_collect() has folded its own trace into bucket_seen[], so the
 * per-syscall sum holds the call's own new edges as well as what its
 * siblings found meanwhile.  dispatch_extrafork_test.c holds the window
 * to the syscall the call was when the call rewrites its record.
 */

#include <stdbool.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/syscall.h>

#include "child.h"
#include "debug.h"		/* BUG */
#include "kcov.h"
#include "params.h"		/* frontier_noise_sample */
#include "syscall.h"

extern bool (*fake_syscall)(long number, const unsigned long a[6],
			    long *ret);	/* landlock_test.c */

#define NR	__NR_getppid

/* Edges a sibling finds while the sampled call is in the kernel. */
static bool sibling_finds_edges(long number, const unsigned long a[6],
				long *ret)
{
	(void) a;
	if (number != NR)
		return false;
	kcov_shm->coverage.edges_found += 3;
	*ret = 0;
	return true;
}

static void sampled_call(struct childdata *child, struct syscallentry *entry)
{
	child->syscall.nr = NR;
	child->syscall.do32bit = false;
	do_syscall(&child->syscall, entry, &child->kcov, child);
}

void noisy_sample_self_check(void);
void noisy_sample_self_check(void)
{
	struct syscallentry entry = { .name = "probe", .num_args = 0 };
	struct kcov_shared *saved_kcov = kcov_shm;
	unsigned int saved_n = frontier_noise_sample;
	struct kcov_per_syscall *ps;
	struct childdata *child;

	child = mmap(NULL, sizeof(*child), PROT_READ | PROT_WRITE,
		     MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	kcov_shm = calloc(1, sizeof(*kcov_shm));
	if (child == MAP_FAILED || kcov_shm == NULL)
		BUG("noisy sample: setup failed");
	child->fail_nth_fd = -1;
	child->op_type = CHILD_OP_SYSCALL;
	ps = &kcov_shm->per_syscall;
	fake_syscall = sibling_finds_edges;
	frontier_noise_sample = 1;

	/* The call's own five edges land after the syscall returns, when
	 * kcov_collect() walks its trace; the window takes them with the
	 * sibling's three. */
	sampled_call(child, &entry);
	kcov_shm->coverage.edges_found += 5;
	syscall_noisy_sample_finish();
	if (ps->per_syscall_edges_noisy[NR][0] != 8 ||
	    ps->per_syscall_noisy_samples[NR][0] != 1)
		BUG("noisy sample: the window missed the call's own edges");

	/* A close with no window open counts nothing. */
	syscall_noisy_sample_finish();
	if (ps->per_syscall_noisy_samples[NR][0] != 1)
		BUG("noisy sample: a close with no window open counted one");

	/* N == 0 samples nothing. */
	frontier_noise_sample = 0;
	sampled_call(child, &entry);
	syscall_noisy_sample_finish();
	if (ps->per_syscall_noisy_samples[NR][0] != 1)
		BUG("noisy sample: the sampler ran with N == 0");

	fake_syscall = NULL;
	frontier_noise_sample = saved_n;
	free(kcov_shm);
	kcov_shm = saved_kcov;
	munmap(child, sizeof(*child));
}
