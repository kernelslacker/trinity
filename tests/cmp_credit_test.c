/*
 * The cmp-hint credit drains (cmp_hints/credit.c) walk the consumed stash
 * up to the count the child's childdata carries.  childdata is shared
 * memory a wild kernel write can reach, so no drain may trust a count past
 * the stash's CMP_HINT_CONSUMED_STASH_MAX entries.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include "child.h"
#include "cmp_hints.h"
#include "debug.h"		/* BUG */
#include "kcov.h"
#include "utils.h"		/* waitpid_eintr */

extern struct childdata *fake_this_child;	/* fake_shm.c */

static const char *const drain_names[] = {
	"cmp_hints_feedback_credit_pc",
	"cmp_hints_feedback_credit_cmp_novelty",
	"cmp_hints_feedback_credit_transition",
	"cmp_hints_feedback_credit_corpus_save",
};

static void run_drain(unsigned int which)
{
	switch (which) {
	case 0:
		cmp_hints_feedback_credit_pc(true);
		break;
	case 1:
		cmp_hints_feedback_credit_cmp_novelty();
		break;
	case 2:
		cmp_hints_feedback_credit_transition();
		break;
	default:
		cmp_hints_feedback_credit_corpus_save();
		break;
	}
}

void cmp_credit_self_check(void);
void cmp_credit_self_check(void)
{
	struct kcov_shared *saved_kcov = kcov_shm;
	size_t page = (size_t)getpagesize();
	size_t span = (sizeof(struct childdata) + page - 1) / page * page;
	struct childdata *child;
	unsigned int which;
	char *map;

	/* A childdata whose end abuts a PROT_NONE page, so a drain that
	 * walks off the end of the struct faults instead of crediting
	 * from whatever follows it. */
	map = mmap(NULL, span + page, PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (map == MAP_FAILED)
		BUG("cmp credit: cannot map a guarded childdata");
	if (mprotect(map + span, page, PROT_NONE) != 0)
		BUG("cmp credit: cannot seal the guard page");
	child = (struct childdata *)((uintptr_t)(map + span -
						 sizeof(struct childdata)) &
				     ~((uintptr_t)_Alignof(struct childdata) - 1));

	kcov_shm = calloc(1, sizeof(*kcov_shm));
	if (kcov_shm == NULL)
		BUG("cmp credit: calloc failed");

	/* A scribbled count each drain must hold to the stash: one that
	 * trusted it would read on into the guard page.  Each drain runs
	 * in a child so a fault names the drain. */
	for (which = 0; which < 4; which++) {
		int status;
		pid_t pid = fork();

		if (pid < 0)
			BUG("cmp credit: fork failed");
		if (pid == 0) {
			fake_this_child = child;
			child->cmp_hints_consumed_count = 1U << 20;
			run_drain(which);
			_exit(0);
		}
		if (waitpid_eintr(pid, &status, 0) != pid)
			BUG("cmp credit: lost the drain's child");
		if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
			fprintf(stderr, "\n    cmp credit: %s walked past the stash",
				drain_names[which]);
			BUG("cmp credit: a drain trusted a scribbled stash count");
		}
	}

	free(kcov_shm);
	kcov_shm = saved_kcov;
	munmap(map, span + page);
}
