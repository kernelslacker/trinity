/*
 * Self-check for execve's sanitiser: argv and envp are arrays of pointers
 * that count() (fs/exec.c) walks to a NULL, so each one the sanitiser
 * builds ends in one inside its own allocation, whatever its length.
 */

#include <malloc.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "child.h"		/* struct childdata */
#include "debug.h"		/* BUG */
#include "syscall.h"		/* struct syscallrecord */
#include "syscalls/syscalls.h"	/* syscall_execve */
#include "utils.h"		/* waitpid_eintr */

extern struct childdata *fake_this_child;	/* fake_shm.c */

/* Calls, over which nearly every count from 0 to 31 turns up. */
#define EXECVE_CALLS	200

/* 0 when every array @entry's sanitiser builds ends in a NULL inside its
 * allocation, else 1 for an argv without one and 2 for an envp.  The fake
 * allocator tracks nothing, so the call's buffers are freed by hand. */
static int unterminated(struct syscallentry *entry)
{
	static struct childdata child;
	unsigned int i, k;

	fake_this_child = &child;
	for (i = 0; i < EXECVE_CALLS; i++) {
		struct syscallrecord *rec = &child.syscall;
		void **arrays[2];

		memset(rec, 0, sizeof(*rec));
		rec->entry = entry;
		entry->sanitise(rec);
		arrays[0] = (void **) rec->a2;
		arrays[1] = (void **) rec->a3;
		for (k = 0; k < 2; k++) {
			size_t n = malloc_usable_size(arrays[k]) / sizeof(void *);
			size_t j;

			for (j = 0; j < n && arrays[k][j] != NULL; j++)
				free(arrays[k][j]);
			if (j == n)
				return 1 + (int) k;
			free(arrays[k]);
		}
		free((void *) rec->post_state);
	}
	return 0;
}

void execve_self_check(void);
void execve_self_check(void)
{
	int status;
	pid_t pid;

	/* In a child: the sanitiser points stdio at /dev/null first. */
	pid = fork();
	if (pid < 0)
		BUG("execve: fork failed");
	if (pid == 0) {
		struct syscallentry entry = syscall_execve;

		/* As table-copy.c stamps it, which picks the slots. */
		entry.is_execve = true;
		_exit(unterminated(&entry));
	}
	if (waitpid_eintr(pid, &status, 0) != pid)
		BUG("execve: cannot reap the sanitiser's child");
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
		BUG("execve: an argv or envp the sanitiser built has no NULL terminator");
}
