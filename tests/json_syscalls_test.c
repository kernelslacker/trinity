/*
 * Self-check for the --stats-json syscalls array (stats/json/syscalls.c).
 * A biarch build's two tables give one number to different syscalls, so
 * each table's row carries its own ABI's EXTRA_FORK count, and one name to
 * a syscall's two ABIs, so each row says which ABI and number it is.
 */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "arch.h"		/* biarch, ARCH_IS_BIARCH */
#include "debug.h"		/* BUG */
#include "kcov.h"
#include "syscall.h"
#include "tables.h"

#include "stats/json/internal.h"

#define NR	3

static struct syscall_runtime native_rt = { .attempted = 1 };
static struct syscall_runtime compat_rt = { .attempted = 1 };
static struct syscallentry native_entry = {
	.name = "twin", .number = NR, .rt = &native_rt,
};
static struct syscallentry compat_entry = {
	.name = "twin", .number = NR, .rt = &compat_rt,
};
static const struct syscalltable native_table[NR + 1] = {
	[NR] = { .entry = &native_entry },
};
static const struct syscalltable compat_table[NR + 1] = {
	[NR] = { .entry = &compat_entry },
};

static const char want[] =
	"\"syscalls\":["
	"{\"name\":\"twin\",\"nr\":3,\"arch\":\"32\",\"attempted_calls\":1,"
	"\"kcov_calls\":0,\"successes\":0,\"failures\":0,"
	"\"extrafork_calls\":7,\"errnos\":{}},"
	"{\"name\":\"twin\",\"nr\":3,\"arch\":\"64\",\"attempted_calls\":1,"
	"\"kcov_calls\":0,\"successes\":0,\"failures\":0,"
	"\"extrafork_calls\":5,\"errnos\":{}}]";

/* The array as json_emit_syscalls_array() writes it to stdout. */
static void emit(char *json, size_t size)
{
	struct stat st;
	ssize_t n;
	int saved, fd;

	fd = memfd_create("json-syscalls", 0);
	if (fd < 0)
		BUG("json syscalls: memfd_create failed");
	fflush(stdout);
	saved = dup(STDOUT_FILENO);
	if (saved < 0 || dup2(fd, STDOUT_FILENO) < 0)
		BUG("json syscalls: cannot redirect stdout");
	json_emit_syscalls_array();
	fflush(stdout);
	dup2(saved, STDOUT_FILENO);
	close(saved);

	if (fstat(fd, &st) != 0 || (size_t)st.st_size >= size)
		BUG("json syscalls: the capture does not fit");
	n = pread(fd, json, (size_t)st.st_size, 0);
	if (n != st.st_size)
		BUG("json syscalls: cannot read back the capture");
	json[n] = '\0';
	close(fd);
}

void json_syscalls_self_check(void);
void json_syscalls_self_check(void)
{
	char json[1024];

#ifndef ARCH_IS_BIARCH
	/* A uniarch build has the one table. */
	return;
#endif
	kcov_shm = calloc(1, sizeof(*kcov_shm));
	if (kcov_shm == NULL)
		BUG("json syscalls: calloc failed");
	biarch = true;
	syscalls_64bit = native_table;
	syscalls_32bit = compat_table;
	max_nr_64bit_syscalls = NR + 1;
	max_nr_32bit_syscalls = NR + 1;

	/* The native syscall went through do_extrafork() five times and
	 * its twin in the compat table seven. */
	kcov_shm->per_syscall.per_syscall_extrafork_calls[NR][0] = 5;
	kcov_shm->per_syscall.per_syscall_extrafork_calls[NR][1] = 7;
	emit(json, sizeof(json));
	if (strcmp(json, want) != 0) {
		fprintf(stderr, "\n    json syscalls printed:\n%s\n", json);
		BUG("json syscalls: a row took its twin's EXTRA_FORK count or does not name its ABI");
	}

	/* Back to the empty uniarch tables fake_parent.c provides. */
	biarch = false;
	syscalls_64bit = NULL;
	syscalls_32bit = NULL;
	max_nr_64bit_syscalls = 0;
	max_nr_32bit_syscalls = 0;
	free(kcov_shm);
	kcov_shm = NULL;
}
