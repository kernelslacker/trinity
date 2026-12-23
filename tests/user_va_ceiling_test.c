/*
 * Self-check for the user-VA ceiling (probe_user_va_ceiling(),
 * utils/utils.c) the pointer gates bound their band with: the top of the
 * [stack] VMA rounded up to a power of two, DEFAULT_MAP_WINDOW, 2^47 on
 * x86-64 and 2^48 on a stock arm64 kernel, where the stack and every
 * top-down mmap lie above 2^47.  Under a 2^48 ceiling a pointer between
 * 2^47 and 2^48 keeps its shape and its label, and one above does not;
 * under the 2^47 default the same pointer is a kernel address.  The probe
 * reads a staged /proc/self/maps through alg_restrict_test.c's fopen().
 */

#include <stdio.h>
#include <string.h>

#include "breadcrumb_ring.h"	/* corrupt_ptr_label */
#include "debug.h"		/* BUG */
#include "utils-alloc.h"	/* user_va_ceiling, is_corrupt_ptr_shape */

extern const char *fake_fopen_path, *fake_fopen_text;	/* alg_restrict_test.c */

/* An arm64 mapping between 2^47 and 2^48, where its stack lies. */
#define HIGH_MAPPING	0xffff8a2c0000UL

static void probe_staged(const char *maps)
{
	fake_fopen_path = "/proc/self/maps";
	fake_fopen_text = maps;
	probe_user_va_ceiling();
	if (fake_fopen_text != NULL)
		BUG("user VA ceiling: the probe did not read the staged maps");
}

static void probe_reads_the_stack(void)
{
	static const char x86_64[] =
		"55d0c0000000-55d0c0021000 r--p 00000000 08:01 1234 /usr/bin/trinity\n"
		"7ffd5a3d1000-7ffd5a3f2000 rw-p 00000000 00:00 0 [stack]\n"
		"ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0 [vsyscall]\n";
	static const char arm64[] =
		"aaaad0000000-aaaad0021000 r-xp 00000000 08:01 1234 /usr/bin/trinity\n"
		"ffff8a2c0000-ffff8a2e0000 rw-p 00000000 00:00 0\n"
		"fffff7fde000-fffff7fff000 rw-p 00000000 00:00 0 [stack]\n";
	static const char no_stack[] =
		"7f0000000000-7f0000001000 rw-p 00000000 00:00 0\n";

	probe_staged(arm64);
	if (user_va_ceiling != 1UL << 48)
		BUG("user VA ceiling: an arm64 stack below 2^48 gave another ceiling");
	user_va_ceiling = 1UL << 40;
	probe_staged(x86_64);
	if (user_va_ceiling != 1UL << 47)
		BUG("user VA ceiling: an x86-64 stack below 2^47 gave another ceiling");
	user_va_ceiling = 1UL << 40;
	probe_staged(no_stack);
	if (user_va_ceiling != 1UL << 40)
		BUG("user VA ceiling: maps with no [stack] moved the ceiling");
}

static void band_follows_the_ceiling(void)
{
	user_va_ceiling = 1UL << 48;
	if (is_corrupt_ptr_shape((const void *) HIGH_MAPPING))
		BUG("user VA ceiling: a pointer below a 2^48 ceiling was called corrupt");
	if (strcmp(corrupt_ptr_label(HIGH_MAPPING), "heap-shaped") != 0)
		BUG("user VA ceiling: a pointer below a 2^48 ceiling was labelled a kernel address");
	if (!is_corrupt_ptr_shape((const void *) (1UL << 48)))
		BUG("user VA ceiling: a pointer at a 2^48 ceiling kept its shape");
	if (strcmp(corrupt_ptr_label(1UL << 48), "kernel-VA") != 0)
		BUG("user VA ceiling: a pointer at a 2^48 ceiling was not labelled a kernel address");

	user_va_ceiling = 1UL << 47;
	if (!is_corrupt_ptr_shape((const void *) HIGH_MAPPING))
		BUG("user VA ceiling: a pointer above the 2^47 default kept its shape");
	if (strcmp(corrupt_ptr_label(HIGH_MAPPING), "kernel-VA") != 0)
		BUG("user VA ceiling: a pointer above the 2^47 default was not labelled a kernel address");
}

void user_va_ceiling_self_check(void);
void user_va_ceiling_self_check(void)
{
	probe_reads_the_stack();
	band_follows_the_ceiling();
	/* The default the rest of the binary's tests run under. */
	user_va_ceiling = 1UL << 47;
}
