/*
 * Self-check for map_dev() (args/pools/devices.c): st_rdev as stat() reports
 * it carries a minor's bits 8 to 19 above the major, so a device with a
 * minor of 256 or more, as every dynamic misc device is since v6.2 and
 * loop256 or sdq are, has to be named like one of minor 0, not read as
 * a device of a major nobody registered.  Majors 4 and 5 hold several
 * regions that /proc/devices lists without their minors, so those are named
 * by minor.  It runs over the host's /proc/devices and /proc/misc as
 * parse_devices() reads them.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <linux/major.h>

#include "debug.h"		/* BUG */
#include "files.h"		/* map_dev */
#include "utils-macros.h"	/* ARRAY_SIZE */

#define MAX_MAJOR	511

static bool same_name(const char *a, const char *b)
{
	if (a == NULL || b == NULL)
		return a == b;
	return strcmp(a, b) == 0;
}

/* What map_dev() names for a block or non-misc, non-tty char device is the
 * major's alone, whatever the minor. */
static unsigned int named_whatever_the_minor(void)
{
	static const unsigned int minors[] = {
		1, 255, 256, 257, 4096, 0xfffff,
	};
	static const mode_t kinds[] = { S_IFBLK, S_IFCHR };
	unsigned int major, named = 0;
	size_t k, m;

	for (major = 1; major <= MAX_MAJOR; major++) {
		for (k = 0; k < ARRAY_SIZE(kinds); k++) {
			const char *want;

			if (kinds[k] == S_IFCHR && (major == MISC_MAJOR ||
			    major == TTY_MAJOR || major == TTYAUX_MAJOR))
				continue;
			want = map_dev(makedev(major, 0), kinds[k]);
			if (want != NULL)
				named++;
			for (m = 0; m < ARRAY_SIZE(minors); m++) {
				const char *got = map_dev(makedev(major, minors[m]),
							  kinds[k]);

				if (same_name(got, want))
					continue;
				fprintf(stderr, "%s %u:%u is %s, %u:0 is %s\n",
					kinds[k] == S_IFBLK ? "block" : "char",
					major, minors[m], got ? got : "unnamed",
					major, want ? want : "unnamed");
				BUG("devices: the name of a device depends on its minor");
			}
		}
	}
	return named;
}

/*
 * /proc/devices lists the regions of major 4 as "/dev/vc/0", "tty" and
 * "ttyS", and of major 5 as "/dev/tty", "/dev/console" and "/dev/ptmx", in
 * the order of their minors and without them: 4:0, 4:1 to 4:63 and 4:64 up,
 * and 5:0, 5:1 and 5:2.  The first of a major's names would name every
 * virtual console, serial port and ptmx master after one of them, so the
 * names are the ones the tty layer registers for each minor.
 */
static void tty_regions_are_named_by_minor(void)
{
	static const struct {
		unsigned int major, minor;
		const char *name;
	} regions[] = {
		{ TTY_MAJOR, 0, "vc/0" },
		{ TTY_MAJOR, 1, "tty" },
		{ TTY_MAJOR, 63, "tty" },
		{ TTY_MAJOR, 64, "ttyS" },
		{ TTY_MAJOR, 255, "ttyS" },
		{ TTYAUX_MAJOR, 0, "tty" },
		{ TTYAUX_MAJOR, 1, "console" },
		{ TTYAUX_MAJOR, 2, "ptmx" },
	};
	size_t i;

	for (i = 0; i < ARRAY_SIZE(regions); i++) {
		const char *got = map_dev(makedev(regions[i].major,
						  regions[i].minor), S_IFCHR);

		if (same_name(got, regions[i].name))
			continue;
		fprintf(stderr, "char %u:%u is %s, want %s\n", regions[i].major,
			regions[i].minor, got ? got : "unnamed", regions[i].name);
		BUG("devices: a tty region is not named for its minor");
	}
}

/* Every device /proc/misc lists is named as it lists it. */
static void misc_devices_are_named(void)
{
	char *line = NULL;
	size_t n = 0;
	FILE *fp;

	fp = fopen("/proc/misc", "r");
	if (fp == NULL) {
		printf("(no /proc/misc, misc names skipped) ");
		return;
	}
	while (getline(&line, &n, fp) >= 0) {
		const char *got;
		unsigned int minor;
		char *name = NULL;

		if (sscanf(line, "%u %ms", &minor, &name) != 2) {
			free(name);
			continue;
		}
		got = map_dev(makedev(MISC_MAJOR, minor), S_IFCHR);
		if (!same_name(got, name)) {
			fprintf(stderr, "misc minor %u is %s, /proc/misc says %s\n",
				minor, got ? got : "unnamed", name);
			BUG("devices: a misc device is not named as /proc/misc has it");
		}
		free(name);
	}
	free(line);
	fclose(fp);
}

void devices_self_check(void);
void devices_self_check(void)
{
	if (!parse_devices()) {
		printf("(/proc/devices or /proc/misc unreadable, skipped) ");
		return;
	}
	if (named_whatever_the_minor() == 0)
		BUG("devices: /proc/devices named no device at all");
	tty_regions_are_named_by_minor();
	misc_devices_are_named();
}
