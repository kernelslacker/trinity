/*
 * Routines for parsing /proc/devices for use by the ioctl fuzzer.
 */
#include <stdbool.h>
#include <sys/stat.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <linux/major.h>
#include "files.h"
#include "trinity.h"


static struct {
	int major;
	int minor;
	const char *name;
} *block_devs, *char_devs, *misc_devs;

static size_t bldevs, chrdevs, miscdevs;

static bool parse_proc_devices(void)
{
	FILE *fp;
	char *p, *name, *line = NULL;
	size_t n = 0;
	int block, major;
	void *new;
	bool success = true;

	fp = fopen("/proc/devices", "r");
	if (!fp)
		return false;

	block = 0;

	while (getline(&line, &n, fp) >= 0) {
		if (strcmp("Block devices:\n", line) == 0)
			block = 1;
		else if (strcmp("Character devices:\n", line) == 0)
			block = 0;
		else if (sscanf(line, "%d %*s", &major) == 1) {
			if ((p = strchr(line, '\n')) != NULL)
				*p = 0;
			if ((p = strrchr(line, ' ')) == NULL)
				continue;
			p++;
			if (*p == '\0')
				continue;
			name = strdup(p);
			if (!name)
				continue;

			if (block) {
				new = realloc(block_devs, (bldevs+1)*sizeof(*block_devs));
				if (!new) {
					free(name);
					success = false;
					break;
				}
				block_devs = new;
				block_devs[bldevs].major = major;
				block_devs[bldevs].minor = 0;
				block_devs[bldevs].name = name;
				bldevs++;
			} else {
				new = realloc(char_devs, (chrdevs+1)*sizeof(*char_devs));
				if (!new) {
					free(name);
					success = false;
					break;
				}
				char_devs = new;
				char_devs[chrdevs].major = major;
				char_devs[chrdevs].minor = 0;
				char_devs[chrdevs].name = name;
				chrdevs++;
			}
		}
	}

	fclose(fp);
	free(line);
	return success;
}

static bool parse_proc_misc(void)
{
	FILE *fp;
	char *line = NULL;
	size_t n = 0;
	char *name;
	int minor;
	void *new;
	bool success = true;

	fp = fopen("/proc/misc", "r");
	if (!fp)
		return false;

	while (getline(&line, &n, fp) >= 0) {
		name = NULL;
		if (sscanf(line, "%d %ms", &minor, &name) != 2) {
			free(name);
			continue;
		}
		new = realloc(misc_devs, (miscdevs+1)*sizeof(*misc_devs));
		if (!new) {
			free(name);
			success = false;
			break;
		}
		misc_devs = new;
		misc_devs[miscdevs].major = 0;
		misc_devs[miscdevs].minor = minor;
		misc_devs[miscdevs].name = name;
		miscdevs++;
	}

	fclose(fp);
	free(line);
	return success;
}

bool parse_devices(void)
{
	bool success = true;

	if (!parse_proc_devices()) {
		output(0, "Warning: failed to fully parse /proc/devices\n");
		success = false;
	}
	if (!parse_proc_misc()) {
		output(0, "Warning: failed to fully parse /proc/misc\n");
		success = false;
	}

	output(2, "Parsed %zu char devices, %zu block devices, %zu misc devices.\n",
			chrdevs, bldevs, miscdevs);
	return success;
}

/*
 * /proc/devices lists the regions registered under one major without their
 * minors, and the tty majors hold several: major 4 is "/dev/vc/0" (4:0),
 * "tty" (4:1 to 4:63) and "ttyS" (4:64 up), major 5 "/dev/tty", "/dev/console"
 * and "/dev/ptmx" (5:0, 5:1 and 5:2).  Naming a node after the first of
 * its major's lines would call every virtual console, serial port and ptmx
 * master "/dev/vc/0" or "/dev/tty", and none of them would match the name
 * the vt group lists.  These are the names the tty layer registers each
 * region under (drivers/tty/vt/vt.c, tty_io.c, pty.c and serial/8250), minus
 * the "/dev/" four of them carry.
 */
static const char *tty_region_name(int major, int minor)
{
	if (major == TTY_MAJOR) {
		if (minor == 0)
			return "vc/0";
		return minor < 64 ? "tty" : "ttyS";
	} else if (major == TTYAUX_MAJOR) {
		switch (minor) {
		case 0: return "tty";
		case 1: return "console";
		case 2: return "ptmx";
		}
	}
	return NULL;
}

const char *map_dev(dev_t st_rdev, mode_t st_mode)
{
	const char *name;
	int major, minor;
	size_t i;

	major = major(st_rdev);
	minor = minor(st_rdev);

	if (S_ISCHR(st_mode)) {
		name = tty_region_name(major, minor);
		if (name != NULL)
			return name;
		for (i = 0; i < chrdevs; ++i) {
			if (char_devs[i].major == major) {
				if (strcmp(char_devs[i].name, "misc") == 0) {
					size_t j;

					for (j = 0; j < miscdevs; ++j)
						if (misc_devs[j].minor == minor)
							return misc_devs[j].name;
				} else
					return char_devs[i].name;
			}
		}
	} else if (S_ISBLK(st_mode)) {
		for (i = 0; i < bldevs; ++i) {
			if (block_devs[i].major == major)
				return block_devs[i].name;
		}
	}

	return NULL;
}
