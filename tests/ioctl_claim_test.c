/*
 * Self-check for which groups claim an fd (ioctls/ioctl-claim.c): every
 * group whose fd_test says the fd is its own, and the group that names the
 * fd's device node.  vfs_fd_test() claims every node of the /dev pool, so a
 * node a name alone claims would never reach its group if the name were
 * tried only when no fd_test claimed the fd; it is a candidate beside the
 * rest, once, and a group an fd_test has claimed is not listed again.
 * /dev/null stands in for the node: its major is the kernel's "mem".  The
 * tty nodes come last, by the names map_dev() gives their majors.
 */

#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#include "debug.h"		/* BUG */
#include "fake_ioctls.h"	/* fake_ioctl_group */
#include "files.h"		/* parse_devices */
#include "ioctls.h"		/* struct ioctl_group */
#include "utils-macros.h"	/* ARRAY_SIZE */

static int claims_every_fd(int fd, const struct stat *st)
{
	(void)fd;
	(void)st;
	return 0;
}

static int claims_no_fd(int fd, const struct stat *st)
{
	(void)fd;
	(void)st;
	return -1;
}

static const char *const mem_devs[] = { "mem" };
static const char *const other_devs[] = { "no-such-driver" };

/* The vfs group: claims everything, names nothing. */
static const struct ioctl_group by_test = {
	.fd_test = claims_every_fd,
};
static const struct ioctl_group by_name = {
	.devtype = DEV_CHAR,
	.devs = mem_devs,
	.devs_cnt = ARRAY_SIZE(mem_devs),
};
/* The same device by name too, as loop's fd_test and name both are. */
static const struct ioctl_group by_both = {
	.devtype = DEV_CHAR,
	.devs = mem_devs,
	.devs_cnt = ARRAY_SIZE(mem_devs),
	.fd_test = claims_every_fd,
};
static const struct ioctl_group by_name_too = {
	.devtype = DEV_CHAR,
	.devs = mem_devs,
	.devs_cnt = ARRAY_SIZE(mem_devs),
};
static const struct ioctl_group other_name = {
	.devtype = DEV_CHAR,
	.devs = other_devs,
	.devs_cnt = ARRAY_SIZE(other_devs),
};
/* A block device of that name is not this char device. */
static const struct ioctl_group block_name = {
	.devtype = DEV_BLOCK,
	.devs = mem_devs,
	.devs_cnt = ARRAY_SIZE(mem_devs),
};
static const struct ioctl_group refuses = {
	.fd_test = claims_no_fd,
};

/* Claims of @groups on @fd, as a bitmask of their indices; @n is how many. */
static unsigned int claimed(const struct ioctl_group *const *groups, int ngroups,
			    int fd, unsigned int *n)
{
	int matches[IOCTL_GROUPS_MAX];
	unsigned int mask = 0;
	struct stat st;
	int i;

	if (fstat(fd, &st) != 0)
		BUG("ioctl claim: cannot stat the test fd");
	*n = (unsigned int) ioctl_group_claims(groups, ngroups, fd, &st, matches);
	for (i = 0; i < (int) *n; i++) {
		if (mask & (1u << matches[i]))
			BUG("ioctl claim: a group is claimed twice");
		mask |= 1u << matches[i];
	}
	return mask;
}

static void expect(const char *what, unsigned int got, unsigned int want,
		   unsigned int n)
{
	if (got == want && n == (unsigned int) __builtin_popcount(want))
		return;
	fprintf(stderr, "ioctl claim: %s: claimed %#x (%u), want %#x\n",
		what, got, n, want);
	BUG("ioctl claim: the wrong groups claimed the fd");
}

/*
 * /proc/devices lists the regions of majors 4 and 5 without their minors, so
 * map_dev() names a virtual console, a serial port, /dev/tty and the ptmx
 * master by minor, and the vt group lists those names: a node of any of them
 * reaches the group without the random group draw.
 */
static void tty_nodes_reach_the_vt_group(void)
{
	static const struct {
		unsigned int major, minor;
		const char *what;
	} nodes[] = {
		{ 4, 1, "a virtual console" },
		{ 4, 63, "the last virtual console" },
		{ 4, 64, "a serial port" },
		{ 5, 0, "/dev/tty" },
		{ 5, 2, "the ptmx master" },
	};
	const struct ioctl_group *vt = fake_ioctl_group("vt");
	size_t i;

	if (vt == NULL)
		BUG("ioctl claim: the vt group is not linked");
	for (i = 0; i < ARRAY_SIZE(nodes); i++) {
		struct stat st = {
			.st_mode = S_IFCHR | 0600,
			.st_rdev = makedev(nodes[i].major, nodes[i].minor),
		};
		int matches[IOCTL_GROUPS_MAX];

		if (ioctl_group_claims(&vt, 1, -1, &st, matches) != 1) {
			fprintf(stderr, "ioctl claim: %s (%u:%u) is not claimed by vt\n",
				nodes[i].what, nodes[i].major, nodes[i].minor);
			BUG("ioctl claim: a tty node does not reach the vt group");
		}
	}
}

void ioctl_claim_self_check(void);
void ioctl_claim_self_check(void)
{
	const struct ioctl_group *const mixed[] = {
		&by_test, &block_name, &by_name, &other_name, &refuses,
	};
	const struct ioctl_group *const names_only[] = { &by_name, &by_name_too };
	const struct ioctl_group *const both[] = { &by_both, &by_name_too };
	const struct ioctl_group *const nothing[] = { &other_name, &refuses };
	unsigned int n, mask;
	int node, file;

	tty_nodes_reach_the_vt_group();

	/* The names are the host's: /proc/devices names major 1 "mem". */
	if (map_dev(makedev(1, 3), S_IFCHR) == NULL)
		(void) parse_devices();
	if (map_dev(makedev(1, 3), S_IFCHR) == NULL ||
	    strcmp(map_dev(makedev(1, 3), S_IFCHR), "mem") != 0) {
		printf("(no \"mem\" in /proc/devices, skipped) ");
		return;
	}

	node = open("/dev/null", O_RDONLY);
	file = open("/proc/self/exe", O_RDONLY);
	if (node < 0 || file < 0)
		BUG("ioctl claim: cannot open the test fds");

	/* The node is claimed by the group that tests the fd and by the one
	 * that names it, and by no group that refuses it, names another
	 * driver or means a block device, which lists the name ahead of it. */
	mask = claimed(mixed, ARRAY_SIZE(mixed), node, &n);
	expect("a device node", mask, 0x5, n);

	/* With no group to test the fd, the name still claims it: once, and
	 * by the first group that lists it. */
	mask = claimed(names_only, ARRAY_SIZE(names_only), node, &n);
	expect("a device node only a name claims", mask, 0x1, n);

	/* A group that tests the fd and names it too is one claim, and the
	 * second group that lists the name is not added beside it. */
	mask = claimed(both, ARRAY_SIZE(both), node, &n);
	expect("a group that tests and names the node", mask, 0x1, n);

	/* A node nobody names, and one that refuses every test. */
	mask = claimed(nothing, ARRAY_SIZE(nothing), node, &n);
	expect("a node no group claims", mask, 0, n);

	/* A regular file has no device node: only the tests claim it. */
	mask = claimed(mixed, ARRAY_SIZE(mixed), file, &n);
	expect("a regular file", mask, 0x1, n);
	mask = claimed(names_only, ARRAY_SIZE(names_only), file, &n);
	expect("a regular file no test claims", mask, 0, n);

	close(node);
	close(file);
}
