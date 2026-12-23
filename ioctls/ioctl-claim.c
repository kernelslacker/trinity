/*
 * Which of the registered groups claim an fd: each whose fd_test says the fd
 * is theirs, and the group that names its device node.  vfs_fd_test() claims
 * every node of the /dev pool, so a name tried only when no fd_test claimed
 * the fd would never reach the group that names a node from that pool, and
 * a group with an fd_test of its own would see it half the time: the name
 * claims beside the tests, and the caller draws among them.
 */

#include <string.h>
#include <sys/stat.h>

#include "files.h"
#include "ioctls.h"

int ioctl_group_claims(const struct ioctl_group *const *groups, int ngroups,
		       int fd, const struct stat *st,
		       int matches[IOCTL_GROUPS_MAX])
{
	const char *devname;
	int i, k, n = 0;
	size_t j;

	for (i = 0; i < ngroups; ++i) {
		if (groups[i]->fd_test && groups[i]->fd_test(fd, st) == 0)
			matches[n++] = i;
	}

	if (st->st_rdev == 0)
		return n;

	devname = map_dev(st->st_rdev, st->st_mode);
	if (!devname)
		return n;

	for (i = 0; i < ngroups; ++i) {
		switch (groups[i]->devtype) {
		case DEV_MISC:
			/* fall through. misc devices are char devices. */
		case DEV_CHAR:
			if (!S_ISCHR(st->st_mode))
				continue;
			break;
		case DEV_BLOCK:
			if (!S_ISBLK(st->st_mode))
				continue;
			break;
		default: break;
		}

		for (j = 0; j < groups[i]->devs_cnt; ++j) {
			if (strcmp(devname, groups[i]->devs[j]) != 0)
				continue;

			/* The first group that lists the name is the one. */
			for (k = 0; k < n; ++k)
				if (matches[k] == i)
					return n;
			matches[n++] = i;
			return n;
		}
	}

	return n;
}
