/*
 * Self-check for the pagemap_wp_scan childop, with the kernel's side stood in
 * for: the userfaultfd syscall hands out an fd on /dev/null, the userfaultfd
 * ioctls answer from the arm under test, and the scan is recorded and
 * answered by a hook.  Whichever step ends the run, the calls it made are
 * the ones it scored, it unregistered only a range it registered, and it left
 * no fd and no mapping behind.  When every step answers, the range it
 * registers, scans and unregisters is the one mapping, scanned with
 * PM_SCAN_WP_MATCHING.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "arch.h"		/* page_size */
#include "child.h"
#include "debug.h"		/* BUG */
#include "fd.h"			/* open_owner_only */
#include "shm.h"
#include "utils-macros.h"	/* ARRAY_SIZE */

#include "kernel/fs.h"
#include "kernel/userfaultfd.h"

extern unsigned long fake_direct_syscalls[];		/* canary_path_test.c */
extern unsigned int open_fd_count(void);		/* xattr_thrash_test.c */
extern int (*fake_ioctl_hook)(int fd, unsigned long request,
			      void *arg);		/* procfs_self_test.c */
extern int (*fake_pagemap_scan_hook)(int fd,
				     struct pm_scan_arg *arg);	/* procfs_self_test.c */
extern bool (*fake_syscall)(long number, const unsigned long a[6],
			    long *ret);			/* landlock_test.c */

/* The step the run is let get as far as. */
enum arm {
	NO_USERFAULTFD,		/* userfaultfd() refused */
	API_REFUSED,		/* UFFDIO_API fails */
	NO_WP_ASYNC,		/* UFFDIO_API answers without WP_ASYNC */
	REGISTER_REFUSED,	/* UFFDIO_REGISTER fails */
	ALL_ANSWERED,		/* up to the scan, and the cleanup after it */
};

static enum arm arm;
static int fake_uffd;
static struct childdata fake_child;

/* What the hooks saw: the ioctls in order, and their arguments. */
static unsigned long seen[8];
static unsigned int nr_seen;
static struct uffdio_register registered;
static struct uffdio_range unregistered;
static struct pm_scan_arg scanned;
static int registered_on, scanned_on, unregistered_on;
static bool scanned_own_pagemap;

static void note(unsigned long request)
{
	if (nr_seen == ARRAY_SIZE(seen))
		BUG("pagemap wp scan: more ioctls than the childop has steps");
	seen[nr_seen++] = request;
}

static bool uffd_syscall(long number, const unsigned long a[6], long *ret)
{
	(void)a;
	if (number != SYS_userfaultfd)
		return false;
	if (arm == NO_USERFAULTFD) {
		*ret = -EPERM;
		return true;
	}
	fake_uffd = open("/dev/null", O_RDWR | O_CLOEXEC);
	if (fake_uffd < 0)
		BUG("pagemap wp scan: cannot open the stand-in for a userfaultfd");
	*ret = fake_uffd;
	return true;
}

static int uffd_ioctl(int fd, unsigned long request, void *arg)
{
	switch (request) {
	case USERFAULTFD_IOC_NEW:	/* the /dev/userfaultfd fallback */
		errno = EPERM;
		return -1;
	case UFFDIO_API:
		note(request);
		if (arm == API_REFUSED) {
			errno = EPERM;
			return -1;
		}
		((struct uffdio_api *)arg)->features =
			arm == NO_WP_ASYNC ? 0 : UFFD_FEATURE_WP_ASYNC;
		return 0;
	case UFFDIO_REGISTER:
		note(request);
		memcpy(&registered, arg, sizeof(registered));
		registered_on = fd;
		if (arm == REGISTER_REFUSED) {
			errno = EINVAL;
			return -1;
		}
		return 0;
	case UFFDIO_UNREGISTER:
		note(request);
		memcpy(&unregistered, arg, sizeof(unregistered));
		unregistered_on = fd;
		return 0;
	default:
		BUG("pagemap wp scan: an ioctl the childop has no step for");
	}
	return -1;
}

static int scan_answer(int fd, struct pm_scan_arg *arg)
{
	struct stat held, own;

	note(PAGEMAP_SCAN);
	scanned = *arg;
	scanned_on = fd;
	scanned_own_pagemap = fstat(fd, &held) == 0 &&
			      stat("/proc/self/pagemap", &own) == 0 &&
			      held.st_dev == own.st_dev &&
			      held.st_ino == own.st_ino;
	return 0;
}

/* Bytes the process has mapped, from /proc/self/maps, which a run must
 * leave as it found them: the lines would not do, as a leaked anonymous
 * mapping merges with its neighbour. */
static unsigned long mapped_bytes(void)
{
	static char buf[1 << 18];
	unsigned long total = 0;
	ssize_t n, used = 0;
	char *line, *end;
	int fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);

	if (fd < 0)
		BUG("pagemap wp scan: cannot read the process's mappings");
	while ((n = read(fd, buf + used, sizeof(buf) - 1 - (size_t)used)) > 0)
		used += n;
	close(fd);
	if (n < 0 || used == sizeof(buf) - 1)
		BUG("pagemap wp scan: the process's mappings do not fit the buffer");
	buf[used] = '\0';

	for (line = buf; *line != '\0'; line = end + 1) {
		unsigned long lo, hi;
		char *dash;

		end = strchr(line, '\n');
		if (end == NULL)
			break;
		lo = strtoul(line, &dash, 16);
		hi = strtoul(dash + 1, NULL, 16);
		total += hi - lo;
	}
	return total;
}

/*
 * Run the childop up to @arm, and hold it to the calls it made: it saw
 * @steps, in order, scored @calls syscalls, and left the fds and mappings
 * as they were.
 */
static void run_arm(enum arm which, const unsigned long *steps,
		    unsigned int nr_steps, unsigned long calls)
{
	const enum child_op_type op = CHILD_OP_PAGEMAP_WP_SCAN;
	const unsigned long scored = fake_direct_syscalls[op];
	unsigned long maps;
	unsigned int fds, i;

	arm = which;
	nr_seen = 0;
	fake_uffd = -1;
	scanned_own_pagemap = false;
	fake_child.op_type = op;

	fds = open_fd_count();
	maps = mapped_bytes();
	if (!pagemap_wp_scan(&fake_child))
		BUG("pagemap wp scan: a run ended the child");
	if (mapped_bytes() != maps)
		BUG("pagemap wp scan: a run left a mapping behind or took one away");
	if (open_fd_count() != fds)
		BUG("pagemap wp scan: a run left an fd open");

	if (nr_seen != nr_steps)
		BUG("pagemap wp scan: the run took other steps than its arm allows");
	for (i = 0; i < nr_steps; i++) {
		if (seen[i] != steps[i])
			BUG("pagemap wp scan: the run took its steps out of order");
	}
	if (fake_direct_syscalls[op] - scored != calls) {
		fprintf(stderr, "pagemap wp scan: %lu calls scored, %lu made\n",
			fake_direct_syscalls[op] - scored, calls);
		BUG("pagemap wp scan: the calls a run scored are not the calls it made");
	}
}

/* An op_type a stray write put outside the enum indexes no stats and scores
 * nothing, and the run goes on to clean up. */
static void check_op_outside_the_enum(void)
{
	static const enum child_op_type outside[] = {
		NR_CHILD_OP_TYPES, (enum child_op_type)-1,
	};
	unsigned int i;

	arm = NO_USERFAULTFD;
	for (i = 0; i < ARRAY_SIZE(outside); i++) {
		struct childop_stats before;

		memcpy(&before, &shm->stats.childop, sizeof(before));
		fake_child.op_type = outside[i];
		if (!pagemap_wp_scan(&fake_child))
			BUG("pagemap wp scan: a run under a wild op_type ended the child");
		if (memcmp(&before, &shm->stats.childop, sizeof(before)) != 0)
			BUG("pagemap wp scan: a run wrote childop stats under an op_type outside the enum");
	}
}

void pagemap_wp_scan_self_check(void);
void pagemap_wp_scan_self_check(void)
{
	static const unsigned long api[] = { UFFDIO_API };
	static const unsigned long registering[] = { UFFDIO_API, UFFDIO_REGISTER };
	static const unsigned long scan[] = {
		UFFDIO_API, UFFDIO_REGISTER, PAGEMAP_SCAN, UFFDIO_UNREGISTER,
	};
	size_t len;
	int pagemap;

	fake_syscall = uffd_syscall;
	fake_ioctl_hook = uffd_ioctl;
	fake_pagemap_scan_hook = scan_answer;

	/* mmap, userfaultfd, munmap. */
	run_arm(NO_USERFAULTFD, NULL, 0, 3);
	/* mmap, userfaultfd, API, then close of the fd and munmap. */
	run_arm(API_REFUSED, api, ARRAY_SIZE(api), 5);
	run_arm(NO_WP_ASYNC, api, ARRAY_SIZE(api), 5);
	/* ... REGISTER, which was refused, so nothing is unregistered. */
	run_arm(REGISTER_REFUSED, registering, ARRAY_SIZE(registering), 6);
	check_op_outside_the_enum();

	/* The scan goes to the process's own pagemap, which a host can refuse
	 * to open; that is no answer about the childop. */
	pagemap = open_owner_only("/proc/self/pagemap");
	if (pagemap < 0) {
		printf("(cannot open /proc/self/pagemap, skipping the full run) ");
	} else {
		close(pagemap);
		/* mmap, userfaultfd, API, REGISTER, open of the pagemap, scan,
		 * UNREGISTER, then the close of both fds and munmap. */
		run_arm(ALL_ANSWERED, scan, ARRAY_SIZE(scan), 10);
		len = registered.range.len;
		if (len == 0 || len % page_size != 0 ||
		    registered.mode != UFFDIO_REGISTER_MODE_WP)
			BUG("pagemap wp scan: the range was not registered for write protection");
		if (registered_on != fake_uffd || unregistered_on != fake_uffd)
			BUG("pagemap wp scan: the range was registered or unregistered on another fd");
		if (scanned.flags != PM_SCAN_WP_MATCHING ||
		    scanned.size != sizeof(scanned) ||
		    scanned.start != registered.range.start ||
		    scanned.end != registered.range.start + len ||
		    scanned.max_pages != len / page_size ||
		    scanned.vec == 0 || scanned.vec_len == 0 ||
		    !scanned_own_pagemap || scanned_on == fake_uffd)
			BUG("pagemap wp scan: the scan is not a WP_MATCHING one of the registered range on the process's own pagemap");
		if (unregistered.start != registered.range.start ||
		    unregistered.len != len)
			BUG("pagemap wp scan: the range unregistered is not the one registered");
	}

	fake_pagemap_scan_hook = NULL;
	fake_ioctl_hook = NULL;
	fake_syscall = NULL;
}
