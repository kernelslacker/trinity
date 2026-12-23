#pragma once

#include <sys/ioctl.h>		/* _IOC_SIZE for IOCTL_SIZE_ASSERT() */
#include <sys/stat.h>
#include <sys/types.h>		/* dev_t */
#include "syscall.h"

struct ioctl {
	const char *name;
	unsigned int request;

	/* The request encodes a direction and a size, as _IOW(..., int) does,
	 * but the driver takes the arg as the value itself, and reads a
	 * pointer as one far past its maximum.  ioctl_arg_for_request() draws
	 * a number from 0 to value_max for it, where it would make a buffer.
	 * Set through IOCTL_VALUE(). */
	bool by_value;
	unsigned int value_max;
};

#define DEV_CHAR  1
#define DEV_BLOCK 2
#define DEV_MISC  3

#define IOCTL_GROUPS_MAX 64

struct ioctl_group {
	/* optional user visible string that describes this group of ioctl
	 * operations. */
	const char *name;

	/* Non-NULL sanitise routine for this ioctl group. Initialize to
	 * "pick_random_ioctl" to pick one random ioctl. */
	void (*sanitise)(const struct ioctl_group *, struct syscallrecord *rec);

	/* Plug the available ioctls here. */
	const struct ioctl *ioctls;
	size_t ioctls_cnt;

	/* One of the DEV_* constants. */
	int devtype;

	/* List the device names from /proc/devices or /proc/misc that these
	 * ioctl operations are valid for. */
	const char *const *devs;
	size_t devs_cnt;

	/* Optional routine that should return 0 if the file descriptor is
	 * valid for this group. */
	int (*fd_test)(int fd, const struct stat *);

	/* Typed-fd class of the fds fd_test claims, or ARG_UNDEFINED.  A
	 * group that names one, and has an fd_test, can be drawn before the
	 * fd, and the fd then comes from get_typed_fd() (see
	 * sanitise_ioctl()).  That lookup serves the parent's fds only, but
	 * the fd pick also hands ioctl() the child's own recent returns,
	 * which sit in its local pool, so the fd_test claims those too. */
	enum argtype fd_class;

	/* The group's sanitiser builds valid args only for the cmds it means
	 * to see work, and some cmds must never get them: a box-safety list,
	 * a cmd its table leaves out on purpose, a write it fixes up for a
	 * scratch device.  The final cmd is then held to the one it drew,
	 * and the final fd to the one it drew them for (vet_final_ioctl() in
	 * syscalls/ioctl.c), since a cmd pinned or substituted after it
	 * would take args built for another, and an fd would take them to
	 * another device. */
	bool cmd_held;

	/* Set with cmd_held: the arg the sanitiser drew is held too, for a
	 * group whose cmds must never see another (loop-control's
	 * LOOP_CTL_ADD outside its reserved index range). */
	bool arg_held;

	/* The group's cmds act on a request before they look at its arg, so
	 * the bogus one the EFAULT probe sends (ioctls/efault_cache.c) does
	 * not stop them, and what they make, a new fd, is one nothing closes.
	 * A group matched by devname is opted out through efault_optout_devs[]
	 * there; one matched by fd_test alone has no devname to list, and sets
	 * this. */
	bool no_efault_probe;
};

void register_ioctl_group(const struct ioctl_group *);

const struct ioctl_group *find_ioctl_group(int fd);

/* The groups of @groups, @ngroups of them, that claim @fd, which @st
 * describes: the index of each in @matches, and how many.  A group claims it
 * when its fd_test says so, and the first group whose device list names the
 * fd's device node does too, the type and the name as the kernel lists them,
 * unless an fd_test has claimed that group already. */
int ioctl_group_claims(const struct ioctl_group *const *groups, int ngroups,
		       int fd, const struct stat *st,
		       int matches[IOCTL_GROUPS_MAX]);

const struct ioctl_group *get_random_ioctl_group(void);

/* Like get_random_ioctl_group(), among the groups that set fd_class and
 * have an fd_test. */
const struct ioctl_group *get_random_fd_class_ioctl_group(void);

void pick_random_ioctl(const struct ioctl_group *, struct syscallrecord *rec);

/* The a3 that @request takes on @fd, as pick_random_ioctl() builds it: a
 * value when the group's table lists @request by value, else a buffer of its
 * _IOC_SIZE when it encodes one, else what the EFAULT probe makes of it.  A
 * sanitiser that rewrites a2 after the pick rebuilds a3 with this. */
unsigned long ioctl_arg_for_request(const struct ioctl_group *grp, int fd,
				    unsigned int request);

/* A random scalar or a writable page of random bytes, half and half: the
 * arg of a request whose shape nothing knows, and a4 to a6. */
unsigned long random_ioctl_arg(void);

/* Whether @cmd, as the kernel reads it, is one of the pidfs namespace
 * getters: the cmds whose return value is the nsfd they made. */
bool pidfd_ns_getter(unsigned long cmd);

/* Whether @cmd, as the kernel reads it, is one of the nsfs requests whose
 * return value is the nsfd they made. */
bool nsfs_getter(unsigned long cmd);

/* The fd the gpio line request @cmd, as the kernel reads it, left in the
 * request at @req, or -1 when @cmd is no such request or @req is not writable
 * scratch of ours.  The three line requests, a v2 line, a v1 handle and a v1
 * event, hand the fd of the line they took back through the request, and
 * return 0. */
int gpio_line_request_fd(unsigned long cmd, unsigned long req);

/* Whether @fd is a file on nsfs, which is what a namespace getter makes.
 * statfs()'s answer: a namespace file is a regular file with no size, like
 * many others, and nothing else tells them apart. */
bool fd_is_nsfs(int fd);

/* Whether @dev is an MTD character device that @sysfs_dir, the mtd class
 * directory, names as an emulated one: RAM, the NAND simulator, or a block
 * device made to stand in for flash.  Anything else, a device it cannot read
 * included, is flash the host may depend on. */
bool mtd_dev_is_emulated(const char *sysfs_dir, dev_t dev);

void dump_ioctls(void);

#define IOCTL(_request) \
	{ .request = _request, .name = #_request, }

/* A request whose arg is a value of at most @_max, not a pointer. */
#define IOCTL_VALUE(_request, _max) \
	{ .request = _request, .name = #_request, .by_value = true, \
	  .value_max = _max, }

#define IOCTL_SIZE_ASSERT(cmd, type) \
	_Static_assert(sizeof(type) == _IOC_SIZE(cmd), \
		       #type " size vs " #cmd " _IOC_SIZE mismatch")

#define REG_IOCTL_GROUP(_struct) \
	static void __attribute__((constructor)) register_##_struct(void) { \
		register_ioctl_group(&_struct); \
	}

