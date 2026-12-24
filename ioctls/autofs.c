#include "ioctls.h"

#ifdef USE_AUTOFS_DEV_IOCTL
#include <linux/auto_dev-ioctl.h>
#include <string.h>

#include "maps.h"
#include "random.h"
#include "rnd.h"
#include "sanitise.h"
#include "shm.h"
#include "syscall.h"
#include "utils.h"

#include "kernel/eventfd.h"

/*
 * /dev/autofs takes the AUTOFS_DEV_IOCTL_* commands, uapi only from v4.14.
 * _autofs_dev_ioctl() (fs/autofs/dev-ioctl.c) answers any other request
 * -ENOTTY, the AUTOFS_IOC_* commands among them: those belong to the root
 * directory of an autofs mount, which trinity never has.
 */
static const struct ioctl autofs_ioctls[] = {
	IOCTL(AUTOFS_DEV_IOCTL_VERSION),
	IOCTL(AUTOFS_DEV_IOCTL_PROTOVER),
	IOCTL(AUTOFS_DEV_IOCTL_PROTOSUBVER),
	IOCTL(AUTOFS_DEV_IOCTL_OPENMOUNT),
	IOCTL(AUTOFS_DEV_IOCTL_CLOSEMOUNT),
	IOCTL(AUTOFS_DEV_IOCTL_READY),
	IOCTL(AUTOFS_DEV_IOCTL_FAIL),
	IOCTL(AUTOFS_DEV_IOCTL_SETPIPEFD),
	IOCTL(AUTOFS_DEV_IOCTL_CATATONIC),
	IOCTL(AUTOFS_DEV_IOCTL_TIMEOUT),
	IOCTL(AUTOFS_DEV_IOCTL_REQUESTER),
	IOCTL(AUTOFS_DEV_IOCTL_EXPIRE),
	IOCTL(AUTOFS_DEV_IOCTL_ASKUMOUNT),
	IOCTL(AUTOFS_DEV_IOCTL_ISMOUNTPOINT),
};

static const char *const autofs_devs[] = {
	"autofs",
};

static void autofs_sanitise(const struct ioctl_group *grp, struct syscallrecord *rec)
{
	struct autofs_dev_ioctl *arg;

	pick_random_ioctl(grp, rec);

	rec->a3 = (unsigned long) get_address();

	arg = (struct autofs_dev_ioctl *) rec->a3;
	if (!arg)
		return;
	init_autofs_dev_ioctl(arg);
	arg->ioctlfd = get_random_fd();
	arg->fail.token = rnd_u32();
	arg->fail.status = rnd_u32();
	if (RAND_BOOL()) {
		arg->size += 5;
		arg->path[0] = '/';
		arg->path[1] = rnd_u32();
		arg->path[2] = rnd_u32();
		arg->path[3] = rnd_u32();
		arg->path[4] = 0;
	} else {
		unsigned int extra = rnd_modulo_u32(256);

		arg->size += extra;
		generate_rand_bytes((unsigned char *)arg->path, 10 + extra);
	}
}

static const struct ioctl_group autofs_grp = {
	.name = "autofs",
	.devtype = DEV_MISC,
	.devs = autofs_devs,
	.devs_cnt = ARRAY_SIZE(autofs_devs),
	.sanitise = autofs_sanitise,
	.ioctls = autofs_ioctls,
	.ioctls_cnt = ARRAY_SIZE(autofs_ioctls),
};

REG_IOCTL_GROUP(autofs_grp)

#endif /* USE_AUTOFS_DEV_IOCTL */
