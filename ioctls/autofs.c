#include <linux/limits.h>
#include <linux/auto_fs4.h>
#ifdef USE_AUTOFS_DEV_IOCTL
#include <linux/auto_dev-ioctl.h>
#endif
#include <string.h>

#include "ioctls.h"
#include "maps.h"
#include "random.h"
#include "rnd.h"
#include "sanitise.h"
#include "shm.h"
#include "syscall.h"
#include "utils.h"

#include "kernel/eventfd.h"

IOCTL_SIZE_ASSERT(AUTOFS_IOC_EXPIRE, struct autofs_packet_expire);

static const struct ioctl autofs_ioctls[] = {
	IOCTL(AUTOFS_IOC_READY),
	IOCTL(AUTOFS_IOC_FAIL),
	IOCTL(AUTOFS_IOC_CATATONIC),
	IOCTL(AUTOFS_IOC_PROTOVER),
	/* IOCTL(AUTOFS_IOC_SETTIMEOUT32), */
	IOCTL(AUTOFS_IOC_SETTIMEOUT),
	IOCTL(AUTOFS_IOC_EXPIRE),
	IOCTL(AUTOFS_IOC_EXPIRE_MULTI),
	/* AUTOFS_IOC_EXPIRE_INDIRECT and AUTOFS_IOC_EXPIRE_DIRECT were always
	 * aliases of AUTOFS_IOC_EXPIRE_MULTI, never distinct ioctls, and
	 * current kernel headers no longer define them; the guards keep the
	 * entries for older headers that still do.
	 */
#ifdef AUTOFS_IOC_EXPIRE_INDIRECT
	IOCTL(AUTOFS_IOC_EXPIRE_INDIRECT),
#endif
#ifdef AUTOFS_IOC_EXPIRE_DIRECT
	IOCTL(AUTOFS_IOC_EXPIRE_DIRECT),
#endif
	IOCTL(AUTOFS_IOC_PROTOSUBVER),
	IOCTL(AUTOFS_IOC_ASKUMOUNT),

	/* /dev/autofs's commands, uapi only from v4.14. */
#ifdef USE_AUTOFS_DEV_IOCTL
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
#endif
};

static const char *const autofs_devs[] = {
	"autofs",
};

static void autofs_sanitise(const struct ioctl_group *grp, struct syscallrecord *rec)
{
#ifdef USE_AUTOFS_DEV_IOCTL
	struct autofs_dev_ioctl *arg;
#endif

	pick_random_ioctl(grp, rec);

	rec->a3 = (unsigned long) get_address();

#ifdef USE_AUTOFS_DEV_IOCTL
	switch (rec->a2) {
	case AUTOFS_DEV_IOCTL_VERSION:
	case AUTOFS_DEV_IOCTL_PROTOVER:
	case AUTOFS_DEV_IOCTL_PROTOSUBVER:
	case AUTOFS_DEV_IOCTL_OPENMOUNT:
	case AUTOFS_DEV_IOCTL_CLOSEMOUNT:
	case AUTOFS_DEV_IOCTL_READY:
	case AUTOFS_DEV_IOCTL_FAIL:
	case AUTOFS_DEV_IOCTL_SETPIPEFD:
	case AUTOFS_DEV_IOCTL_CATATONIC:
	case AUTOFS_DEV_IOCTL_TIMEOUT:
	case AUTOFS_DEV_IOCTL_REQUESTER:
	case AUTOFS_DEV_IOCTL_EXPIRE:
	case AUTOFS_DEV_IOCTL_ASKUMOUNT:
	case AUTOFS_DEV_IOCTL_ISMOUNTPOINT:
		arg = (struct autofs_dev_ioctl *) rec->a3;
		if (!arg)
			break;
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
		break;
	default:
		break;
	}
#endif
}

static const struct ioctl_group autofs_grp = {
	.devtype = DEV_MISC,
	.devs = autofs_devs,
	.devs_cnt = ARRAY_SIZE(autofs_devs),
	.sanitise = autofs_sanitise,
	.ioctls = autofs_ioctls,
	.ioctls_cnt = ARRAY_SIZE(autofs_ioctls),
};

REG_IOCTL_GROUP(autofs_grp)
