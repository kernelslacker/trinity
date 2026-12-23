/* hidraw ioctl fuzzing */

#include <linux/ioctl.h>
#include <linux/hidraw.h>
#include <stddef.h>

#include "ioctls.h"
#include "random.h"
#include "rnd.h"
#include "sanitise.h"
#include "shm.h"
#include "syscall.h"
#include "utils.h"

/*
 * /dev/hidraw* are real character device nodes.  The hidraw driver
 * registers its own char-major and shows up in /proc/devices as
 * "hidraw", so the devtype/devs[] match path is reliable -- no
 * fd_test or anon_inode probe needed.
 */

/*
 * Compile-time: every fixed-shape hidraw ioctl command in the table
 * below whose arg is a kernel struct must have sizeof(struct)
 * matching the _IOC_SIZE encoded in its request bits.  A mismatch
 * means hidraw.h moved under us and the request bits now encode a
 * different struct than we're passing (or vice versa) -- either
 * short of the kernel's copy_from_user() / copy_to_user() or past
 * it.  Per-cmd #ifdef guards mirror the ioctl-table wrapping so
 * builds against older uapi headers that predate a command still
 * compile.
 *
 * HIDIOCGRDESCSIZE and HIDIOCREVOKE encode a bare int, the second
 * the value itself, which the table lists by value; HIDIOCG /
 * HIDIOCS{RAWNAME,RAWPHYS,RAWUNIQ,FEATURE,INPUT,OUTPUT} are
 * variable-length _IOC(...,len) forms whose _IOC_SIZE is a runtime
 * length that hidraw_sanitise() rewrites, not sizeof(struct).  All
 * are intentionally absent -- asserting sizeof(struct) against a
 * scalar or a runtime-chosen length would be the wrong shape of
 * check.
 */
#ifdef HIDIOCGRDESC
IOCTL_SIZE_ASSERT(HIDIOCGRDESC, struct hidraw_report_descriptor);
#endif
#ifdef HIDIOCGRAWINFO
IOCTL_SIZE_ASSERT(HIDIOCGRAWINFO, struct hidraw_devinfo);
#endif

static const struct ioctl hidraw_ioctls[] = {
#ifdef HIDIOCGRDESCSIZE
	IOCTL(HIDIOCGRDESCSIZE),
#endif
#ifdef HIDIOCGRDESC
	IOCTL(HIDIOCGRDESC),
#endif
#ifdef HIDIOCGRAWINFO
	IOCTL(HIDIOCGRAWINFO),
#endif
#ifdef HIDIOCGRAWNAME
	IOCTL(HIDIOCGRAWNAME(0)),
#endif
#ifdef HIDIOCGRAWPHYS
	IOCTL(HIDIOCGRAWPHYS(0)),
#endif
#ifdef HIDIOCSFEATURE
	IOCTL(HIDIOCSFEATURE(0)),
#endif
#ifdef HIDIOCGFEATURE
	IOCTL(HIDIOCGFEATURE(0)),
#endif
#ifdef HIDIOCGRAWUNIQ
	IOCTL(HIDIOCGRAWUNIQ(0)),
#endif
#ifdef HIDIOCSINPUT
	IOCTL(HIDIOCSINPUT(0)),
#endif
#ifdef HIDIOCGINPUT
	IOCTL(HIDIOCGINPUT(0)),
#endif
#ifdef HIDIOCSOUTPUT
	IOCTL(HIDIOCSOUTPUT(0)),
#endif
#ifdef HIDIOCGOUTPUT
	IOCTL(HIDIOCGOUTPUT(0)),
#endif
#ifdef HIDIOCREVOKE
	IOCTL_VALUE(HIDIOCREVOKE, 0),
#endif
};

static const char *const hidraw_devs[] = {
	"hidraw",
};

/*
 * HIDIOCGRDESC takes the length to copy from the first word of the struct,
 * refuses one past HID_MAX_DESCRIPTOR_SIZE - 1, and copies it to value[],
 * four bytes in.  The pick's buffer is a page, which a read request leaves
 * unseeded, so the length is whatever the pool held: draw one that fits.
 */
#ifdef HIDIOCGRDESC
static void sanitise_report_descriptor(struct syscallrecord *rec)
{
	struct hidraw_report_descriptor *d;

	d = (struct hidraw_report_descriptor *) get_writable_address(page_size);
	if (d == NULL)
		return;
	d->size = rnd_modulo_u32(page_size -
				 offsetof(struct hidraw_report_descriptor, value) + 1);
	rec->a3 = (unsigned long) d;
}
#endif

/*
 * The HIDIOC[GS]{RAWNAME,RAWPHYS,RAWUNIQ,FEATURE,INPUT,OUTPUT}
 * commands encode a userspace-chosen length in the _IOC_SIZE field of
 * the request.  Each entry above carries length 0; rewrite a2 with a
 * random length so the dispatched cmd actually exercises the kernel's
 * size handling instead of repeatedly hitting the len==0 path, and
 * rebuild a3 for it: the pick built a3 for the size-0 request.
 */
static void hidraw_sanitise(const struct ioctl_group *grp,
			    struct syscallrecord *rec)
{
	unsigned long picked;
	unsigned int u;

	pick_random_ioctl(grp, rec);
	picked = rec->a2;

	switch (rec->a2) {
#ifdef HIDIOCGRDESC
	case HIDIOCGRDESC:
		sanitise_report_descriptor(rec);
		break;
#endif
#ifdef HIDIOCGRAWNAME
	case HIDIOCGRAWNAME(0):
		u = rnd_modulo_u32(page_size + 1);
		rec->a2 = HIDIOCGRAWNAME(u);
		break;
#endif
#ifdef HIDIOCGRAWPHYS
	case HIDIOCGRAWPHYS(0):
		u = rnd_modulo_u32(page_size + 1);
		rec->a2 = HIDIOCGRAWPHYS(u);
		break;
#endif
#ifdef HIDIOCGRAWUNIQ
	case HIDIOCGRAWUNIQ(0):
		u = rnd_modulo_u32(page_size + 1);
		rec->a2 = HIDIOCGRAWUNIQ(u);
		break;
#endif
#ifdef HIDIOCSFEATURE
	case HIDIOCSFEATURE(0):
		u = rnd_modulo_u32(page_size + 1);
		rec->a2 = HIDIOCSFEATURE(u);
		break;
#endif
#ifdef HIDIOCGFEATURE
	case HIDIOCGFEATURE(0):
		u = rnd_modulo_u32(page_size + 1);
		rec->a2 = HIDIOCGFEATURE(u);
		break;
#endif
#ifdef HIDIOCSINPUT
	case HIDIOCSINPUT(0):
		u = rnd_modulo_u32(page_size + 1);
		rec->a2 = HIDIOCSINPUT(u);
		break;
#endif
#ifdef HIDIOCGINPUT
	case HIDIOCGINPUT(0):
		u = rnd_modulo_u32(page_size + 1);
		rec->a2 = HIDIOCGINPUT(u);
		break;
#endif
#ifdef HIDIOCSOUTPUT
	case HIDIOCSOUTPUT(0):
		u = rnd_modulo_u32(page_size + 1);
		rec->a2 = HIDIOCSOUTPUT(u);
		break;
#endif
#ifdef HIDIOCGOUTPUT
	case HIDIOCGOUTPUT(0):
		u = rnd_modulo_u32(page_size + 1);
		rec->a2 = HIDIOCGOUTPUT(u);
		break;
#endif
	default:
		break;
	}

	if (rec->a2 != picked)
		rec->a3 = ioctl_arg_for_request(grp, (int) rec->a1,
						(unsigned int) rec->a2);
}

static const struct ioctl_group hidraw_grp = {
	.name = "hidraw",
	.devtype = DEV_CHAR,
	.devs = hidraw_devs,
	.devs_cnt = ARRAY_SIZE(hidraw_devs),
	.sanitise = hidraw_sanitise,
	.ioctls = hidraw_ioctls,
	.ioctls_cnt = ARRAY_SIZE(hidraw_ioctls),
};

REG_IOCTL_GROUP(hidraw_grp)
