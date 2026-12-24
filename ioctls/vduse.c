/* /dev/vduse/{control,$NAME} VDUSE (vDPA Device in Userspace) chrdev ioctl
 * fuzzing.  The control node creates/destroys devices; each device has its own
 * node with the IOTLB / virtqueue / config ioctls.  Both live under
 * /dev/vduse/, so fd_test matches that prefix and covers either flavour.
 * Gated on USE_VDUSE so kernel headers predating linux/vduse.h still build.
 */

#include "config.h"

#ifdef USE_VDUSE

#include <linux/ioctl.h>
#include <linux/vduse.h>
#include <linux/virtio_blk.h>
#include <linux/virtio_config.h>
#include <linux/virtio_ids.h>
#include <linux/virtio_net.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "ioctls.h"
#include "random.h"
#include "rnd.h"
#include "sanitise.h"
#include "utils.h"

/*
 * Compile-time: every fixed-shape VDUSE_* command the sanitisers
 * below fill must have sizeof(struct) matching the _IOC_SIZE encoded
 * in its request bits.  A mismatch means <linux/vduse.h> moved under
 * us and the sanitiser is memset()ing / stamping into a buffer the
 * kernel copies less of than we prepared (under-encoded) or reads
 * past (over-encoded).  VDUSE_IOTLB_REG_UMEM and VDUSE_IOTLB_DEREG_UMEM
 * both take struct vduse_iova_umem and each get their own assert --
 * the two sides can drift independently in a header refactor.
 *
 * VDUSE_GET_API_VERSION, VDUSE_SET_API_VERSION and VDUSE_DEV_GET_FEATURES
 * encode a bare __u64; VDUSE_VQ_INJECT_IRQ encodes a bare __u32;
 * VDUSE_DESTROY_DEV encodes a char[VDUSE_NAME_MAX] buffer;
 * VDUSE_DEV_INJECT_CONFIG_IRQ is _IO() with no arg.  All are
 * intentionally absent -- asserting sizeof(struct) against a scalar,
 * a bare char array or a zero _IOC_SIZE would be the wrong shape of
 * check.  VDUSE_CREATE_DEV (struct vduse_dev_config) and
 * VDUSE_DEV_SET_CONFIG (struct vduse_config_data) both carry a
 * trailing flex array whose runtime length is stamped in the payload,
 * so sizeof(struct) is only the header prefix and does not equal
 * _IOC_SIZE either -- also intentionally absent.
 */
IOCTL_SIZE_ASSERT(VDUSE_IOTLB_GET_FD, struct vduse_iotlb_entry);
IOCTL_SIZE_ASSERT(VDUSE_VQ_SETUP, struct vduse_vq_config);
IOCTL_SIZE_ASSERT(VDUSE_VQ_GET_INFO, struct vduse_vq_info);
IOCTL_SIZE_ASSERT(VDUSE_VQ_SETUP_KICKFD, struct vduse_vq_eventfd);
#ifdef VDUSE_IOTLB_REG_UMEM
IOCTL_SIZE_ASSERT(VDUSE_IOTLB_REG_UMEM, struct vduse_iova_umem);
IOCTL_SIZE_ASSERT(VDUSE_IOTLB_DEREG_UMEM, struct vduse_iova_umem);
#endif
#ifdef VDUSE_IOTLB_GET_INFO
IOCTL_SIZE_ASSERT(VDUSE_IOTLB_GET_INFO, struct vduse_iova_info);
#endif
#ifdef VDUSE_IOTLB_GET_FD2
IOCTL_SIZE_ASSERT(VDUSE_IOTLB_GET_FD2, struct vduse_iotlb_entry_v2);
#endif

/*
 * uapi vduse.h does not export *_VALID_FLAGS masks, so hand-roll the
 * legal bit ranges from the header definitions.  Masking against these
 * keeps fuzz pressure on parsers that actually look at the field
 * instead of the kernel bouncing every call on a reserved-bit check.
 */
#define VDUSE_ACCESS_MASK	0x3UL		/* RO|WO bits, see vduse_iotlb_entry.perm */
#define VDUSE_IOVA_CAP_MASK	0x1ULL		/* VDUSE_IOVA_CAP_UMEM */

/*
 * Upper bound on the trailing config[] payload tacked onto
 * vduse_dev_config / vduse_config_data.  Picked to comfortably exceed
 * anything a real virtio device exposes while staying inside one page.
 */
#define VDUSE_FUZZ_CONFIG_MAX	1024

/*
 * A device a create makes stays until a destroy names it, and a name drawn
 * at random is never drawn again, so both requests take theirs from the same
 * few: the devices a run leaves are bounded, and a destroy finds the ones a
 * create made.
 */
#define VDUSE_FUZZ_NAMES	8
#define VDUSE_FUZZ_NAME_FMT	"trinity-vduse-%u"

/* device_is_allowed() in the driver. */
static const __u32 vduse_device_ids[] = {
	VIRTIO_ID_BLOCK, VIRTIO_ID_NET, VIRTIO_ID_FS,
};

static int vduse_fd_test(int fd, const struct stat *st)
{
	char path[64];
	char target[64];
	ssize_t n;

	if (!S_ISCHR(st->st_mode))
		return -1;

	(void) snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
	n = readlink(path, target, sizeof(target) - 1);
	if (n < 0)
		return -1;
	target[n] = '\0';

	if (strncmp(target, "/dev/vduse/", 11) != 0)
		return -1;
	return 0;
}

static void sanitise_u64(struct syscallrecord *rec)
{
	__u64 *v;

	v = (__u64 *) get_writable_struct(sizeof(*v));
	if (!v)
		return;
	memset(v, 0, sizeof(*v));
	*v = rand64();
	rec->a3 = (unsigned long) v;
}

static void sanitise_u32(struct syscallrecord *rec)
{
	__u32 *v;

	v = (__u32 *) get_writable_struct(sizeof(*v));
	if (!v)
		return;
	memset(v, 0, sizeof(*v));
	*v = rnd_u32();
	rec->a3 = (unsigned long) v;
}

static void sanitise_dev_config(struct syscallrecord *rec)
{
	struct vduse_dev_config *c;
	size_t cfgsz, total;
	unsigned int i;

	cfgsz = rnd_modulo_u32(VDUSE_FUZZ_CONFIG_MAX);
	total = sizeof(*c) + cfgsz;

	c = (struct vduse_dev_config *) get_writable_struct(total);
	if (!c)
		return;
	memset(c, 0, total);

	(void) snprintf(c->name, sizeof(c->name), VDUSE_FUZZ_NAME_FMT,
			rnd_modulo_u32(VDUSE_FUZZ_NAMES));

	/*
	 * vduse_validate_config() refuses a device id the driver does not
	 * serve, and features_is_valid() a word without
	 * VIRTIO_F_ACCESS_PLATFORM, a block device's with CONFIG_WCE, and a
	 * net device's with CTRL_VQ or without VERSION_1.  One config in eight
	 * keeps a random word so those refusals stay reached.
	 */
	c->vendor_id = rnd_u32();
	c->device_id = vduse_device_ids[rnd_modulo_u32(ARRAY_SIZE(vduse_device_ids))];
	c->features = rand64();
	if (!ONE_IN(8)) {
		c->features |= 1ULL << VIRTIO_F_ACCESS_PLATFORM;
		if (c->device_id == VIRTIO_ID_BLOCK)
			c->features &= ~(1ULL << VIRTIO_BLK_F_CONFIG_WCE);
		else if (c->device_id == VIRTIO_ID_NET)
			c->features = (c->features | (1ULL << VIRTIO_F_VERSION_1)) &
				      ~(1ULL << VIRTIO_NET_F_CTRL_VQ);
	}
	c->vq_num = rnd_modulo_u32(64);
	c->vq_align = 1U << (2 + rnd_modulo_u32(11));	/* 4..4096 */
#ifdef HAVE_VDUSE_DEV_CONFIG_NGROUPS
	/*
	 * API version 1 wants both counts non-zero and version 0 wants both
	 * zero.  The version is the control fd's, which a GET_API_VERSION makes
	 * 1 and a create on a fd never asked makes 0, so a config cannot know
	 * which it meets: half of them name groups.
	 */
	if (RAND_BOOL()) {
		c->ngroups = 1 + rnd_modulo_u32(4);
		c->nas = 1 + rnd_modulo_u32(4);
	}
#endif
	c->config_size = cfgsz;
	for (i = 0; i < cfgsz; i++)
		c->config[i] = rnd_u32();

	rec->a3 = (unsigned long) c;
}

static void sanitise_destroy_dev(struct syscallrecord *rec)
{
	char *name;

	name = (char *) get_writable_struct(VDUSE_NAME_MAX);
	if (!name)
		return;
	memset(name, 0, VDUSE_NAME_MAX);
	(void) snprintf(name, VDUSE_NAME_MAX, VDUSE_FUZZ_NAME_FMT,
			rnd_modulo_u32(VDUSE_FUZZ_NAMES));
	rec->a3 = (unsigned long) name;
}

static void sanitise_iotlb_entry(struct syscallrecord *rec)
{
	struct vduse_iotlb_entry *e;
	__u64 start, span;

	e = (struct vduse_iotlb_entry *) get_writable_struct(sizeof(*e));
	if (!e)
		return;
	memset(e, 0, sizeof(*e));

	start = rand64() & 0xffffffffULL;
	span = (rand64() & 0xfffffULL) + 1;
	e->offset = rand64();
	e->start = start;
	e->last = start + span - 1;
	e->perm = (rnd_u32() & VDUSE_ACCESS_MASK);

	rec->a3 = (unsigned long) e;
}

static void sanitise_config_data(struct syscallrecord *rec)
{
	struct vduse_config_data *d;
	size_t buflen, total;
	unsigned int i;

	buflen = rnd_modulo_u32(VDUSE_FUZZ_CONFIG_MAX);
	total = sizeof(*d) + buflen;

	d = (struct vduse_config_data *) get_writable_struct(total);
	if (!d)
		return;
	memset(d, 0, total);

	d->offset = rnd_modulo_u32(VDUSE_FUZZ_CONFIG_MAX);
	d->length = buflen;
	for (i = 0; i < buflen; i++)
		d->buffer[i] = rnd_u32();

	rec->a3 = (unsigned long) d;
}

static void sanitise_vq_config(struct syscallrecord *rec)
{
	struct vduse_vq_config *v;

	v = (struct vduse_vq_config *) get_writable_struct(sizeof(*v));
	if (!v)
		return;
	memset(v, 0, sizeof(*v));
	v->index = rnd_modulo_u32(64);
	v->max_size = 1U << ((rnd_modulo_u32(11)) + 1);	/* 2..2048 */
	rec->a3 = (unsigned long) v;
}

static void sanitise_vq_info(struct syscallrecord *rec)
{
	struct vduse_vq_info *info;

	info = (struct vduse_vq_info *) get_writable_struct(sizeof(*info));
	if (!info)
		return;
	memset(info, 0, sizeof(*info));
	info->index = rnd_modulo_u32(64);
	rec->a3 = (unsigned long) info;
}

static void sanitise_vq_eventfd(struct syscallrecord *rec)
{
	struct vduse_vq_eventfd *e;

	e = (struct vduse_vq_eventfd *) get_writable_struct(sizeof(*e));
	if (!e)
		return;
	memset(e, 0, sizeof(*e));
	e->index = rnd_modulo_u32(64);
	e->fd = RAND_BOOL() ? VDUSE_EVENTFD_DEASSIGN : -1;
	rec->a3 = (unsigned long) e;
}

#ifdef VDUSE_IOTLB_REG_UMEM
static void sanitise_iova_umem(struct syscallrecord *rec)
{
	struct vduse_iova_umem *u;
	unsigned int i;

	u = (struct vduse_iova_umem *) get_writable_struct(sizeof(*u));
	if (!u)
		return;
	memset(u, 0, sizeof(*u));
	u->uaddr = rand64() & ~0xfffULL;	/* page-aligned */
	u->iova = rand64() & ~0xfffULL;
	u->size = ((rand64() & 0xfffULL) + 1) << 12;
	for (i = 0; i < 3; i++)
		u->reserved[i] = 0;
	rec->a3 = (unsigned long) u;
}
#endif

#ifdef VDUSE_IOTLB_GET_FD2
static void sanitise_iotlb_entry_v2(struct syscallrecord *rec)
{
	struct vduse_iotlb_entry_v2 *e;
	__u64 start, span;

	e = (struct vduse_iotlb_entry_v2 *) get_writable_struct(sizeof(*e));
	if (!e)
		return;
	memset(e, 0, sizeof(*e));

	start = rand64() & 0xffffffffULL;
	span = (rand64() & 0xfffffULL) + 1;
	e->offset = rand64();
	e->start = start;
	e->last = start + span - 1;
	e->perm = (rnd_u32() & VDUSE_ACCESS_MASK);
	e->asid = rnd_modulo_u32(64);

	rec->a3 = (unsigned long) e;
}
#endif

#ifdef VDUSE_IOTLB_GET_INFO
static void sanitise_iova_info(struct syscallrecord *rec)
{
	struct vduse_iova_info *info;
	__u64 start, span;
	unsigned int i;

	info = (struct vduse_iova_info *) get_writable_struct(sizeof(*info));
	if (!info)
		return;
	memset(info, 0, sizeof(*info));
	start = rand64() & 0xffffffffULL;
	span = (rand64() & 0xfffffULL) + 1;
	info->start = start;
	info->last = start + span - 1;
	info->capability = rand64() & VDUSE_IOVA_CAP_MASK;
	for (i = 0; i < 3; i++)
		info->reserved[i] = 0;
	rec->a3 = (unsigned long) info;
}
#endif

static void vduse_sanitise(const struct ioctl_group *grp,
			   struct syscallrecord *rec)
{
	pick_random_ioctl(grp, rec);

	switch (rec->a2) {
	case VDUSE_GET_API_VERSION:
	case VDUSE_SET_API_VERSION:
	case VDUSE_DEV_GET_FEATURES:
		sanitise_u64(rec);
		break;

	case VDUSE_VQ_INJECT_IRQ:
		sanitise_u32(rec);
		break;

	case VDUSE_CREATE_DEV:
		sanitise_dev_config(rec);
		break;

	case VDUSE_DESTROY_DEV:
		sanitise_destroy_dev(rec);
		break;

	/* Both iotlb getters return the fd of the backing file. */
	case VDUSE_IOTLB_GET_FD:
		sanitise_iotlb_entry(rec);
		rec->rettype = RET_FD;
		break;

	case VDUSE_DEV_SET_CONFIG:
		sanitise_config_data(rec);
		break;

	case VDUSE_VQ_SETUP:
		sanitise_vq_config(rec);
		break;

	case VDUSE_VQ_GET_INFO:
		sanitise_vq_info(rec);
		break;

	case VDUSE_VQ_SETUP_KICKFD:
		sanitise_vq_eventfd(rec);
		break;

#ifdef VDUSE_IOTLB_REG_UMEM
	case VDUSE_IOTLB_REG_UMEM:
	case VDUSE_IOTLB_DEREG_UMEM:
		sanitise_iova_umem(rec);
		break;
#endif

#ifdef VDUSE_IOTLB_GET_INFO
	case VDUSE_IOTLB_GET_INFO:
		sanitise_iova_info(rec);
		break;
#endif

#ifdef VDUSE_IOTLB_GET_FD2
	case VDUSE_IOTLB_GET_FD2:
		sanitise_iotlb_entry_v2(rec);
		rec->rettype = RET_FD;
		break;
#endif

	case VDUSE_DEV_INJECT_CONFIG_IRQ:
	default:
		break;
	}
}

static const struct ioctl vduse_ioctls[] = {
	IOCTL(VDUSE_GET_API_VERSION),
	IOCTL(VDUSE_SET_API_VERSION),
	IOCTL(VDUSE_CREATE_DEV),
	IOCTL(VDUSE_DESTROY_DEV),
	IOCTL(VDUSE_IOTLB_GET_FD),
	IOCTL(VDUSE_DEV_GET_FEATURES),
	IOCTL(VDUSE_DEV_SET_CONFIG),
	IOCTL(VDUSE_DEV_INJECT_CONFIG_IRQ),
	IOCTL(VDUSE_VQ_SETUP),
	IOCTL(VDUSE_VQ_GET_INFO),
	IOCTL(VDUSE_VQ_SETUP_KICKFD),
	IOCTL(VDUSE_VQ_INJECT_IRQ),
#ifdef VDUSE_IOTLB_REG_UMEM
	IOCTL(VDUSE_IOTLB_REG_UMEM),
	IOCTL(VDUSE_IOTLB_DEREG_UMEM),
#endif
#ifdef VDUSE_IOTLB_GET_INFO
	IOCTL(VDUSE_IOTLB_GET_INFO),
#endif
#ifdef VDUSE_IOTLB_GET_FD2
	IOCTL(VDUSE_IOTLB_GET_FD2),
#endif
};

static const struct ioctl_group vduse_grp = {
	.name = "vduse",
	.devtype = DEV_CHAR,
	.fd_test = vduse_fd_test,
	.sanitise = vduse_sanitise,
	.ioctls = vduse_ioctls,
	.ioctls_cnt = ARRAY_SIZE(vduse_ioctls),
};

REG_IOCTL_GROUP(vduse_grp)

#endif /* USE_VDUSE */
