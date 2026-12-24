/*
 * Self-check for the args the vhost sanitiser (ioctls/vhost.c) builds that
 * the drivers read from the arg's address: the feature word of
 * VHOST_SET_FEATURES and VHOST_SET_BACKEND_FEATURES, which vhost_net_ioctl()
 * and its vsock, scsi and vdpa twins copy_from_user() whole, the count and
 * words of VHOST_SET_FEATURES_ARRAY, which vhost_net_ioctl() takes a word at
 * a time and refuses unless the words past the two it has are zero, and the .off
 * and .len of the vDPA config requests, which vhost_vdpa_config_validate()
 * refuses with -EINVAL for a zero length or an offset past the config.  The
 * group's device list holds the misc name each driver registers.
 */

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "debug.h"		/* BUG */
#include "fake_ioctls.h"
#include "ioctls.h"		/* struct ioctl_group */
#include "sanitise.h"		/* writable pool */
#include "syscall.h"		/* struct syscallrecord */
#include "utils-macros.h"	/* ARRAY_SIZE */

#ifdef USE_VHOST
#include <linux/vhost.h>
#include <linux/vhost_types.h>
#include <linux/virtio_config.h>
#include <linux/virtio_ring.h>

#define ROUNDS		4000

/* The bits a driver accepts in each word, from vhost_net_ioctl(). */
#define FEATURE_BITS	((1ULL << VIRTIO_F_VERSION_1) | \
			 (1ULL << VIRTIO_RING_F_EVENT_IDX) | \
			 (1ULL << VIRTIO_RING_F_INDIRECT_DESC) | \
			 (1ULL << VHOST_F_LOG_ALL))
#define BACKEND_BITS	((1ULL << VHOST_BACKEND_F_IOTLB_MSG_V2) | \
			 (1ULL << VHOST_BACKEND_F_IOTLB_BATCH))

static const struct ioctl_group *vhost_group(void)
{
	const struct ioctl_group *const *grps;
	unsigned int n, g;
	size_t i;

	grps = fake_ioctl_groups(&n);
	for (g = 0; g < n; g++)
		for (i = 0; i < grps[g]->ioctls_cnt; i++)
			if (grps[g]->ioctls[i].request == VHOST_SET_FEATURES)
				return grps[g];
	BUG("vhost args: the vhost group is not linked");
}

static unsigned long vhost_arg(const struct ioctl_group *grp,
			       unsigned long request)
{
	static struct syscallrecord rec;

	memset(&rec, 0, sizeof(rec));
	fake_ioctl_request = request;
	grp->sanitise(grp, &rec);
	return rec.a3;
}

/* The word sits behind a pointer into the writable pool, and in seven calls
 * of eight is a subset of what the driver takes; the eighth is random, and
 * the subsets are not all the same one. */
static void feature_word(const struct ioctl_group *grp, unsigned long request,
			 unsigned long long accepted)
{
	unsigned int i, subset = 0;
	unsigned long long seen = 0, first = 0;
	bool varied = false;

	for (i = 0; i < ROUNDS; i++) {
		unsigned long arg = vhost_arg(grp, request);
		unsigned long long bits;

		if (arg == FAKE_IOCTL_JUNK_ARG ||
		    !range_in_writable_pool(arg, sizeof(bits))) {
			fprintf(stderr, "request %#lx: arg %#lx\n", request, arg);
			BUG("vhost args: a feature word is not behind a pointer");
		}
		memcpy(&bits, (const void *) arg, sizeof(bits));
		if ((bits & ~accepted) == 0) {
			subset++;
			seen |= bits;
		}
		if (i == 0)
			first = bits;
		else if (bits != first)
			varied = true;
	}
	/* 7/8 are drawn from the accepted bits; the random eighth falls
	 * inside them with a chance of 2^-60. */
	if (subset < ROUNDS * 84 / 100 || subset > ROUNDS * 91 / 100) {
		fprintf(stderr, "request %#lx: %u of %d accepted\n", request,
			subset, ROUNDS);
		BUG("vhost args: the feature words are not seven in eight accepted ones");
	}
	if (!varied || seen != accepted)
		BUG("vhost args: the feature words do not reach every accepted bit");
}

#ifdef VHOST_SET_FEATURES_ARRAY
/* vhost_net_ioctl() keeps VIRTIO_FEATURES_U64S words and answers -EOPNOTSUPP
 * to a word it has no bit for, or to a non-zero one past them. */
#define FEATURE_WORDS	2

/*
 * The array's words are a subset of what the driver takes in seven calls of
 * eight, as the single word's are, with nothing in the words past the two it
 * keeps, and the count runs from none to past the two so the tail the kernel
 * reads a word at a time is reached.
 */
static void feature_array(const struct ioctl_group *grp)
{
	unsigned int i, w, accepted = 0, none = 0, in_range = 0, tail = 0;

	for (i = 0; i < ROUNDS; i++) {
		unsigned long arg = vhost_arg(grp, VHOST_SET_FEATURES_ARRAY);
		const struct vhost_features_array *fa;
		bool ok = true;

		if (arg == FAKE_IOCTL_JUNK_ARG ||
		    !range_in_writable_pool(arg, sizeof(*fa))) {
			fprintf(stderr, "arg %#lx\n", arg);
			BUG("vhost args: the features array is not behind a pointer");
		}
		fa = (const struct vhost_features_array *) arg;
		if (fa->count > 32 ||
		    !range_in_writable_pool(arg, sizeof(*fa) +
					    fa->count * sizeof(fa->features[0]))) {
			fprintf(stderr, "count %llu\n",
				(unsigned long long) fa->count);
			BUG("vhost args: the features array does not hold its count");
		}
		for (w = 0; w < fa->count; w++) {
			if (w == 0 && (fa->features[0] & ~FEATURE_BITS))
				ok = false;
			else if (w != 0 && fa->features[w] != 0)
				ok = false;
		}
		accepted += ok;
		none += fa->count == 0;
		in_range += fa->count >= 1 && fa->count <= FEATURE_WORDS;
		tail += fa->count > FEATURE_WORDS;
	}
	if (accepted < ROUNDS * 84 / 100 || accepted > ROUNDS * 91 / 100) {
		fprintf(stderr, "%u of %d arrays accepted\n", accepted, ROUNDS);
		BUG("vhost args: the features arrays are not seven in eight accepted ones");
	}
	if (none == 0 || tail == 0 || in_range < ROUNDS / 2)
		BUG("vhost args: the features array counts do not cover none, the words the driver keeps and the tail past them");
}
#endif

/* .off stays in the config space of a small device and .len is non-zero but
 * one call in eight. */
static void vdpa_config(const struct ioctl_group *grp, unsigned long request)
{
	unsigned int i, zero = 0;

	for (i = 0; i < ROUNDS; i++) {
		unsigned long arg = vhost_arg(grp, request);
		const struct vhost_vdpa_config *c;

		if (arg == FAKE_IOCTL_JUNK_ARG)
			BUG("vhost args: a vDPA config request got no struct");
		c = (const struct vhost_vdpa_config *) arg;
		if (c->off >= 256) {
			fprintf(stderr, "request %#lx: off %u\n", request, c->off);
			BUG("vhost args: a vDPA config offset is past the config space");
		}
		zero += c->len == 0;
	}
	if (zero < ROUNDS * 9 / 100 || zero > ROUNDS * 16 / 100) {
		fprintf(stderr, "request %#lx: %u of %d zero lengths\n", request,
			zero, ROUNDS);
		BUG("vhost args: the zero-length vDPA config requests are not one in eight");
	}
}

void vhost_args_self_check(void);
void vhost_args_self_check(void)
{
	const struct ioctl_group *grp = vhost_group();
	bool scsi = false;
	size_t i;

	if (get_writable_struct(1) == NULL)
		writable_pool_init();

	feature_word(grp, VHOST_SET_FEATURES, FEATURE_BITS);
#ifdef VHOST_SET_BACKEND_FEATURES
	feature_word(grp, VHOST_SET_BACKEND_FEATURES, BACKEND_BITS);
#endif
#ifdef VHOST_SET_FEATURES_ARRAY
	feature_array(grp);
#endif
#ifdef VHOST_VDPA_GET_CONFIG
	vdpa_config(grp, VHOST_VDPA_GET_CONFIG);
#endif
#ifdef VHOST_VDPA_SET_CONFIG
	vdpa_config(grp, VHOST_VDPA_SET_CONFIG);
#endif

	/* drivers/vhost/scsi.c registers the misc device "vhost-scsi". */
	for (i = 0; i < grp->devs_cnt; i++)
		scsi |= strcmp(grp->devs[i], "vhost-scsi") == 0;
	if (!scsi)
		BUG("vhost args: a /dev/vhost-scsi fd cannot match the group");
}

#else  /* !USE_VHOST */

void vhost_args_self_check(void);
void vhost_args_self_check(void)
{
}

#endif /* USE_VHOST */
