/*
 * Self-check for the config VDUSE_CREATE_DEV carries and the name
 * VDUSE_DESTROY_DEV takes (ioctls/vduse.c).  vduse_validate_config() in
 * drivers/vdpa/vdpa_user/vduse_dev.c refuses a config whose device id is not
 * one of the three the driver serves, whose features lack
 * VIRTIO_F_ACCESS_PLATFORM or hold a bit a read-only config space cannot
 * have, whose vq_align is not a power of two from 4 to a page, or whose
 * ngroups and nas are not both zero (API version 0) or both in 1..0xffff
 * (version 1), so a config that fails any of them never reaches
 * vduse_create_dev().  The names are a few shared by the two requests: a
 * device that gets made stays until a destroy names it.
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "debug.h"		/* BUG */
#include "fake_ioctls.h"
#include "ioctls.h"		/* struct ioctl_group */
#include "rnd.h"		/* rnd_state */
#include "sanitise.h"		/* writable pool */
#include "syscall.h"		/* struct syscallrecord */
#include "utils-macros.h"	/* ARRAY_SIZE */

#ifdef USE_VDUSE
#include <linux/vduse.h>
#include <linux/virtio_blk.h>
#include <linux/virtio_config.h>
#include <linux/virtio_ids.h>
#include <linux/virtio_net.h>

#define ROUNDS		6000
#define NAMES_MAX	16

/* VRING_USED_ALIGN_SIZE and, on x86, PAGE_SIZE. */
#define ALIGN_MIN	4
#define ALIGN_MAX	4096

static const unsigned int device_ids[] = {
	VIRTIO_ID_BLOCK, VIRTIO_ID_NET, VIRTIO_ID_FS,
};

static unsigned long vduse_arg(const struct ioctl_group *grp,
			       unsigned long request)
{
	static struct syscallrecord rec;

	memset(&rec, 0, sizeof(rec));
	fake_ioctl_request = request;
	grp->sanitise(grp, &rec);
	if (rec.a3 == FAKE_IOCTL_JUNK_ARG)
		BUG("vduse args: a request got no struct");
	return rec.a3;
}

/* features_is_valid() in the driver. */
static bool features_valid(const struct vduse_dev_config *c)
{
	if (!(c->features & (1ULL << VIRTIO_F_ACCESS_PLATFORM)))
		return false;
	if (c->device_id == VIRTIO_ID_BLOCK &&
	    (c->features & (1ULL << VIRTIO_BLK_F_CONFIG_WCE)))
		return false;
	if (c->device_id == VIRTIO_ID_NET &&
	    ((c->features & (1ULL << VIRTIO_NET_F_CTRL_VQ)) ||
	     !(c->features & (1ULL << VIRTIO_F_VERSION_1))))
		return false;
	return true;
}

static void note_name(char names[][VDUSE_NAME_MAX], unsigned int *n,
		      const char *name)
{
	unsigned int i;

	if (name[0] == '\0' || memchr(name, '\0', VDUSE_NAME_MAX) == NULL)
		BUG("vduse args: a name is empty or not terminated");
	for (i = 0; i < *n; i++)
		if (strcmp(names[i], name) == 0)
			return;
	if (*n == NAMES_MAX) {
		fprintf(stderr, "name %s\n", name);
		BUG("vduse args: the names are not a few");
	}
	strcpy(names[(*n)++], name);
}

/*
 * What the driver refuses whatever else the config holds is never drawn:
 * a reserved word, a vq_align it does not take, a count or a size past its
 * bound, a name that is empty, a device id it does not serve.  The feature
 * word is one every id takes in seven configs in eight, and the rest are
 * random words, which the checks refuse about as often as they take, so
 * nine in ten are taken whatever the id.  A config names groups in half
 * the draws, both fields together.
 */
static void create_config(const struct ioctl_group *grp,
			  char names[][VDUSE_NAME_MAX], unsigned int *nnames)
{
	unsigned int seen[ARRAY_SIZE(device_ids)] = { 0 };
	unsigned int took[ARRAY_SIZE(device_ids)] = { 0 };
	unsigned int i, id, w, named = 0;

	for (i = 0; i < ROUNDS; i++) {
		unsigned long arg = vduse_arg(grp, VDUSE_CREATE_DEV);
		const struct vduse_dev_config *c;

		if (!range_in_writable_pool(arg, sizeof(*c)))
			BUG("vduse args: the config is not behind a pointer");
		c = (const struct vduse_dev_config *) arg;
		if (c->config_size > 1024 ||
		    !range_in_writable_pool(arg, sizeof(*c) + c->config_size))
			BUG("vduse args: the config does not hold its tail");
		note_name(names, nnames, c->name);

		for (w = 0; w < ARRAY_SIZE(c->reserved); w++)
			if (c->reserved[w] != 0)
				BUG("vduse args: a reserved word is set");
		if (c->vq_align < ALIGN_MIN || c->vq_align > ALIGN_MAX ||
		    (c->vq_align & (c->vq_align - 1)) != 0) {
			fprintf(stderr, "vq_align %u\n", c->vq_align);
			BUG("vduse args: a vq_align the driver refuses");
		}
		if (c->vq_num > 0xffff)
			BUG("vduse args: a vq_num past the bound");
#ifdef HAVE_VDUSE_DEV_CONFIG_NGROUPS
		if ((c->ngroups == 0) != (c->nas == 0) ||
		    c->ngroups > 0xffff || c->nas > 0xffff)
			BUG("vduse args: ngroups and nas are not both zero or both in range");
		named += c->ngroups != 0;
#endif

		for (id = 0; id < ARRAY_SIZE(device_ids); id++)
			if (c->device_id == device_ids[id])
				break;
		if (id == ARRAY_SIZE(device_ids)) {
			fprintf(stderr, "device id %u\n", c->device_id);
			BUG("vduse args: a device id the driver does not serve");
		}
		seen[id]++;
		took[id] += features_valid(c);
	}

	for (id = 0; id < ARRAY_SIZE(device_ids); id++) {
		if (seen[id] < ROUNDS / 4) {
			fprintf(stderr, "id %u: %u of %d configs\n",
				device_ids[id], seen[id], ROUNDS);
			BUG("vduse args: the device ids are not drawn alike");
		}
		if (took[id] < seen[id] * 85 / 100 ||
		    took[id] > seen[id] * 97 / 100) {
			fprintf(stderr, "id %u: %u of %u feature words taken\n",
				device_ids[id], took[id], seen[id]);
			BUG("vduse args: the feature words the driver takes are not nine in ten");
		}
	}
#ifdef HAVE_VDUSE_DEV_CONFIG_NGROUPS
	if (named < ROUNDS * 45 / 100 || named > ROUNDS * 55 / 100) {
		fprintf(stderr, "%u of %d configs name groups\n", named, ROUNDS);
		BUG("vduse args: the configs that name groups are not half");
	}
#else
	(void) named;
#endif
}

void vduse_args_self_check(void);
void vduse_args_self_check(void)
{
	const struct ioctl_group *grp = fake_ioctl_group("vduse");
	char created[NAMES_MAX][VDUSE_NAME_MAX];
	char destroyed[NAMES_MAX][VDUSE_NAME_MAX];
	unsigned int ncreated = 0, ndestroyed = 0, i, j;
	uint64_t rng = rnd_state;

	if (grp == NULL)
		BUG("vduse args: the vduse group is not linked");
	if (get_writable_struct(1) == NULL)
		writable_pool_init();

	create_config(grp, created, &ncreated);

	for (i = 0; i < ROUNDS; i++) {
		unsigned long arg = vduse_arg(grp, VDUSE_DESTROY_DEV);

		if (!range_in_writable_pool(arg, VDUSE_NAME_MAX))
			BUG("vduse args: the name is not behind a pointer");
		note_name(destroyed, &ndestroyed, (const char *) arg);
	}

	/* A destroy that names what no create makes finds no device, and
	 * a create that names what no destroy takes leaves one for good. */
	for (i = 0; i < ncreated; i++) {
		for (j = 0; j < ndestroyed; j++)
			if (strcmp(created[i], destroyed[j]) == 0)
				break;
		if (j == ndestroyed)
			BUG("vduse args: a created device has a name no destroy takes");
	}
	if (ncreated != ndestroyed)
		BUG("vduse args: a destroy names a device no create makes");

	rnd_state = rng;
}

#else  /* !USE_VDUSE */

void vduse_args_self_check(void);
void vduse_args_self_check(void)
{
}

#endif /* USE_VDUSE */
