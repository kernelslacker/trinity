/*
 * Self-check for the args the ioctl group sanitisers build: what they draw
 * has to be what the kernel's own checks take, and the draw has to reach all
 * of it.  The drm group's client caps and object types, the ext group's new
 * requests, the userfaultfd group's handshake, the socket group's tunnel
 * and bridge requests and the epoll group's busy-poll params are covered.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/timerfd.h>
#include <net/if.h>
#include <netinet/in.h>
#include <linux/if_bridge.h>
#include <linux/if_tunnel.h>
#include <linux/ip6_tunnel.h>
#include <linux/sockios.h>

#ifdef USE_DRM
#include <drm/drm.h>
#include <drm/drm_mode.h>
#endif
#ifdef USE_AUTOFS_DEV_IOCTL
#include <linux/auto_dev-ioctl.h>
#endif
#include <linux/atmdev.h>
#include <linux/cdrom.h>
#include <linux/hidraw.h>
#include <linux/input.h>
#include <linux/joystick.h>
#include <linux/major.h>
#include <linux/perf_event.h>
#include <linux/rtc.h>
#include <linux/seccomp.h>
#include <linux/sonet.h>
#include <linux/uinput.h>
#ifdef USE_VFIO
#include <linux/vfio.h>
#endif
#include <mtd/mtd-abi.h>
#include <scsi/scsi.h>
#include <scsi/scsi_ioctl.h>
#include <scsi/sg.h>

#include "arch.h"		/* page_size */
#include "debug.h"		/* BUG */
#include "efault_cache.h"
#include "fake_ioctls.h"
#include "ioctls.h"		/* struct ioctl_group */
#include "kernel/epoll.h"	/* struct epoll_params */
#include "kernel/ext4.h"
#include "kernel/userfaultfd.h"
#include "net.h"		/* seccomp_own_filter */
#include "sanitise.h"		/* writable pool */
#include "shm.h"		/* ioctl_efault_cache */
#include "syscall.h"		/* struct syscallrecord */
#include "utils-macros.h"	/* ARRAY_SIZE */

#define ROUNDS		4000

extern bool fake_rand_bitmask_draws;		/* genl_ops_test.c */

/*
 * What the sanitiser that returned @p reserved for it, as the bytes from @p
 * to what the writable pool hands out next, when nothing else was drawn in
 * between.  The pool wraps once in a long while, which leaves no answer.
 */
static size_t reserved_after(const void *p)
{
	const char *next = get_writable_address(1);

	if (next <= (const char *) p)
		return SIZE_MAX;
	return (size_t) (next - (const char *) p);
}

#ifdef USE_DRM
/*
 * drm_setclientcap() in drivers/gpu/drm/drm_ioctl.c switches on caps 1 to 7
 * and answers any other -EINVAL, and every cap but DRM_CLIENT_CAP_ATOMIC
 * answers a value above 1 the same.  A draw that never names one of the seven
 * leaves its branch unreached, and one past them, or a value the checks
 * refuse, reaches only the refusal.
 */
#define DRM_LAST_CLIENT_CAP	7

static void drm_draws_every_client_cap(void)
{
	static struct syscallrecord rec;
	const struct ioctl_group *grp = fake_ioctl_group("drm");
	unsigned int seen[DRM_LAST_CLIENT_CAP + 1] = { 0 };
	unsigned int i;

	if (grp == NULL)
		BUG("ioctl args: the drm group is not linked");

	for (i = 0; i < ROUNDS; i++) {
		struct drm_set_client_cap *p;

		memset(&rec, 0, sizeof(rec));
		fake_ioctl_request = DRM_IOCTL_SET_CLIENT_CAP;
		grp->sanitise(grp, &rec);

		p = (struct drm_set_client_cap *) rec.a3;
		if (rec.a3 == FAKE_IOCTL_JUNK_ARG)
			BUG("ioctl args: DRM_IOCTL_SET_CLIENT_CAP got no struct");
		if (p->capability < 1 || p->capability > DRM_LAST_CLIENT_CAP) {
			fprintf(stderr, "client cap %llu\n",
				(unsigned long long) p->capability);
			BUG("ioctl args: a client cap the kernel does not know");
		}
		if (p->value > 1)
			BUG("ioctl args: a client cap value the kernel refuses");
		seen[p->capability]++;
	}

	for (i = 1; i <= DRM_LAST_CLIENT_CAP; i++) {
		if (seen[i] == 0) {
			fprintf(stderr, "client cap %u\n", i);
			BUG("ioctl args: a client cap the kernel takes is never drawn");
		}
	}
}
/*
 * drm_mode_object_find() matches an object by id and, unless the type is
 * DRM_MODE_OBJECT_ANY, by type, so a type no object carries is answered
 * -ENOENT before anything else is looked at.  The ioctls that name an
 * object take a type from the kernel's own list, never a random word.  The
 * last is DRM_MODE_OBJECT_COLOROP, which an installed drm_mode.h may lack.
 */
static const __u32 drm_object_types[] = {
	DRM_MODE_OBJECT_CRTC,
	DRM_MODE_OBJECT_CONNECTOR,
	DRM_MODE_OBJECT_ENCODER,
	DRM_MODE_OBJECT_MODE,
	DRM_MODE_OBJECT_PROPERTY,
	DRM_MODE_OBJECT_FB,
	DRM_MODE_OBJECT_BLOB,
	DRM_MODE_OBJECT_PLANE,
	0xfafafafa,
};

static unsigned int object_type_index(__u32 type)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(drm_object_types); i++)
		if (drm_object_types[i] == type)
			return i;
	return ARRAY_SIZE(drm_object_types);
}

static void drm_object_ioctls_name_a_known_object_type(void)
{
	static struct syscallrecord rec;
	const struct ioctl_group *grp = fake_ioctl_group("drm");
	unsigned int seen_get[ARRAY_SIZE(drm_object_types)] = { 0 };
	unsigned int seen_set[ARRAY_SIZE(drm_object_types)] = { 0 };
	unsigned int i;

	if (grp == NULL)
		BUG("ioctl args: the drm group is not linked");

	for (i = 0; i < ROUNDS; i++) {
		struct drm_mode_obj_get_properties *get;
		struct drm_mode_obj_set_property *set;

		memset(&rec, 0, sizeof(rec));
		fake_ioctl_request = DRM_IOCTL_MODE_OBJ_GETPROPERTIES;
		grp->sanitise(grp, &rec);
		if (rec.a3 == FAKE_IOCTL_JUNK_ARG)
			BUG("ioctl args: MODE_OBJ_GETPROPERTIES got no struct");
		get = (struct drm_mode_obj_get_properties *) rec.a3;
		if (object_type_index(get->obj_type) == ARRAY_SIZE(drm_object_types))
			BUG("ioctl args: MODE_OBJ_GETPROPERTIES names a type no object has");
		seen_get[object_type_index(get->obj_type)]++;

		memset(&rec, 0, sizeof(rec));
		fake_ioctl_request = DRM_IOCTL_MODE_OBJ_SETPROPERTY;
		grp->sanitise(grp, &rec);
		if (rec.a3 == FAKE_IOCTL_JUNK_ARG)
			BUG("ioctl args: MODE_OBJ_SETPROPERTY got no struct");
		set = (struct drm_mode_obj_set_property *) rec.a3;
		if (object_type_index(set->obj_type) == ARRAY_SIZE(drm_object_types))
			BUG("ioctl args: MODE_OBJ_SETPROPERTY names a type no object has");
		seen_set[object_type_index(set->obj_type)]++;
	}

	for (i = 0; i < ARRAY_SIZE(drm_object_types); i++) {
		if (seen_get[i] == 0 || seen_set[i] == 0) {
			fprintf(stderr, "object type %#x\n", drm_object_types[i]);
			BUG("ioctl args: a drm object type is never drawn");
		}
	}
}

/*
 * The getters that count what they copy out put element i of an array only
 * while i is below the count the caller passes, and drm_mode_getresources()
 * and the others only fill an array whose count the device does not exceed.
 * A zero count and a null array ask for the counts alone, which the first of
 * userspace's two calls does; the rest of the draws give room for what the
 * kernel writes, in the writable pool.  drm_mode_gamma_get_ioctl() copies
 * only where gamma_size is the CRTC's own, 256 for most, and
 * drm_mode_getblob_ioctl() only where the length is the blob's.
 */
#define DRM_ROOM_MAX	32

struct drm_array {
	size_t ptr, count, elem;
};

#define DRM_ARRAY(_type, _ptr, _count, _elem) \
	{ offsetof(_type, _ptr), offsetof(_type, _count), _elem }

static const struct drm_getter {
	unsigned long request;
	struct drm_array arrays[4];
} drm_getters[] = {
	{ DRM_IOCTL_MODE_GETRESOURCES, {
		DRM_ARRAY(struct drm_mode_card_res, fb_id_ptr, count_fbs, 4),
		DRM_ARRAY(struct drm_mode_card_res, crtc_id_ptr, count_crtcs, 4),
		DRM_ARRAY(struct drm_mode_card_res, connector_id_ptr, count_connectors, 4),
		DRM_ARRAY(struct drm_mode_card_res, encoder_id_ptr, count_encoders, 4) } },
	{ DRM_IOCTL_MODE_GETPLANERESOURCES, {
		DRM_ARRAY(struct drm_mode_get_plane_res, plane_id_ptr, count_planes, 4) } },
	{ DRM_IOCTL_MODE_GETCONNECTOR, {
		DRM_ARRAY(struct drm_mode_get_connector, encoders_ptr, count_encoders, 4),
		DRM_ARRAY(struct drm_mode_get_connector, modes_ptr, count_modes,
			  sizeof(struct drm_mode_modeinfo)),
		DRM_ARRAY(struct drm_mode_get_connector, props_ptr, count_props, 4),
		DRM_ARRAY(struct drm_mode_get_connector, prop_values_ptr, count_props, 8) } },
	{ DRM_IOCTL_MODE_GETPLANE, {
		DRM_ARRAY(struct drm_mode_get_plane, format_type_ptr, count_format_types, 4) } },
	{ DRM_IOCTL_MODE_GETPROPERTY, {
		DRM_ARRAY(struct drm_mode_get_property, values_ptr, count_values, 8),
		DRM_ARRAY(struct drm_mode_get_property, enum_blob_ptr, count_enum_blobs,
			  sizeof(struct drm_mode_property_enum)) } },
	{ DRM_IOCTL_MODE_OBJ_GETPROPERTIES, {
		DRM_ARRAY(struct drm_mode_obj_get_properties, props_ptr, count_props, 4),
		DRM_ARRAY(struct drm_mode_obj_get_properties, prop_values_ptr, count_props, 8) } },
};

static void drm_getters_give_room_for_what_they_copy(void)
{
	static struct syscallrecord rec;
	const struct ioctl_group *grp = fake_ioctl_group("drm");
	unsigned int g, a, b, i;

	if (grp == NULL)
		BUG("ioctl args: the drm group is not linked");

	for (g = 0; g < ARRAY_SIZE(drm_getters); g++) {
		unsigned int room[ARRAY_SIZE(drm_getters[g].arrays)] = { 0 };
		unsigned int n = 0;

		while (n < ARRAY_SIZE(drm_getters[g].arrays) &&
		       drm_getters[g].arrays[n].elem != 0)
			n++;

		for (i = 0; i < ROUNDS; i++) {
			unsigned long long start[ARRAY_SIZE(drm_getters[g].arrays)];
			unsigned long long end[ARRAY_SIZE(drm_getters[g].arrays)];

			memset(&rec, 0, sizeof(rec));
			fake_ioctl_request = drm_getters[g].request;
			grp->sanitise(grp, &rec);
			if (rec.a3 == FAKE_IOCTL_JUNK_ARG)
				BUG("ioctl args: a drm getter got no struct");

			for (a = 0; a < n; a++) {
				const struct drm_array *arr = &drm_getters[g].arrays[a];
				const unsigned char *p = (const unsigned char *) rec.a3;
				uint64_t ptr;
				uint32_t count;

				memcpy(&ptr, p + arr->ptr, sizeof(ptr));
				memcpy(&count, p + arr->count, sizeof(count));
				if ((ptr == 0) != (count == 0) || count > DRM_ROOM_MAX ||
				    (count != 0 &&
				     !range_in_writable_pool(ptr, count * arr->elem))) {
					fprintf(stderr, "request %#lx: array %u: count %u, ptr %#llx\n",
						drm_getters[g].request, a, count,
						(unsigned long long) ptr);
					BUG("ioctl args: a drm getter's array is not room for its count");
				}
				start[a] = ptr;
				end[a] = ptr + count * arr->elem;
				room[a] += count != 0;
			}

			/* Each array is a buffer of its own: the one that ends
			 * the call's draws runs to what the pool hands out
			 * next, and the others stop short of the next. */
			for (a = 0; a < n; a++) {
				size_t kept = reserved_after((const void *) (uintptr_t) start[a]);

				if (start[a] == 0 || kept == SIZE_MAX)
					continue;
				if (end[a] - start[a] > kept)
					BUG("ioctl args: a drm getter's array is shorter than its count");
				for (b = 0; b < n; b++)
					if (b != a && start[b] != 0 &&
					    start[b] < end[a] && start[a] < end[b])
						BUG("ioctl args: two arrays of a drm getter share a buffer");
			}
		}
		for (a = 0; a < n; a++) {
			if (room[a] < ROUNDS * 40 / 100 || room[a] > ROUNDS * 60 / 100) {
				fprintf(stderr, "request %#lx: array %u: %u of %d with room\n",
					drm_getters[g].request, a, room[a], ROUNDS);
				BUG("ioctl args: a drm getter does not ask for room in half its calls");
			}
		}
	}
}

/*
 * drm_version() copies each of the driver's name, date and description into
 * the caller's buffer, up to the length given, and reports the length the
 * string has; a zero length or a null buffer asks for the lengths alone.
 * drm_getunique() does the same for the bus id, once the length reaches it.
 */
static void drm_version_gets_room_for_its_strings(void)
{
	static struct syscallrecord rec;
	const struct ioctl_group *grp = fake_ioctl_group("drm");
	unsigned int i, s, room[3] = { 0 };

	if (grp == NULL)
		BUG("ioctl args: the drm group is not linked");

	for (i = 0; i < ROUNDS; i++) {
		const struct drm_version *v;
		unsigned long start[3];
		size_t lens[3];

		memset(&rec, 0, sizeof(rec));
		fake_ioctl_request = DRM_IOCTL_VERSION;
		grp->sanitise(grp, &rec);
		if (rec.a3 == FAKE_IOCTL_JUNK_ARG)
			BUG("ioctl args: DRM_IOCTL_VERSION got no struct");
		v = (const struct drm_version *) rec.a3;
		start[0] = (unsigned long) v->name;
		start[1] = (unsigned long) v->date;
		start[2] = (unsigned long) v->desc;
		lens[0] = v->name_len;
		lens[1] = v->date_len;
		lens[2] = v->desc_len;

		for (s = 0; s < 3; s++) {
			unsigned int t;

			if ((start[s] == 0) != (lens[s] == 0) || lens[s] > 64 ||
			    (lens[s] != 0 && !range_in_writable_pool(start[s], lens[s]))) {
				fprintf(stderr, "string %u: len %zu, ptr %#lx\n", s,
					lens[s], start[s]);
				BUG("ioctl args: a DRM_IOCTL_VERSION string is not room for its length");
			}
			room[s] += lens[s] != 0;
			for (t = 0; t < 3; t++)
				if (t != s && lens[s] != 0 && lens[t] != 0 &&
				    start[t] < start[s] + lens[s] &&
				    start[s] < start[t] + lens[t])
					BUG("ioctl args: two DRM_IOCTL_VERSION strings share a buffer");
		}
	}
	for (s = 0; s < 3; s++)
		if (room[s] < ROUNDS * 40 / 100 || room[s] > ROUNDS * 60 / 100) {
			fprintf(stderr, "string %u: %u of %d with room\n", s, room[s],
				ROUNDS);
			BUG("ioctl args: DRM_IOCTL_VERSION does not ask for a string in half its calls");
		}

	for (i = 0, s = 0; i < ROUNDS; i++) {
		const struct drm_unique *u;

		memset(&rec, 0, sizeof(rec));
		fake_ioctl_request = DRM_IOCTL_GET_UNIQUE;
		grp->sanitise(grp, &rec);
		if (rec.a3 == FAKE_IOCTL_JUNK_ARG)
			BUG("ioctl args: DRM_IOCTL_GET_UNIQUE got no struct");
		u = (const struct drm_unique *) rec.a3;
		if ((u->unique == NULL) != (u->unique_len == 0) || u->unique_len > 64 ||
		    (u->unique_len != 0 &&
		     !range_in_writable_pool((unsigned long) u->unique, u->unique_len)))
			BUG("ioctl args: DRM_IOCTL_GET_UNIQUE's buffer is not room for its length");
		s += u->unique_len != 0;
	}
	if (s < ROUNDS * 40 / 100 || s > ROUNDS * 60 / 100)
		BUG("ioctl args: DRM_IOCTL_GET_UNIQUE does not ask for the string in half its calls");
}

/* The gamma tables are three arrays of u16 the CRTC's size, and a blob is
 * copied only when the caller's length is its own. */
static void drm_gamma_and_blob_getters_give_room(void)
{
	static struct syscallrecord rec;
	const struct ioctl_group *grp = fake_ioctl_group("drm");
	unsigned int i, gamma = 0, blob = 0;

	if (grp == NULL)
		BUG("ioctl args: the drm group is not linked");

	for (i = 0; i < ROUNDS; i++) {
		const struct drm_mode_crtc_lut *lut;
		const struct drm_mode_get_blob *b;

		memset(&rec, 0, sizeof(rec));
		fake_ioctl_request = DRM_IOCTL_MODE_GETGAMMA;
		grp->sanitise(grp, &rec);
		if (rec.a3 == FAKE_IOCTL_JUNK_ARG)
			BUG("ioctl args: MODE_GETGAMMA got no struct");
		lut = (const struct drm_mode_crtc_lut *) rec.a3;
		if (lut->gamma_size != 0) {
			if (lut->gamma_size != 256 ||
			    !range_in_writable_pool(lut->red, 256 * 2) ||
			    !range_in_writable_pool(lut->green, 256 * 2) ||
			    !range_in_writable_pool(lut->blue, 256 * 2) ||
			    lut->green < lut->red + 256 * 2 ||
			    lut->blue < lut->green + 256 * 2 ||
			    reserved_after((const void *) (uintptr_t) lut->blue) <
			    256 * 2)
				BUG("ioctl args: MODE_GETGAMMA's tables are not room for 256 entries");
			gamma++;
		} else if (lut->red != 0 || lut->green != 0 || lut->blue != 0) {
			BUG("ioctl args: MODE_GETGAMMA has tables but no size");
		}

		memset(&rec, 0, sizeof(rec));
		fake_ioctl_request = DRM_IOCTL_MODE_GETPROPBLOB;
		grp->sanitise(grp, &rec);
		if (rec.a3 == FAKE_IOCTL_JUNK_ARG)
			BUG("ioctl args: MODE_GETPROPBLOB got no struct");
		b = (const struct drm_mode_get_blob *) rec.a3;
		if (b->length != 0) {
			if (b->length > 4096 || !range_in_writable_pool(b->data, b->length) ||
			    reserved_after((const void *) (uintptr_t) b->data) < b->length)
				BUG("ioctl args: MODE_GETPROPBLOB's buffer is not room for its length");
			blob++;
		} else if (b->data != 0) {
			BUG("ioctl args: MODE_GETPROPBLOB has a buffer but no length");
		}
	}
	if (gamma < ROUNDS * 40 / 100 || gamma > ROUNDS * 60 / 100)
		BUG("ioctl args: MODE_GETGAMMA does not ask for tables in half its calls");
	if (blob < ROUNDS * 40 / 100 || blob > ROUNDS * 60 / 100)
		BUG("ioctl args: MODE_GETPROPBLOB does not ask for the blob in half its calls");
}

/*
 * The creators the kernel refuses a random struct for.  drm_mode_create_dumb()
 * answers -EINVAL to a zero width, height or bpp, and drm_syncobj_create_ioctl()
 * and drm_syncobj_destroy_ioctl() to a flag that is not DRM_SYNCOBJ_CREATE_SIGNALED
 * and to a non-zero pad.  The handles are the lowest number a file's table has
 * free, from 1, so the ones a destroy or a map names come from the few the
 * creates make: a handle drawn at random is almost never one of them.
 */
#define DRM_HANDLES_MAX	32
#define DRM_DUMB_DIM_MAX	128

static unsigned long drm_creator_arg(const struct ioctl_group *grp,
				     unsigned long request)
{
	static struct syscallrecord rec;

	memset(&rec, 0, sizeof(rec));
	fake_ioctl_request = request;
	grp->sanitise(grp, &rec);
	if (rec.a3 == FAKE_IOCTL_JUNK_ARG)
		BUG("ioctl args: a drm creator got no struct");
	return rec.a3;
}

static void drm_creators_build_what_the_driver_takes(void)
{
	const struct ioctl_group *grp = fake_ioctl_group("drm");
	unsigned int depths[4] = { 0 }, handles[DRM_HANDLES_MAX + 1] = { 0 };
	unsigned int signaled = 0, i;

	if (grp == NULL)
		BUG("ioctl args: the drm group is not linked");

	for (i = 0; i < ROUNDS; i++) {
		const struct drm_mode_create_dumb *c;
		const struct drm_mode_map_dumb *m;
		const struct drm_mode_destroy_dumb *d;
		const struct drm_syncobj_create *sc;
		const struct drm_syncobj_destroy *sd;

		c = (const struct drm_mode_create_dumb *)
			drm_creator_arg(grp, DRM_IOCTL_MODE_CREATE_DUMB);
		if (c->width < 1 || c->width > DRM_DUMB_DIM_MAX ||
		    c->height < 1 || c->height > DRM_DUMB_DIM_MAX ||
		    c->flags != 0 || c->handle != 0 || c->pitch != 0 || c->size != 0)
			BUG("ioctl args: MODE_CREATE_DUMB is not a buffer the driver makes");
		if (c->bpp % 8 != 0 || c->bpp < 8 || c->bpp > 32)
			BUG("ioctl args: MODE_CREATE_DUMB names a bpp no format has");
		depths[c->bpp / 8 - 1]++;

		m = (const struct drm_mode_map_dumb *)
			drm_creator_arg(grp, DRM_IOCTL_MODE_MAP_DUMB);
		if (m->handle < 1 || m->handle > DRM_HANDLES_MAX || m->pad != 0 ||
		    m->offset != 0)
			BUG("ioctl args: MODE_MAP_DUMB does not name a handle a create makes");
		handles[m->handle]++;

		d = (const struct drm_mode_destroy_dumb *)
			drm_creator_arg(grp, DRM_IOCTL_MODE_DESTROY_DUMB);
		if (d->handle < 1 || d->handle > DRM_HANDLES_MAX)
			BUG("ioctl args: MODE_DESTROY_DUMB does not name a handle a create makes");
		handles[d->handle]++;

		sc = (const struct drm_syncobj_create *)
			drm_creator_arg(grp, DRM_IOCTL_SYNCOBJ_CREATE);
		if (sc->handle != 0 || (sc->flags & ~DRM_SYNCOBJ_CREATE_SIGNALED) != 0)
			BUG("ioctl args: SYNCOBJ_CREATE carries a flag the driver refuses");
		signaled += sc->flags & DRM_SYNCOBJ_CREATE_SIGNALED;

		sd = (const struct drm_syncobj_destroy *)
			drm_creator_arg(grp, DRM_IOCTL_SYNCOBJ_DESTROY);
		if (sd->handle < 1 || sd->handle > DRM_HANDLES_MAX || sd->pad != 0)
			BUG("ioctl args: SYNCOBJ_DESTROY does not name a handle a create makes");
		handles[sd->handle]++;
	}

	for (i = 0; i < ARRAY_SIZE(depths); i++)
		if (depths[i] == 0)
			BUG("ioctl args: MODE_CREATE_DUMB never names a depth");
	for (i = 1; i <= DRM_HANDLES_MAX; i++)
		if (handles[i] == 0)
			BUG("ioctl args: the handles a destroy or a map names do not cover the few a file has");
	if (signaled == 0 || signaled == ROUNDS)
		BUG("ioctl args: SYNCOBJ_CREATE never or always asks for a signaled object");
}

/*
 * The syncobj requests that take an array of handles.  drm_syncobj_array_find()
 * answers -EINVAL to a count past its limit, -EFAULT to an array that is not
 * memory and -ENOENT to a handle the file lacks, and the reset and the signal
 * answer -EINVAL to a zero count and a non-zero pad.  The wait takes only
 * WAIT_ALL, WAIT_FOR_SUBMIT and WAIT_DEADLINE, against an absolute timeout, so
 * the epoch is a poll that never sleeps.
 */
static void drm_syncobj_arrays_name_handles_a_file_has(void)
{
	const struct ioctl_group *grp = fake_ioctl_group("drm");
	unsigned int i, h, flags_seen = 0, counts[5] = { 0 }, handles[DRM_HANDLES_MAX + 1] = { 0 };

	if (grp == NULL)
		BUG("ioctl args: the drm group is not linked");

	for (i = 0; i < ROUNDS; i++) {
		const struct drm_syncobj_array *a;
		const struct drm_syncobj_wait *w;
		unsigned long reqs[3] = { DRM_IOCTL_SYNCOBJ_RESET,
					  DRM_IOCTL_SYNCOBJ_SIGNAL,
					  DRM_IOCTL_SYNCOBJ_WAIT };
		unsigned int r;

		for (r = 0; r < ARRAY_SIZE(reqs); r++) {
			uint64_t ptr;
			uint32_t count, pad;
			const uint32_t *list;

			if (reqs[r] == DRM_IOCTL_SYNCOBJ_WAIT) {
				w = (const struct drm_syncobj_wait *)
					drm_creator_arg(grp, reqs[r]);
				ptr = w->handles;
				count = w->count_handles;
				pad = w->pad;
				if (w->timeout_nsec != 0 ||
				    (w->flags & ~(DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL |
						  DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT |
						  DRM_SYNCOBJ_WAIT_FLAGS_WAIT_DEADLINE)) != 0)
					BUG("ioctl args: SYNCOBJ_WAIT carries a flag the driver refuses or a timeout that sleeps");
				flags_seen |= 1U << w->flags;
			} else {
				a = (const struct drm_syncobj_array *)
					drm_creator_arg(grp, reqs[r]);
				ptr = a->handles;
				count = a->count_handles;
				pad = a->pad;
			}
			if (pad != 0 || count < 1 || count > 4 ||
			    !range_in_writable_pool(ptr, count * sizeof(*list)))
				BUG("ioctl args: a syncobj array is not a few handles in memory");
			list = (const uint32_t *) (uintptr_t) ptr;
			for (h = 0; h < count; h++) {
				if (list[h] < 1 || list[h] > DRM_HANDLES_MAX)
					BUG("ioctl args: a syncobj array names a handle no create makes");
				handles[list[h]]++;
			}
			counts[count]++;
		}
	}
	for (i = 1; i <= 4; i++)
		if (counts[i] == 0)
			BUG("ioctl args: the syncobj arrays do not cover one to four handles");
	for (i = 1; i <= DRM_HANDLES_MAX; i++)
		if (handles[i] == 0)
			BUG("ioctl args: the syncobj arrays do not cover the handles a file has");
	/* The eight subsets of the flags at bits 0, 1 and 3, as bit numbers. */
	if (flags_seen != 0xf0f)
		BUG("ioctl args: SYNCOBJ_WAIT does not draw every subset of its flags");
}

/*
 * drm_ioctl() answers -EINVAL to the DRI1 ioctls, which drm_ioctls[] has had
 * no entry for since Linux 6.8: a core table that lists none of the maps,
 * contexts, buffers, locks, AGP and scatter-gather requests or
 * DRM_IOCTL_MODESET_CTL, the ones a driver without user-space mode setting
 * never had a handler for either.
 */
static void drm_lists_no_ioctl_the_core_table_dropped(void)
{
	static const unsigned int legacy[] = {
		DRM_IOCTL_IRQ_BUSID,
		DRM_IOCTL_GET_MAP,
		DRM_IOCTL_MODESET_CTL,
		DRM_IOCTL_CONTROL,
		DRM_IOCTL_ADD_MAP,
		DRM_IOCTL_ADD_BUFS,
		DRM_IOCTL_MARK_BUFS,
		DRM_IOCTL_INFO_BUFS,
		DRM_IOCTL_MAP_BUFS,
		DRM_IOCTL_FREE_BUFS,
		DRM_IOCTL_RM_MAP,
		DRM_IOCTL_SET_SAREA_CTX,
		DRM_IOCTL_GET_SAREA_CTX,
		DRM_IOCTL_ADD_CTX,
		DRM_IOCTL_RM_CTX,
		DRM_IOCTL_MOD_CTX,
		DRM_IOCTL_GET_CTX,
		DRM_IOCTL_SWITCH_CTX,
		DRM_IOCTL_NEW_CTX,
		DRM_IOCTL_RES_CTX,
		DRM_IOCTL_DMA,
		DRM_IOCTL_LOCK,
		DRM_IOCTL_UNLOCK,
		DRM_IOCTL_AGP_ACQUIRE,
		DRM_IOCTL_AGP_RELEASE,
		DRM_IOCTL_AGP_ENABLE,
		DRM_IOCTL_AGP_INFO,
		DRM_IOCTL_AGP_ALLOC,
		DRM_IOCTL_AGP_FREE,
		DRM_IOCTL_AGP_BIND,
		DRM_IOCTL_AGP_UNBIND,
		DRM_IOCTL_SG_ALLOC,
		DRM_IOCTL_SG_FREE,
	};
	const struct ioctl_group *grp = fake_ioctl_group("drm");
	size_t i, l;

	if (grp == NULL)
		BUG("ioctl args: the drm group is not linked");
	for (i = 0; i < grp->ioctls_cnt; i++) {
		for (l = 0; l < ARRAY_SIZE(legacy); l++) {
			if (grp->ioctls[i].request == legacy[l]) {
				fprintf(stderr, "%s\n", grp->ioctls[i].name);
				BUG("ioctl args: the drm group lists a legacy ioctl the core table dropped");
			}
		}
	}
}
#endif /* USE_DRM */

static const struct ioctl_group *ext_group(void)
{
	const struct ioctl_group *grp = fake_ioctl_group("ext[234]");

	if (grp == NULL)
		BUG("ioctl args: the ext group is not linked");
	return grp;
}

/* Draw one struct from the ext group's sanitiser for @request. */
static unsigned long ext_arg(const struct ioctl_group *grp,
			     unsigned long request)
{
	static struct syscallrecord rec;

	memset(&rec, 0, sizeof(rec));
	fake_ioctl_request = request;
	grp->sanitise(grp, &rec);
	if (rec.a3 == FAKE_IOCTL_JUNK_ARG)
		BUG("ioctl args: an ext request got no struct");
	return rec.a3;
}

/*
 * ext4_ioctl_shutdown() takes the filesystem down, and ext4_ioctl_setuuid()
 * and ext4_ioctl_set_tune_sb() rewrite its superblock.  The group never
 * lists them: a table entry gets the picker's args, and for SHUTDOWN, an
 * _IOR() request whose buffer is not filled, a recycled zero is the valid
 * "going down" flag.  The group holds its cmds, so a pin or a substitution
 * cannot hand one the args built for another.
 */
static void ext_lists_no_cmd_that_rewrites_the_fs(void)
{
	static const unsigned int never[] = {
		EXT4_IOC_SHUTDOWN,
		EXT4_IOC_SETFSUUID,
		EXT4_IOC_SET_TUNE_SB_PARAM,
	};
	const struct ioctl_group *grp = ext_group();
	size_t i, j;

	if (!grp->cmd_held)
		BUG("ioctl args: the ext group lets a pin move a cmd onto another's args");
	for (i = 0; i < grp->ioctls_cnt; i++)
		for (j = 0; j < ARRAY_SIZE(never); j++)
			if (grp->ioctls[i].request == never[j]) {
				fprintf(stderr, "%s\n", grp->ioctls[i].name);
				BUG("ioctl args: the ext group lists a cmd that rewrites the filesystem");
			}
}

/*
 * ext4_ioctl_getuuid() answers a length of 0 with the uuid's size, a length
 * under 16 or any flag -EINVAL, and otherwise copies 16 bytes out after the
 * 8-byte header, which struct fsuuid's flexible array leaves out of the
 * encoded size.  So the struct is made 24 bytes long, and the length takes
 * each of the four shapes.
 */
static void ext_getfsuuid_args_fit_the_copy(void)
{
	const struct ioctl_group *grp = ext_group();
	unsigned int zero = 0, shorter = 0, exact = 0, longer = 0, flagged = 0;
	unsigned int i;

	for (i = 0; i < ROUNDS; i++) {
		struct fsuuid *u = (struct fsuuid *) ext_arg(grp, EXT4_IOC_GETFSUUID);
		size_t need = sizeof(*u) + 16;

		if (reserved_after(u) < need)
			BUG("ioctl args: EXT4_IOC_GETFSUUID's buffer is shorter than the uuid copy");
		if (u->fsu_len == 0)
			zero++;
		else if (u->fsu_len < 16)
			shorter++;
		else if (u->fsu_len == 16)
			exact++;
		else
			longer++;
		if (u->fsu_flags != 0)
			flagged++;
	}

	if (zero == 0 || shorter == 0 || exact == 0 || longer == 0)
		BUG("ioctl args: a length shape of EXT4_IOC_GETFSUUID is never drawn");
	/* Exact is five draws in eight, and the other three each one in eight. */
	if (exact < ROUNDS * 5 / 8 - ROUNDS / 8)
		BUG("ioctl args: EXT4_IOC_GETFSUUID mostly asks for a length the kernel refuses");
	/* A flag is one call in sixteen; none of them reaches the copy. */
	if (flagged == 0 || flagged > ROUNDS / 8)
		BUG("ioctl args: EXT4_IOC_GETFSUUID flags are not drawn about one call in sixteen");
}

/*
 * ext4_ioctl_get_es_cache() reads the fiemap header and fills as many extents
 * after it as fm_extent_count allows, which the encoded size, the header's,
 * does not cover: the struct is made as long as the count it carries needs.
 * A length of 0 is -EINVAL, a flag but SYNC and CACHE is -EBADR, so most
 * calls carry neither, and the count takes 0 and some nonzero value, the
 * one that reaches the copy-out of the extents.
 */
#define ES_CACHE_COUNT_MAX	32

static void ext_get_es_cache_args_fit_the_extents(void)
{
	const struct ioctl_group *grp = ext_group();
	unsigned int none = 0, some = 0, no_length = 0, odd_flags = 0;
	unsigned int i;

	for (i = 0; i < ROUNDS; i++) {
		struct fiemap *fm = (struct fiemap *) ext_arg(grp, EXT4_IOC_GET_ES_CACHE);
		size_t need = sizeof(*fm) + (size_t) fm->fm_extent_count *
			      sizeof(struct fiemap_extent);

		if (fm->fm_extent_count > ES_CACHE_COUNT_MAX)
			BUG("ioctl args: EXT4_IOC_GET_ES_CACHE asks for more extents than it makes room for");
		if (reserved_after(fm) < need)
			BUG("ioctl args: EXT4_IOC_GET_ES_CACHE's buffer is shorter than its extent count");
		if (fm->fm_extent_count == 0)
			none++;
		else
			some++;
		if (fm->fm_length == 0)
			no_length++;
		if (fm->fm_flags & ~(FIEMAP_FLAG_SYNC | FIEMAP_FLAG_CACHE))
			odd_flags++;
	}

	if (none == 0 || some == 0)
		BUG("ioctl args: EXT4_IOC_GET_ES_CACHE never draws a count of 0 or a nonzero one");
	if (no_length > ROUNDS / 4)
		BUG("ioctl args: EXT4_IOC_GET_ES_CACHE mostly asks for a length of 0");
	if (odd_flags > ROUNDS / 4)
		BUG("ioctl args: EXT4_IOC_GET_ES_CACHE mostly sets a flag the kernel refuses");
}

/*
 * ext4_ioctl_checkpoint() flushes the journal, and with ZEROOUT or DISCARD
 * zeroes or discards all of it, all on the real filesystem the testfile is
 * on.  A word that is valid, no unknown bit and not both of the two, must
 * carry DRY_RUN, which makes the kernel return once it has checked; the
 * rest are refused by those checks.  Each valid shape has to turn up.
 */
static void ext_checkpoint_never_flushes_the_journal(void)
{
	const struct ioctl_group *grp = ext_group();
	unsigned int dry = 0, dry_discard = 0, dry_zeroout = 0, refused = 0;
	unsigned int i;

	for (i = 0; i < ROUNDS; i++) {
		__u32 flags = *(__u32 *) ext_arg(grp, EXT4_IOC_CHECKPOINT);
		bool valid = !(flags & ~EXT4_IOC_CHECKPOINT_FLAG_VALID) &&
			     !((flags & EXT4_IOC_CHECKPOINT_FLAG_DISCARD) &&
			       (flags & EXT4_IOC_CHECKPOINT_FLAG_ZEROOUT));

		if (!valid) {
			refused++;
			continue;
		}
		if (!(flags & EXT4_IOC_CHECKPOINT_FLAG_DRY_RUN)) {
			fprintf(stderr, "flags %#x\n", flags);
			BUG("ioctl args: EXT4_IOC_CHECKPOINT is drawn with flags that flush the journal");
		}
		if (flags == EXT4_IOC_CHECKPOINT_FLAG_DRY_RUN)
			dry++;
		else if (flags == (EXT4_IOC_CHECKPOINT_FLAG_DRY_RUN |
				   EXT4_IOC_CHECKPOINT_FLAG_DISCARD))
			dry_discard++;
		else
			dry_zeroout++;
	}

	if (dry == 0 || dry_discard == 0 || dry_zeroout == 0 || refused == 0)
		BUG("ioctl args: a flag shape of EXT4_IOC_CHECKPOINT is never drawn");
}

/*
 * The hidraw, input and joystick groups list their variable-length cmds
 * with a length of 0 and rewrite a2 to a random length after the pick,
 * whose a3 was built for the size-0 request: a scalar the kernel's copy
 * of the new length then faults on.  A rewritten request that encodes a
 * size has to get a writable buffer of it, as ioctl_arg_for_request()
 * builds, and the length has to stay inside _IOC_SIZE, since one that
 * spills into the direction bits misses the handler's exact match.
 * input's EVIOCGBIT draws its event index unbounded one time in ten, on
 * purpose, which can change any field, hence eight in ten.  The fd is
 * -1, so a request that falls through to the EFAULT probe does not
 * probe the test's own stdin.
 */
#define REWRITE_ROUNDS	400

static const struct ioctl_group *group_listing(unsigned int request)
{
	const struct ioctl_group *const *grps;
	unsigned int n, g;
	size_t i;

	grps = fake_ioctl_groups(&n);
	for (g = 0; g < n; g++)
		for (i = 0; i < grps[g]->ioctls_cnt; i++)
			if (grps[g]->ioctls[i].request == request)
				return grps[g];
	return NULL;
}

static void size_rewrites_rebuild_the_arg(void)
{
	static const unsigned int listed[] = {
		HIDIOCGRAWNAME(0), EVIOCGNAME(0), JSIOCGNAME(0),
	};
	static struct syscallrecord rec;
	unsigned int g;

	for (g = 0; g < ARRAY_SIZE(listed); g++) {
		const struct ioctl_group *grp = group_listing(listed[g]);
		size_t i;

		if (grp == NULL)
			BUG("ioctl args: a size-rewriting group is not linked");

		for (i = 0; i < grp->ioctls_cnt; i++) {
			const struct ioctl *ioc = &grp->ioctls[i];
			unsigned int rewritten = 0, kept_dir = 0;
			int round;

			if (_IOC_DIR(ioc->request) == _IOC_NONE ||
			    _IOC_SIZE(ioc->request) != 0)
				continue;

			for (round = 0; round < REWRITE_ROUNDS; round++) {
				unsigned long size;

				memset(&rec, 0, sizeof(rec));
				rec.a1 = (unsigned long) -1;
				fake_ioctl_request = ioc->request;
				grp->sanitise(grp, &rec);
				if (rec.a2 == ioc->request)
					continue;
				rewritten++;
				if (_IOC_DIR(rec.a2) != _IOC_DIR(ioc->request))
					continue;
				kept_dir++;
				size = _IOC_SIZE(rec.a2);
				if (_IOC_TYPE(rec.a2) == 0 || size == 0)
					continue;
				if (size > page_size)
					size = page_size;
				if (!range_in_writable_pool(rec.a3, size)) {
					fprintf(stderr, "%s: a3 %#lx is no buffer for the rewritten request %#lx\n",
						ioc->name, rec.a3, rec.a2);
					BUG("ioctl args: a size rewrite kept the size-0 request's arg");
				}
			}

			if (rewritten == 0) {
				fprintf(stderr, "%s: never rewritten\n", ioc->name);
				BUG("ioctl args: a size-0 cmd is never given a length");
			}
			if (kept_dir < rewritten * 8 / 10) {
				fprintf(stderr, "%s: %u of %u rewrites kept the direction\n",
					ioc->name, kept_dir, rewritten);
				BUG("ioctl args: a size rewrite spills into the direction bits");
			}
		}
	}
}

/*
 * A request whose number encodes no size, as the legacy raw constants do,
 * goes to the EFAULT probe, and when the probe finds that the kernel
 * dereferences the arg, the arg has to be memory it can copy to and from:
 * a scalar is refused EFAULT on every call, the probe's verdict standing
 * for the whole run.  SIOCGIFFLAGS on a socket copies a struct ifreq from
 * the arg, so the probe calls it a pointer.
 */
static void size0_pointer_requests_get_a_buffer(void)
{
	const struct ioctl_group *grp = group_listing(SIOCGIFFLAGS);
	int fd, round;

	if (grp == NULL)
		BUG("ioctl args: the socket group is not linked");

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) {
		printf("(no AF_INET socket, size-0 pointer check skipped) ");
		return;
	}
	if (ioctl_efault_classify(grp, fd, SIOCGIFFLAGS) != IOCTL_ARG_POINTER)
		BUG("ioctl args: the probe does not call SIOCGIFFLAGS a pointer");

	for (round = 0; round < 16; round++) {
		unsigned long arg = ioctl_arg_for_request(grp, fd, SIOCGIFFLAGS);

		if (!range_in_writable_pool(arg, page_size)) {
			fprintf(stderr, "SIOCGIFFLAGS: arg %#lx is no buffer\n", arg);
			BUG("ioctl args: a size-0 request the probe calls a pointer got no buffer");
		}
	}
	close(fd);
}

extern int (*fake_ioctl_hook)(int fd, unsigned long request, void *arg);	/* procfs_self_test.c */

static unsigned int probes_sent;

/* The driver, which copies the arg in. */
static int probe_answers_efault(int fd, unsigned long request, void *arg)
{
	(void) fd;
	(void) request;
	(void) arg;
	probes_sent++;
	errno = EFAULT;
	return -1;
}

/*
 * A child with a seccomp filter of its own may have ioctl() answered by the
 * filter instead of the driver, with whatever errno its ERRNO return names,
 * and a probe's verdict stands for every child for the rest of the run.
 * Such a child sends no probe and caches nothing, so the next child that
 * asks still probes the driver.  The hook answers every probe, so no fd is
 * touched.
 */
static void filtered_children_send_no_probe(void)
{
	const struct ioctl_group *grp = group_listing(SIOCGIFMTU);
	int fd = open("/dev/null", O_RDONLY);

	if (grp == NULL)
		BUG("ioctl args: the socket group is not linked");
	if (fd < 0)
		BUG("ioctl args: cannot open /dev/null");
	memset(shm->ioctl_efault_cache, 0, sizeof(shm->ioctl_efault_cache));
	fake_ioctl_hook = probe_answers_efault;
	probes_sent = 0;

	seccomp_own_filter = true;
	if (ioctl_efault_classify(grp, fd, SIOCGIFMTU) != IOCTL_ARG_UNKNOWN ||
	    probes_sent != 0)
		BUG("ioctl args: a child with a seccomp filter of its own sent the EFAULT probe");

	seccomp_own_filter = false;
	if (ioctl_efault_classify(grp, fd, SIOCGIFMTU) != IOCTL_ARG_POINTER ||
	    probes_sent != 2)
		BUG("ioctl args: a filtered child's call left a verdict, or the next child sent no probe");

	fake_ioctl_hook = NULL;
	memset(shm->ioctl_efault_cache, 0, sizeof(shm->ioctl_efault_cache));
	close(fd);
}

/* The driver of an fd the group does not claim, which knows no such request. */
static int probe_answers_enotty(int fd, unsigned long request, void *arg)
{
	(void) fd;
	(void) request;
	(void) arg;
	probes_sent++;
	errno = ENOTTY;
	return -1;
}

/*
 * A group drawn at random, or after find_ioctl_group() found none, is
 * paired with the fd of some other driver.  It answers a request it does
 * not know with ENOTTY, which the probe reads as a scalar, and that
 * verdict would stand for every child and for the group's own fds.  Such a
 * call looks the cache up and sends nothing, so a verdict a call that
 * claimed the fd stored is still served, and one that did not leaves the
 * next claimed call to probe its own driver.
 */
static void unclaimed_fds_send_no_probe(void)
{
	const struct ioctl_group *grp = group_listing(SIOCGIFMTU);
	int fd = open("/dev/null", O_RDONLY);

	if (grp == NULL)
		BUG("ioctl args: the socket group is not linked");
	if (fd < 0)
		BUG("ioctl args: cannot open /dev/null");
	memset(shm->ioctl_efault_cache, 0, sizeof(shm->ioctl_efault_cache));
	probes_sent = 0;

	ioctl_fd_claimed = false;
	fake_ioctl_hook = probe_answers_enotty;
	if (ioctl_efault_classify(grp, fd, SIOCGIFMTU) != IOCTL_ARG_UNKNOWN ||
	    probes_sent != 0)
		BUG("ioctl args: an fd the group does not claim was probed");

	ioctl_fd_claimed = true;
	fake_ioctl_hook = probe_answers_efault;
	if (ioctl_efault_classify(grp, fd, SIOCGIFMTU) != IOCTL_ARG_POINTER ||
	    probes_sent != 2)
		BUG("ioctl args: an unclaimed call's probe left a verdict, or the claimed call sent none");

	ioctl_fd_claimed = false;
	fake_ioctl_hook = probe_answers_enotty;
	probes_sent = 0;
	if (ioctl_efault_classify(grp, fd, SIOCGIFMTU) != IOCTL_ARG_POINTER ||
	    probes_sent != 0)
		BUG("ioctl args: an unclaimed call did not read the cached verdict");

	ioctl_fd_claimed = true;
	fake_ioctl_hook = NULL;
	memset(shm->ioctl_efault_cache, 0, sizeof(shm->ioctl_efault_cache));
	close(fd);
}

/*
 * The driver of an fd answers for the kind of fd it is: do_vfs_ioctl()
 * serves FIOQSIZE for a directory, a symlink and a regular file, and
 * answers a pipe or a device ENOTTY, and a socket whose proto_ops->ioctl is
 * sock_no_ioctl() (AF_UNIX's has no ifreq request) answers EOPNOTSUPP before
 * it reads a pointer, where AF_INET reads one.  The hook is such a driver.
 */
static int answers_by_kind(int fd, unsigned long request, void *arg)
{
	struct stat st;
	socklen_t len;
	int domain;

	(void) request;
	(void) arg;
	probes_sent++;
	if (fstat(fd, &st) != 0) {
		errno = EBADF;
		return -1;
	}
	if (S_ISSOCK(st.st_mode)) {
		len = sizeof(domain);
		if (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &len) != 0)
			domain = AF_UNSPEC;
		errno = domain == AF_INET ? EFAULT : EOPNOTSUPP;
		return -1;
	}
	/* An anon inode file has no type in its mode: not a regular file. */
	errno = S_ISREG(st.st_mode) ? EFAULT : ENOTTY;
	return -1;
}

/*
 * The probe's verdict is the kernel's answer for that kind of fd and request,
 * not for the group's whole range of fds: a pipe's ENOTTY would stand as
 * SCALAR for a regular file that takes a pointer, and a PF_UNIX socket's
 * EOPNOTSUPP as INCONCLUSIVE for every inet socket, for the rest of the run.
 * Each kind probes for itself and then reads its own verdict from the cache.
 */
static void verdicts_are_per_kind_of_fd(void)
{
	const struct ioctl_group *grp = group_listing(SIOCGIFMTU);
	int pipefd[2], file, timer, unix_sock, inet_sock;

	if (grp == NULL)
		BUG("ioctl args: the socket group is not linked");
	file = memfd_create("efault-kind", 0);
	timer = timerfd_create(CLOCK_MONOTONIC, 0);
	unix_sock = socket(AF_UNIX, SOCK_DGRAM, 0);
	inet_sock = socket(AF_INET, SOCK_DGRAM, 0);
	if (pipe(pipefd) != 0 || file < 0 || timer < 0 || unix_sock < 0 ||
	    inet_sock < 0)
		BUG("ioctl args: cannot make the fds of each kind");

	memset(shm->ioctl_efault_cache, 0, sizeof(shm->ioctl_efault_cache));
	fake_ioctl_hook = answers_by_kind;
	probes_sent = 0;

	if (ioctl_efault_classify(grp, pipefd[0], FIOQSIZE) != IOCTL_ARG_SCALAR ||
	    probes_sent != 2)
		BUG("ioctl args: a pipe was not probed as a scalar");
	if (ioctl_efault_classify(grp, file, FIOQSIZE) != IOCTL_ARG_POINTER ||
	    probes_sent != 4)
		BUG("ioctl args: a regular file read the verdict a pipe cached");
	if (ioctl_efault_classify(grp, pipefd[1], FIOQSIZE) != IOCTL_ARG_SCALAR ||
	    probes_sent != 4)
		BUG("ioctl args: a pipe's verdict was not served from the cache");
	if (ioctl_efault_classify(grp, timer, FIOQSIZE) != IOCTL_ARG_SCALAR ||
	    probes_sent != 6)
		BUG("ioctl args: an anon inode file, which has no type, was not probed for itself");
	if (ioctl_efault_classify(grp, file, FIOQSIZE) != IOCTL_ARG_POINTER ||
	    probes_sent != 6)
		BUG("ioctl args: a regular file's verdict was not served from the cache");

	if (ioctl_efault_classify(grp, unix_sock, SIOCGIFMTU) !=
	    IOCTL_ARG_INCONCLUSIVE || probes_sent != 8)
		BUG("ioctl args: a PF_UNIX socket was not probed");
	if (ioctl_efault_classify(grp, inet_sock, SIOCGIFMTU) != IOCTL_ARG_POINTER ||
	    probes_sent != 10)
		BUG("ioctl args: an inet socket read the verdict a PF_UNIX socket cached");
	if (ioctl_efault_classify(grp, unix_sock, SIOCGIFMTU) !=
	    IOCTL_ARG_INCONCLUSIVE || probes_sent != 10)
		BUG("ioctl args: a PF_UNIX socket's verdict was not served from the cache");

	/* An fd that is not open has no kind, and nothing to probe. */
	close(pipefd[0]);
	close(pipefd[1]);
	if (ioctl_efault_classify(grp, pipefd[0], FIOQSIZE + 1) !=
	    IOCTL_ARG_UNKNOWN || probes_sent != 10)
		BUG("ioctl args: a closed fd was probed");

	fake_ioctl_hook = NULL;
	memset(shm->ioctl_efault_cache, 0, sizeof(shm->ioctl_efault_cache));
	close(file);
	close(timer);
	close(unix_sock);
	close(inet_sock);
}

/*
 * A request that encodes a direction and a size, as _IOW(..., int) does,
 * but whose driver takes the arg as the value itself, wants a number up to
 * the largest the driver accepts, not the pointer a buffer is.  The table of
 * its group says so, and the arg ioctl_arg_for_request() makes holds to it.
 */
struct by_value {
	unsigned int request;
	unsigned int max;
};

static void requests_that_take_a_value(const char *what,
				       const struct by_value *cases,
				       unsigned int n)
{
	unsigned int c;

	for (c = 0; c < n; c++) {
		const struct ioctl_group *grp = group_listing(cases[c].request);
		unsigned int distinct = 0, round;
		const struct ioctl *ioc = NULL;
		unsigned long first = 0;
		bool saw_max = false;
		size_t i;

		if (grp == NULL)
			BUG("ioctl args: a by-value request is in no linked group");
		for (i = 0; i < grp->ioctls_cnt; i++)
			if (grp->ioctls[i].request == cases[c].request)
				ioc = &grp->ioctls[i];
		if (!ioc->by_value || ioc->value_max != cases[c].max) {
			fprintf(stderr, "%s: %s: by_value %d, max %u, want %u\n",
				what, ioc->name, ioc->by_value, ioc->value_max,
				cases[c].max);
			BUG("ioctl args: a request that takes a value is not listed as one");
		}

		for (round = 0; round < ROUNDS; round++) {
			unsigned long arg = ioctl_arg_for_request(grp, 0,
							cases[c].request);

			if (arg > cases[c].max) {
				fprintf(stderr, "%s: %s: arg %#lx past %u\n",
					what, ioc->name, arg, cases[c].max);
				BUG("ioctl args: a request that takes a value got more than it takes");
			}
			if (round == 0)
				first = arg;
			else if (arg != first)
				distinct = 1;
			if (arg == cases[c].max)
				saw_max = true;
		}
		if (cases[c].max != 0 && !distinct) {
			fprintf(stderr, "%s: %s\n", what, ioc->name);
			BUG("ioctl args: a request that takes a value always got the same one");
		}
		/* A small range is covered, the largest value in it too. */
		if (cases[c].max <= 64 && !saw_max) {
			fprintf(stderr, "%s: %s\n", what, ioc->name);
			BUG("ioctl args: a request that takes a value never got its largest");
		}
	}
}

static void uinput_bit_requests_take_a_value(void)
{
	static const struct by_value cases[] = {
		{ UI_SET_EVBIT, EV_MAX },
		{ UI_SET_KEYBIT, KEY_MAX },
		{ UI_SET_RELBIT, REL_MAX },
		{ UI_SET_ABSBIT, ABS_MAX },
		{ UI_SET_MSCBIT, MSC_MAX },
		{ UI_SET_LEDBIT, LED_MAX },
		{ UI_SET_SNDBIT, SND_MAX },
		{ UI_SET_FFBIT, FF_MAX },
		{ UI_SET_SWBIT, SW_MAX },
		{ UI_SET_PROPBIT, INPUT_PROP_MAX },
	};
	const struct ioctl_group *grp = group_listing(UI_SET_PHYS);
	unsigned int round;

	requests_that_take_a_value("uinput", cases, ARRAY_SIZE(cases));

	/* UI_SET_PHYS takes the name's address, which a value would not be. */
	if (grp == NULL)
		BUG("ioctl args: the uinput group is not linked");
	for (round = 0; round < 16; round++) {
		unsigned long arg = ioctl_arg_for_request(grp, 0, UI_SET_PHYS);

		if (!range_in_writable_pool(arg, 1))
			BUG("ioctl args: UI_SET_PHYS got no buffer");
	}
}

/*
 * rtc_dev_ioctl() passes the arg of RTC_IRQP_SET to rtc_irq_set_freq() as
 * the frequency, and refuses one above rtc->max_user_freq, 64 unless the
 * driver says otherwise, with -EACCES to a task without CAP_SYS_RESOURCE.  The
 * epoch request is a value too.  The READ requests write theirs through the
 * arg, a buffer the sanitiser makes, and the setters get none.
 */
static void rtc_setters_take_a_value(void)
{
	static const struct by_value cases[] = {
		{ RTC_IRQP_SET, 64 },
		{ RTC_EPOCH_SET, 2100 },
	};
	static const unsigned long setters[] = { RTC_IRQP_SET, RTC_EPOCH_SET };
	static const unsigned long getters[] = { RTC_IRQP_READ, RTC_EPOCH_READ };
	const struct ioctl_group *grp = group_listing(RTC_IRQP_SET);
	static struct syscallrecord rec;
	unsigned int i, round;

	requests_that_take_a_value("rtc", cases, ARRAY_SIZE(cases));

	for (i = 0; i < ARRAY_SIZE(setters); i++) {
		for (round = 0; round < 16; round++) {
			memset(&rec, 0, sizeof(rec));
			fake_ioctl_request = setters[i];
			grp->sanitise(grp, &rec);
			if (rec.a3 != FAKE_IOCTL_JUNK_ARG)
				BUG("ioctl args: an rtc setter's value was replaced by a buffer");
		}
	}
	for (i = 0; i < ARRAY_SIZE(getters); i++) {
		memset(&rec, 0, sizeof(rec));
		fake_ioctl_request = getters[i];
		grp->sanitise(grp, &rec);
		if (!range_in_writable_pool(rec.a3, sizeof(unsigned long)))
			BUG("ioctl args: an rtc getter got no buffer to write its answer in");
	}
}

/*
 * evdev_do_ioctl() reads the arg of EVIOCRMFF as the effect id and decides
 * EVIOCGRAB and EVIOCREVOKE on whether it is non-null: a pointer always
 * grabs, never ungrabs, and is refused -EINVAL by the revoke.
 */
static void evdev_requests_take_a_value(void)
{
	static const struct by_value cases[] = {
		{ EVIOCRMFF, FF_MAX_EFFECTS },
		{ EVIOCGRAB, 1 },
		{ EVIOCREVOKE, 0 },
	};

	requests_that_take_a_value("evdev", cases, ARRAY_SIZE(cases));
}

/*
 * The kernel has no handler left for these: a cdrom or a SCSI generic node
 * answers each -ENOTTY (or -EINVAL) without reading the arg, so a draw of one
 * is a call that can only fail.  By name, since CDROMAUDIOBUFSIZ is the number
 * of SCSI_IOCTL_GET_IDLUN, which a SCSI node does answer.
 */
static void cdrom_and_scsi_list_no_cmd_without_a_handler(void)
{
	static const char *const dead[] = {
		"CDROMAUDIOBUFSIZ", "CDROMGETSPINDOWN", "CDROMSETSPINDOWN",
		"CDROMREADALL", "CDROMREADCOOKED", "CDROMSEEK",
		"DVD_WRITE_STRUCT", "SCSI_IOCTL_TAGGED_ENABLE",
		"SCSI_IOCTL_TAGGED_DISABLE", "SG_SET_TRANSFORM",
	};
	const struct ioctl_group *const *grps;
	unsigned int n, g, d;
	size_t i;

	grps = fake_ioctl_groups(&n);
	for (g = 0; g < n; g++) {
		for (i = 0; i < grps[g]->ioctls_cnt; i++) {
			for (d = 0; d < ARRAY_SIZE(dead); d++) {
				if (strcmp(grps[g]->ioctls[i].name, dead[d]) != 0)
					continue;
				fprintf(stderr, "%s\n", dead[d]);
				BUG("ioctl args: a group lists a cmd no kernel handler is left for");
			}
		}
	}
	if (group_listing(CDROMREADMODE1) == NULL ||
	    group_listing(SG_IO) == NULL ||
	    group_listing(SCSI_IOCTL_SEND_COMMAND) == NULL)
		BUG("ioctl args: the cdrom or a SCSI group is not linked");
}

/*
 * seccomp_notify_set_flags() reads the arg itself as the flags and answers
 * -EINVAL to any bit but SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP, though the
 * request encodes a __u64: the buffer pointer it was given is always such a
 * bit.  Its arg is 0 or the one flag.
 */
static void seccomp_set_flags_takes_a_value(void)
{
	static const struct by_value cases[] = {
		{ SECCOMP_IOCTL_NOTIF_SET_FLAGS, SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP },
	};

	requests_that_take_a_value("seccomp-notif", cases, ARRAY_SIZE(cases));
}

/*
 * A SONET request reaches the device the way an ATM_* one does:
 * do_vcc_ioctl() reads the arg as a struct atmif_sioc and atm_dev_ioctl()
 * hands the device's ioctl op the pointer in it, never the arg itself.  The
 * payload built bare, as an int or a stats struct, is read as the sioc and
 * names no device and no buffer.
 */
static void sonet_requests_are_wrapped_in_a_sioc(void)
{
	static const struct {
		unsigned long request;
		size_t size;
		int value_max;		/* -1: the driver writes it */
	} cases[] = {
		{ SONET_GETSTAT, sizeof(struct sonet_stats), -1 },
		{ SONET_GETSTATZ, sizeof(struct sonet_stats), -1 },
		{ SONET_SETDIAG, sizeof(int), 0xff },
		{ SONET_CLRDIAG, sizeof(int), 0xff },
		{ SONET_GETDIAG, sizeof(int), -1 },
		{ SONET_SETFRAMING, sizeof(int), 1 },
		{ SONET_GETFRAMING, sizeof(int), -1 },
		{ SONET_GETFRSENSE, SONET_FRSENSE_SIZE, -1 },
	};
	const struct ioctl_group *grp = fake_ioctl_group("atm");
	unsigned int c, round;

	if (grp == NULL)
		BUG("ioctl args: the atm group is not linked");

	for (c = 0; c < ARRAY_SIZE(cases); c++) {
		unsigned int first = 0;
		bool varied = false;

		for (round = 0; round < 64; round++) {
			static struct syscallrecord rec;
			struct atmif_sioc *sioc;

			memset(&rec, 0, sizeof(rec));
			fake_ioctl_request = cases[c].request;
			grp->sanitise(grp, &rec);

			sioc = (struct atmif_sioc *) rec.a3;
			if (rec.a3 == FAKE_IOCTL_JUNK_ARG ||
			    !range_in_writable_pool(rec.a3, sizeof(*sioc)))
				BUG("ioctl args: a SONET request got no struct atmif_sioc");
			if (sioc->arg == NULL || sioc->length < (int) cases[c].size ||
			    !range_in_writable_pool((unsigned long) sioc->arg, sioc->length)) {
				fprintf(stderr, "request %#lx: arg %p, length %d, want %zu\n",
					cases[c].request, sioc->arg, sioc->length,
					cases[c].size);
				BUG("ioctl args: a SONET request's sioc holds less than it moves");
			}
			if (cases[c].value_max >= 0) {
				unsigned int value = *(unsigned int *) sioc->arg;

				if (value > (unsigned int) cases[c].value_max) {
					fprintf(stderr, "request %#lx: value %#x\n",
						cases[c].request, value);
					BUG("ioctl args: a SONET request moves a value the driver refuses");
				}
				if (round == 0)
					first = value;
				else if (value != first)
					varied = true;
			}
		}
		if (cases[c].value_max >= 0 && !varied) {
			fprintf(stderr, "request %#lx\n", cases[c].request);
			BUG("ioctl args: a SONET request that takes a value always got the same one");
		}
	}
}

/*
 * hidraw_ioctl() refuses HIDIOCREVOKE with -EINVAL for a non-zero arg, which
 * a pointer is.
 */
static void hidraw_revoke_takes_a_value(void)
{
	static const struct by_value cases[] = {
		{ HIDIOCREVOKE, 0 },
	};

	requests_that_take_a_value("hidraw", cases, ARRAY_SIZE(cases));
}

#ifdef USE_VFIO
/*
 * vfio_container_ioctl_check_extension() switches on the arg itself, and the
 * type1 driver answers 1 to the extension numbers it has, 1 to 10 at most
 * (VFIO_UPDATE_VADDR the last), where it answers 0 to a pointer.
 * vfio_ioctl_set_iommu() hands its arg to the drivers' VFIO_CHECK_EXTENSION
 * the same way.
 */
static void vfio_extension_requests_take_a_value(void)
{
	static const struct by_value cases[] = {
		{ VFIO_CHECK_EXTENSION, 10 },
		{ VFIO_SET_IOMMU, 10 },
	};

	requests_that_take_a_value("vfio", cases, ARRAY_SIZE(cases));
}
#endif

/*
 * HIDIOCGRDESC reads the length from the first word of its struct, refuses
 * one past HID_MAX_DESCRIPTOR_SIZE - 1 with -EINVAL, and writes that many
 * bytes from value[], which sits four bytes in: a length that fits the page
 * the buffer is capped at.
 */
static void hidraw_rdesc_gets_a_bounded_length(void)
{
	const struct ioctl_group *grp = group_listing(HIDIOCGRDESC);
	static struct syscallrecord rec;
	unsigned int round, past = 0, zero = 0;

	if (grp == NULL)
		BUG("ioctl args: the hidraw group is not linked");
	for (round = 0; round < ROUNDS; round++) {
		const struct hidraw_report_descriptor *d;

		memset(&rec, 0, sizeof(rec));
		fake_ioctl_request = HIDIOCGRDESC;
		grp->sanitise(grp, &rec);
		d = (const struct hidraw_report_descriptor *) rec.a3;
		if (rec.a3 == FAKE_IOCTL_JUNK_ARG ||
		    !range_in_writable_pool(rec.a3, page_size))
			BUG("ioctl args: HIDIOCGRDESC got no page of its own");
		if (d->size > page_size - offsetof(struct hidraw_report_descriptor, value))
			past++;
		if (d->size == 0)
			zero++;
	}
	if (past != 0)
		BUG("ioctl args: a HIDIOCGRDESC length runs the write past the buffer");
	if (zero == ROUNDS)
		BUG("ioctl args: HIDIOCGRDESC always asks for nothing");
}

/*
 * _perf_ioctl() reads the arg of PERF_EVENT_IOC_SET_OUTPUT as an fd, -1 for
 * none, and answers -EBADF to any number that is not a perf event; takes
 * PERF_EVENT_IOC_PAUSE_OUTPUT as !!arg, so a pointer pauses and never
 * resumes; reads a perf_event_attr from MODIFY_ATTRIBUTES, which
 * perf_event_modify_attr() takes only of a breakpoint event of the same type
 * and hw_breakpoint_parse() only with a length of 1, 2, 4 or 8, an address
 * aligned to it and an execute breakpoint as long as a long; reads a string
 * from SET_FILTER; and answers QUERY_BPF -EPERM before the copy unless the
 * caller has CAP_PERFMON, which no child does, so what matters there is the
 * struct perf_event_query_bpf.
 */
extern int fake_typed_fd;	/* ioctl_sanitise_test.c */

#define PERF_POOLED_FD	77

static unsigned long perf_arg(const struct ioctl_group *grp,
			      unsigned long request)
{
	static struct syscallrecord rec;

	memset(&rec, 0, sizeof(rec));
	fake_ioctl_request = request;
	grp->sanitise(grp, &rec);
	return rec.a3;
}

static void perf_set_output_and_pause(const struct ioctl_group *grp)
{
	unsigned int i, none = 0, pooled = 0, paused = 0, resumed = 0;

	fake_typed_fd = PERF_POOLED_FD;
	for (i = 0; i < ROUNDS; i++) {
		unsigned long arg = perf_arg(grp, PERF_EVENT_IOC_SET_OUTPUT);

		if (arg == (unsigned long) -1L)
			none++;
		else if (arg == PERF_POOLED_FD)
			pooled++;
		else
			BUG("ioctl args: a perf set-output arg is neither -1 nor a pooled perf fd");
	}
	if (none < ROUNDS * 9 / 100 || none > ROUNDS * 16 / 100)
		BUG("ioctl args: perf set-output is not -1 one call in eight");
	if (pooled == 0)
		BUG("ioctl args: perf set-output never names another event");
	fake_typed_fd = -1;

	for (i = 0; i < ROUNDS; i++) {
		unsigned long arg = perf_arg(grp, PERF_EVENT_IOC_PAUSE_OUTPUT);

		if (arg == 0)
			resumed++;
		else if (arg == 1)
			paused++;
		else
			BUG("ioctl args: a perf pause-output arg is not 0 or 1");
	}
	if (paused == 0 || resumed == 0)
		BUG("ioctl args: perf pause-output never pauses, or never resumes");
}

static void perf_modify_attributes(const struct ioctl_group *grp)
{
	unsigned int i, types = 0;

	for (i = 0; i < ROUNDS; i++) {
		unsigned long arg = perf_arg(grp, PERF_EVENT_IOC_MODIFY_ATTRIBUTES);
		const struct perf_event_attr *a = (const void *) arg;
		struct perf_event_attr want;

		if (!range_in_writable_pool(arg, sizeof(*a)))
			BUG("ioctl args: perf modify-attributes got no struct");
		memset(&want, 0, sizeof(want));
		want.size = sizeof(want);
		want.type = PERF_TYPE_BREAKPOINT;
		want.bp_type = a->bp_type;
		want.bp_len = a->bp_len;
		want.bp_addr = a->bp_addr;
		if (memcmp(a, &want, sizeof(want)) != 0)
			BUG("ioctl args: perf modify-attributes is more than a sized breakpoint attr");
		if (a->bp_type < 1 || a->bp_type > 4 ||
		    (a->bp_len != 1 && a->bp_len != 2 && a->bp_len != 4 &&
		     a->bp_len != 8) ||
		    a->bp_addr == 0 || a->bp_addr % a->bp_len != 0 ||
		    (a->bp_type == 4 && a->bp_len != sizeof(long)))
			BUG("ioctl args: a breakpoint hw_breakpoint_parse() refuses");
		types |= 1U << a->bp_type;
	}
	if (types != (2U | 4U | 8U | 16U))
		BUG("ioctl args: perf modify-attributes does not reach every breakpoint type");
}

static void perf_filter_and_query(const struct ioctl_group *grp)
{
	unsigned int i, known = 0, ids_seen = 0, ids_max = 0;

	for (i = 0; i < ROUNDS; i++) {
		unsigned long arg = perf_arg(grp, PERF_EVENT_IOC_SET_FILTER);
		const char *f = (const char *) arg;

		if (!range_in_writable_pool(arg, page_size))
			BUG("ioctl args: a perf filter is not a page of our own");
		if (strncmp(f, "common_pid", 10) == 0 ||
		    strncmp(f, "filter 0x", 9) == 0 ||
		    strncmp(f, "start 0x", 8) == 0 ||
		    strncmp(f, "stop 0x", 7) == 0) {
			/* A short string with its NUL, not one that runs on
			 * into what the page held before. */
			if (memchr(f, '\0', 64) == NULL)
				BUG("ioctl args: a perf filter is not a short NUL-terminated string");
			known++;
		}
	}
	/* Seven calls in eight; the random page is never one of them. */
	if (known < ROUNDS * 84 / 100 || known > ROUNDS * 91 / 100)
		BUG("ioctl args: perf filters are not seven in eight valid ones");

	for (i = 0; i < ROUNDS; i++) {
		unsigned long arg = perf_arg(grp, PERF_EVENT_IOC_QUERY_BPF);
		const struct perf_event_query_bpf *q = (const void *) arg;

		if (!range_in_writable_pool(arg, sizeof(*q)))
			BUG("ioctl args: perf query-bpf got no struct");
		if (q->ids_len > 16 || q->prog_cnt != 0)
			BUG("ioctl args: a perf query-bpf struct asks for more than 16 ids, or starts with a count");
		ids_seen |= 1U << q->ids_len;
		if (q->ids_len > ids_max)
			ids_max = q->ids_len;
	}
	if (ids_max != 16 || __builtin_popcount(ids_seen) < 8)
		BUG("ioctl args: perf query-bpf does not ask for a range of ids");
}

static void perf_requests_take_what_the_kernel_reads(void)
{
	const struct ioctl_group *grp = group_listing(PERF_EVENT_IOC_SET_OUTPUT);

	if (grp == NULL)
		BUG("ioctl args: the perf_event group is not linked");

	perf_set_output_and_pause(grp);
	perf_modify_attributes(grp);
	perf_filter_and_query(grp);
}

/*
 * The kernel arms a uffd once, with the first UFFDIO_API that succeeds,
 * and nothing reads these fds: one armed without UFFD_FEATURE_SIGBUS
 * leaves a later fault on a range it registered asleep in
 * handle_userfault() until the watchdog.  userfaultfd() pools its fds
 * unarmed, so the group's handshake may be the one that arms them.
 */
static void userfaultfd_api_always_asks_sigbus(void)
{
	static struct syscallrecord rec;
	const struct ioctl_group *grp = fake_ioctl_group("userfaultfd");
	unsigned int i, others = 0;

	if (grp == NULL)
		BUG("ioctl args: the userfaultfd group is not linked");

	fake_rand_bitmask_draws = true;
	for (i = 0; i < ROUNDS; i++) {
		const struct uffdio_api *ua;

		memset(&rec, 0, sizeof(rec));
		fake_ioctl_request = UFFDIO_API;
		grp->sanitise(grp, &rec);
		if (rec.a3 == FAKE_IOCTL_JUNK_ARG)
			BUG("ioctl args: UFFDIO_API got no struct");

		ua = (const struct uffdio_api *) rec.a3;
		if (!(ua->features & UFFD_FEATURE_SIGBUS))
			BUG("ioctl args: a UFFDIO_API handshake without UFFD_FEATURE_SIGBUS");
		if (ua->features & ~(__u64) UFFD_FEATURE_SIGBUS)
			others++;
	}
	fake_rand_bitmask_draws = false;
	if (others == 0)
		BUG("ioctl args: UFFDIO_API never asks for a feature past SIGBUS");
}

/*
 * The fallback device each tunnel module makes in every netns, the parm its
 * handler reads (ip_tunnel_siocdevprivate(), ip6_tnl_siocdevprivate(),
 * ip6gre_tunnel_siocdevprivate(), vti6_siocdevprivate()), and what its add
 * and change take: the protocols ipip_tunnel_ioctl_verify_protocol(),
 * ipgre_tunnel_ctl(), vti_tunnel_ctl() and ipip6_valid_ip_proto() allow, or
 * the IPv6 protos (MPLS left out); ip6gre reads none.  vti alone does not
 * refuse fragment bits, and the GRE kinds refuse GRE_VERSION and
 * GRE_ROUTING.
 */
enum tunnel_parm_model { MODEL_IP, MODEL_IP6, MODEL_IP6_2 };

static const struct {
	const char *fallback;
	enum tunnel_parm_model parm;
	unsigned char protos[3];
	unsigned int n_protos;	/* 0: any */
	bool frag_checked;
	bool gre;
} tunnel_models[] = {
	{ "tunl0",	MODEL_IP,	{ 0, IPPROTO_IPIP }, 2, true, false },
	{ "gre0",	MODEL_IP,	{ IPPROTO_GRE }, 1, true, true },
	{ "ip_vti0",	MODEL_IP,	{ IPPROTO_IPIP }, 1, false, false },
	{ "sit0",	MODEL_IP,	{ 0, IPPROTO_IPIP, IPPROTO_IPV6 }, 3, true, false },
	{ "ip6tnl0",	MODEL_IP6,	{ 0, IPPROTO_IPIP, IPPROTO_IPV6 }, 3, false, false },
	{ "ip6gre0",	MODEL_IP6_2,	{ 0 }, 0, false, true },
	{ "ip6_vti0",	MODEL_IP6_2,	{ 0, IPPROTO_IPV6 }, 2, false, false },
};

#define TUNNEL_ROUNDS	2000

/* The name a tunnel cmd's add makes on each kind's fallback, learned. */
static char tunnel_names[ARRAY_SIZE(tunnel_models)][IFNAMSIZ];

/* The tunnel model whose fallback, or whose learned tunnel, is @name. */
static int tunnel_model(const char *name)
{
	unsigned int m;

	for (m = 0; m < ARRAY_SIZE(tunnel_models); m++)
		if (strcmp(name, tunnel_models[m].fallback) == 0 ||
		    (tunnel_names[m][0] != '\0' &&
		     strcmp(name, tunnel_names[m]) == 0))
			return m;
	return -1;
}

static bool tunnel_proto_taken(unsigned int m, unsigned char proto)
{
	unsigned int i;

	if (tunnel_models[m].n_protos == 0)
		return true;
	for (i = 0; i < tunnel_models[m].n_protos; i++)
		if (tunnel_models[m].protos[i] == proto)
			return true;
	return false;
}

/* The parm's name, or NULL when it runs past IFNAMSIZ. */
static const char *tunnel_parm_name(unsigned int m, const void *data)
{
	const char *name = data;	/* each parm opens with it */

	(void) m;
	return memchr(name, '\0', IFNAMSIZ) != NULL ? name : NULL;
}

/* Whether model @m's add and change take the parm at @data. */
static bool tunnel_parm_taken(unsigned int m, const void *data)
{
	const struct ip6_tnl_parm2 *p62 = data;
	const struct ip6_tnl_parm *p6 = data;
	const struct ip_tunnel_parm *p = data;

	if (tunnel_parm_name(m, data) == NULL)
		return false;
	switch (tunnel_models[m].parm) {
	case MODEL_IP:
		if (p->iph.version != 4 || p->iph.ihl != 5 ||
		    !tunnel_proto_taken(m, p->iph.protocol))
			return false;
		if (tunnel_models[m].frag_checked &&
		    (p->iph.frag_off & htons(~0x4000)))
			return false;
		return !tunnel_models[m].gre ||
		       !((p->i_flags | p->o_flags) & (GRE_VERSION | GRE_ROUTING));
	case MODEL_IP6:
		return tunnel_proto_taken(m, p6->proto);
	case MODEL_IP6_2:
		if (!tunnel_proto_taken(m, p62->proto))
			return false;
		return !tunnel_models[m].gre ||
		       !((p62->i_flags | p62->o_flags) & (GRE_VERSION | GRE_ROUTING));
	}
	return false;
}

/* Draw one arg of @cmd from the socket group; NULL when it kept the
 * picker's. */
static const void *socket_request(const struct ioctl_group *grp,
				  unsigned long cmd)
{
	static struct syscallrecord rec;

	memset(&rec, 0, sizeof(rec));
	fake_ioctl_request = cmd;
	grp->sanitise(grp, &rec);
	if (rec.a3 == FAKE_IOCTL_JUNK_ARG)
		return NULL;
	return (const void *) rec.a3;
}

/* The bridge the socket group's SIOCBRADDBR makes, learned. */
static char bridge_name[IFNAMSIZ];

/*
 * br_dev_siocdevprivate(): a BRCTL_ cmd it handles, a timer inside what
 * br_set_hello_time(), br_set_max_age() and, with STP on,
 * br_set_forward_delay() take (1 to 10, 6 to 40 and 2 to 30 seconds, in
 * clock ticks of USER_HZ, 100), a port that is an ifindex, and somewhere for
 * BRCTL_GET_BRIDGE_INFO to copy to.
 */
static bool bridge_args_taken(const unsigned long *args)
{
	switch (args[0]) {
	case BRCTL_SET_BRIDGE_FORWARD_DELAY:
		return args[1] >= 200 && args[1] <= 3000;
	case BRCTL_SET_BRIDGE_HELLO_TIME:
		return args[1] >= 100 && args[1] <= 1000;
	case BRCTL_SET_BRIDGE_MAX_AGE:
		return args[1] >= 600 && args[1] <= 4000;
	case BRCTL_SET_AGEING_TIME:
	case BRCTL_SET_BRIDGE_STP_STATE:
	case BRCTL_SET_BRIDGE_PRIORITY:
		return true;
	case BRCTL_ADD_IF:
	case BRCTL_DEL_IF:
	case BRCTL_GET_BRIDGE_INFO:
		return args[1] != 0;
	}
	return false;
}

/*
 * br_ioctl_stub() reads IFNAMSIZ bytes of name for SIOCBRADDBR and
 * SIOCBRDELBR, and an ifreq naming a bridge, with the port's ifindex, for
 * SIOCBRADDIF and SIOCBRDELIF.  The group builds each seven times in eight,
 * and every one names the bridge its add makes, so the add, the ports and
 * the delete meet one device.
 */
static void socket_bridge_requests_name_one_bridge(void)
{
	static const unsigned long cmds[] = {
		SIOCBRADDBR, SIOCBRDELBR, SIOCBRADDIF, SIOCBRDELIF,
	};
	const struct ioctl_group *grp = fake_ioctl_group("[socket]");
	unsigned int built = 0, drawn = 0;
	unsigned int c, i;

	if (grp == NULL)
		BUG("ioctl args: the socket group is not linked");

	for (c = 0; c < ARRAY_SIZE(cmds); c++) {
		for (i = 0; i < TUNNEL_ROUNDS; i++) {
			const char *arg = socket_request(grp, cmds[c]);
			const char *name = arg;

			drawn++;
			if (arg == NULL)
				continue;
			built++;
			if (cmds[c] == SIOCBRADDIF || cmds[c] == SIOCBRDELIF) {
				const struct ifreq *ifr = (const void *) arg;

				name = ifr->ifr_name;
				if (ifr->ifr_ifindex <= 0)
					BUG("ioctl args: a bridge port is no ifindex");
			}
			if (memchr(name, '\0', IFNAMSIZ) == NULL || name[0] == '\0')
				BUG("ioctl args: a bridge request names no bridge");
			if (bridge_name[0] == '\0')
				strcpy(bridge_name, name);
			else if (strcmp(name, bridge_name) != 0)
				BUG("ioctl args: two bridge requests name two bridges");
		}
	}
	if (built < drawn * 0.80 || built > drawn * 0.95) {
		fprintf(stderr, "bridge cmds: %u of %u built\n", built, drawn);
		BUG("ioctl args: the bridge cmds are not mostly built");
	}
}

/*
 * dev_ioctl() finds the device a tunnel cmd acts on by ifr_name, and its
 * handler reads the parm of its kind behind ifr_data.  The group builds
 * the request seven times in eight.  One in eight of those names the
 * bridge, whose handler takes the old bridge ioctls through any
 * SIOCDEVPRIVATE cmd; the rest name a fallback device half the time and
 * the tunnel an add on that kind's fallback names the rest, so that the
 * add, the change and the delete meet one device.  The parm takes the
 * kind's add and change seven times in eight, and names that tunnel 15
 * times in 16 of those.  Over thousands of requests the bounds are many
 * standard deviations out.
 */
static void socket_tunnel_requests_name_their_device(void)
{
	static const unsigned long cmds[] = {
		SIOCGETTUNNEL, SIOCADDTUNNEL, SIOCDELTUNNEL, SIOCCHGTUNNEL,
	};
	const struct ioctl_group *grp = fake_ioctl_group("[socket]");
	unsigned int built = 0, drawn = 0, fallbacks = 0, bridged = 0;
	unsigned int changes = 0, taken = 0, named = 0;
	unsigned int c, i;

	if (grp == NULL)
		BUG("ioctl args: the socket group is not linked");

	/* Learn the tunnel each kind's add makes from its fallback's adds. */
	for (i = 0; i < TUNNEL_ROUNDS; i++) {
		const struct ifreq *ifr = socket_request(grp, SIOCADDTUNNEL);
		const char *name;
		int m;

		if (ifr == NULL || memchr(ifr->ifr_name, '\0', IFNAMSIZ) == NULL)
			continue;
		for (m = 0; m < (int) ARRAY_SIZE(tunnel_models); m++)
			if (strcmp(ifr->ifr_name, tunnel_models[m].fallback) == 0)
				break;
		if (m == (int) ARRAY_SIZE(tunnel_models) ||
		    !tunnel_parm_taken(m, ifr->ifr_data))
			continue;
		name = tunnel_parm_name(m, ifr->ifr_data);
		if (name[0] != '\0' && tunnel_names[m][0] == '\0')
			strcpy(tunnel_names[m], name);
	}

	for (c = 0; c < ARRAY_SIZE(cmds); c++) {
		for (i = 0; i < TUNNEL_ROUNDS; i++) {
			const struct ifreq *ifr = socket_request(grp, cmds[c]);
			const char *name;
			int m;

			drawn++;
			if (ifr == NULL)
				continue;
			built++;
			if (strncmp(ifr->ifr_name, bridge_name, IFNAMSIZ) == 0) {
				bridged++;
				if (ifr->ifr_data == NULL ||
				    !bridge_args_taken((const void *) ifr->ifr_data))
					BUG("ioctl args: an old bridge ioctl the bridge refuses");
				continue;
			}
			if (memchr(ifr->ifr_name, '\0', IFNAMSIZ) == NULL ||
			    (m = tunnel_model(ifr->ifr_name)) < 0) {
				fprintf(stderr, "ifr_name %.16s\n", ifr->ifr_name);
				BUG("ioctl args: a tunnel request names no tunnel device");
			}
			if (ifr->ifr_data == NULL)
				BUG("ioctl args: a tunnel request carries no parm");
			fallbacks += strcmp(ifr->ifr_name,
					    tunnel_models[m].fallback) == 0;
			if (cmds[c] != SIOCADDTUNNEL && cmds[c] != SIOCCHGTUNNEL)
				continue;
			changes++;
			if (!tunnel_parm_taken(m, ifr->ifr_data))
				continue;
			taken++;
			name = tunnel_parm_name(m, ifr->ifr_data);
			named += strcmp(name, tunnel_names[m]) == 0;
		}
	}

	if (built < drawn * 0.80 || built > drawn * 0.95 ||
	    bridged < built * 0.08 || bridged > built * 0.18 ||
	    fallbacks < (built - bridged) * 0.40 ||
	    fallbacks > (built - bridged) * 0.60 ||
	    taken < changes * 0.80 || named < taken * 0.85) {
		fprintf(stderr, "tunnel cmds: %u of %u built, %u name the bridge, "
			"%u a fallback, %u of %u adds and changes taken, "
			"%u of those name the tunnel\n", built, drawn, bridged,
			fallbacks, taken, changes, named);
		BUG("ioctl args: the tunnel requests are not ones the tunnel handlers take");
	}
}

/*
 * CDROMREADMODE1, CDROMREADMODE2 and CDROMREADRAW read a struct cdrom_msf
 * from the arg and copy the block they read back over it
 * (mmc_ioctl_cdrom_read_data()), so the arg has to be a buffer of the
 * block, opening with a minute, second and frame on an 80-minute disc
 * that msf_to_lba() takes to a block >= 0.
 */
#define CDROM_READ_ROUNDS	400

static void cdrom_reads_get_a_block_buffer(void)
{
	static const struct {
		unsigned int request;
		size_t block;
	} reads[] = {
		{ CDROMREADMODE1, CD_FRAMESIZE },
		{ CDROMREADMODE2, CD_FRAMESIZE_RAW0 },
		{ CDROMREADRAW, CD_FRAMESIZE_RAW },
	};
	static struct syscallrecord rec;
	unsigned int i, round;

	for (i = 0; i < ARRAY_SIZE(reads); i++) {
		const struct ioctl_group *grp = group_listing(reads[i].request);
		unsigned int on_disc = 0;

		if (grp == NULL)
			BUG("ioctl args: the cdrom group is not linked");

		for (round = 0; round < CDROM_READ_ROUNDS; round++) {
			const struct cdrom_msf *msf;

			memset(&rec, 0, sizeof(rec));
			rec.a1 = (unsigned long) -1;
			fake_ioctl_request = reads[i].request;
			grp->sanitise(grp, &rec);
			if (!range_in_writable_pool(rec.a3, reads[i].block))
				BUG("ioctl args: a cdrom read's arg is no buffer of its block");
			msf = (const struct cdrom_msf *) rec.a3;
			on_disc += msf->cdmsf_min0 < 80 &&
				   msf->cdmsf_sec0 < CD_SECS &&
				   msf->cdmsf_frame0 < CD_FRAMES &&
				   (msf->cdmsf_min0 * CD_SECS + msf->cdmsf_sec0) *
				   CD_FRAMES + msf->cdmsf_frame0 >= CD_MSF_OFFSET;
		}
		if (on_disc < CDROM_READ_ROUNDS * 9 / 10)
			BUG("ioctl args: a cdrom read seldom names a block on the disc");
	}
}

/*
 * ep_eventpoll_bp_ioctl() in fs/eventpoll.c answers EPIOCSPARAMS -EINVAL
 * for a nonzero pad, a busy_poll_usecs past S32_MAX or a prefer_busy_poll
 * past 1, and -EPERM for a busy_poll_budget past NAPI_POLL_WEIGHT (64)
 * without CAP_NET_ADMIN, which no child holds.  The draw stays within the
 * first three, and goes past the budget only now and then, for the -EPERM.
 */
#define EPOLL_UNPRIV_BUDGET	64

static void epoll_params_pass_the_checks(void)
{
	static struct syscallrecord rec;
	const struct ioctl_group *grp = fake_ioctl_group("epoll");
	unsigned int i, over = 0;

	if (grp == NULL)
		BUG("ioctl args: the epoll group is not linked");

	for (i = 0; i < ROUNDS; i++) {
		const struct epoll_params *p;

		memset(&rec, 0, sizeof(rec));
		fake_ioctl_request = EPIOCSPARAMS;
		grp->sanitise(grp, &rec);
		if (rec.a3 == FAKE_IOCTL_JUNK_ARG)
			BUG("ioctl args: EPIOCSPARAMS got no struct");

		p = (const struct epoll_params *) rec.a3;
		if (p->__pad != 0 || p->busy_poll_usecs > INT32_MAX ||
		    p->prefer_busy_poll > 1)
			BUG("ioctl args: epoll params the kernel refuses with -EINVAL");
		if (p->busy_poll_budget > EPOLL_UNPRIV_BUDGET)
			over++;
	}
	if (over == 0 || over > ROUNDS / 4) {
		fprintf(stderr, "%u of %u budgets past %u\n", over, ROUNDS,
			EPOLL_UNPRIV_BUDGET);
		BUG("ioctl args: an EPIOCSPARAMS budget a child may not set is drawn too often, or never");
	}
}

/*
 * mtdchar_ioctl() holds the erase, write, lock, bad-block and OTP-lock cmds
 * to FMODE_WRITE, and a host's flash takes them, so the group draws them
 * only for a device whose sysfs name says it is emulated.  An fd that is no
 * MTD character device at all, which the group may be handed when it is
 * drawn without regard to the fd, gets a read instead, and the group holds
 * its cmds so that the pair it drew is the pair that is sent.
 */
static void mtd_writes_go_only_to_an_emulated_device(void)
{
	static const unsigned long writes[] = {
		MEMERASE, MEMERASE64, MEMLOCK, MEMUNLOCK, MEMSETBADBLOCK,
		MEMWRITEOOB, MEMWRITEOOB64, OTPLOCK,
#ifdef MEMWRITE
		MEMWRITE,
#endif
#ifdef OTPERASE
		OTPERASE,
#endif
	};
	static const unsigned long reads[] = {
		MEMGETINFO, MEMREADOOB, MEMREADOOB64, MEMGETBADBLOCK,
		OTPGETREGIONINFO, OTPSELECT, ECCGETSTATS,
#ifdef MEMISLOCKED
		MEMISLOCKED,
#endif
#ifdef MEMREAD
		MEMREAD,
#endif
	};
	static struct syscallrecord rec;
	const struct ioctl_group *grp = fake_ioctl_group("mtd");
	int fds[3], pipefd[2];
	size_t i, j;

	if (grp == NULL)
		BUG("ioctl args: the mtd group is not linked");
	if (!grp->cmd_held)
		BUG("ioctl args: the mtd group lets a pin move a write onto another device");

	fds[0] = open("/dev/null", O_RDWR | O_CLOEXEC);
	if (fds[0] < 0 || pipe(pipefd) != 0)
		BUG("ioctl args: cannot open a device for the mtd group");
	fds[1] = pipefd[0];
	fds[2] = -1;

	for (j = 0; j < ARRAY_SIZE(fds); j++) {
		for (i = 0; i < ARRAY_SIZE(writes); i++) {
			memset(&rec, 0, sizeof(rec));
			rec.a1 = (unsigned long) fds[j];
			fake_ioctl_request = writes[i];
			grp->sanitise(grp, &rec);
			if (rec.a2 == writes[i]) {
				fprintf(stderr, "cmd %#lx for fd %d\n", writes[i], fds[j]);
				BUG("ioctl args: an mtd write cmd is drawn for a device not named emulated");
			}
		}
		for (i = 0; i < ARRAY_SIZE(reads); i++) {
			memset(&rec, 0, sizeof(rec));
			rec.a1 = (unsigned long) fds[j];
			fake_ioctl_request = reads[i];
			grp->sanitise(grp, &rec);
			if (rec.a2 != reads[i]) {
				fprintf(stderr, "cmd %#lx for fd %d became %#lx\n",
					reads[i], fds[j], (unsigned long) rec.a2);
				BUG("ioctl args: an mtd cmd that writes nothing is turned away");
			}
		}
	}
	close(fds[0]);
	close(pipefd[0]);
	close(pipefd[1]);
}

/*
 * mtd_dev_is_emulated() reads /sys/class/mtd/mtdN/name for an MTD character
 * device, minor 2N and the read-only twin at 2N + 1, and takes the names the
 * three emulating drivers give: mtdram's one, nandsim's partitions and
 * block2mtd's, which carry the block device they stand on.  A name that
 * only resembles one, an empty one, a device of another major and one with
 * no directory are flash.
 */
static void mtd_emulated_devices_are_named_by_sysfs(void)
{
	static const struct {
		const char *name;
		bool emulated;
	} rows[] = {
		{ "mtdram test device\n", true },
		{ "NAND simulator partition 0\n", true },
		{ "NAND simulator partition 12", true },
		{ "block2mtd: /dev/loop0\n", true },
		{ "spi0.0\n", false },
		{ "mtdram test devic\n", false },
		{ "mtdram test device 2\n", false },
		{ "NAND simulator partition\n", false },
		{ "block2mtd:\n", false },
		{ "\n", false },
		{ "", false },
	};
	char dir[] = "/tmp/trinity-mtd-XXXXXX";
	char path[128];
	unsigned int i;
	int fd;

	if (mkdtemp(dir) == NULL)
		BUG("ioctl args: cannot make a mtd class directory");
	for (i = 0; i < ARRAY_SIZE(rows); i++) {
		snprintf(path, sizeof(path), "%s/mtd%u", dir, i);
		if (mkdir(path, 0700) != 0)
			BUG("ioctl args: cannot make an mtd directory");
		snprintf(path, sizeof(path), "%s/mtd%u/name", dir, i);
		fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
		if (fd < 0 ||
		    write(fd, rows[i].name, strlen(rows[i].name)) !=
				(ssize_t) strlen(rows[i].name))
			BUG("ioctl args: cannot write an mtd name");
		close(fd);
	}

	for (i = 0; i < ARRAY_SIZE(rows); i++) {
		if (mtd_dev_is_emulated(dir, makedev(MTD_CHAR_MAJOR, 2 * i)) !=
			    rows[i].emulated ||
		    mtd_dev_is_emulated(dir, makedev(MTD_CHAR_MAJOR, 2 * i + 1)) !=
			    rows[i].emulated) {
			fprintf(stderr, "name \"%s\"\n", rows[i].name);
			BUG("ioctl args: an mtd device is judged emulated by the wrong name");
		}
		if (mtd_dev_is_emulated(dir, makedev(MTD_CHAR_MAJOR + 1, 2 * i)))
			BUG("ioctl args: a device of another major is judged an mtd one");
	}
	if (mtd_dev_is_emulated(dir, makedev(MTD_CHAR_MAJOR, 2 * ARRAY_SIZE(rows))))
		BUG("ioctl args: an mtd device with no sysfs directory is judged emulated");

	for (i = 0; i < ARRAY_SIZE(rows); i++) {
		snprintf(path, sizeof(path), "%s/mtd%u/name", dir, i);
		unlink(path);
		snprintf(path, sizeof(path), "%s/mtd%u", dir, i);
		rmdir(path);
	}
	rmdir(dir);
}

/*
 * mtdchar_ioctl() reads an int for OTPSELECT and takes MTD_OTP_OFF,
 * MTD_OTP_FACTORY or MTD_OTP_USER, anything else being -EINVAL, and it
 * copies up to 4096 bytes of region info to the arg of OTPGETREGIONINFO,
 * though the request encodes one struct otp_info, so the buffer has to
 * hold them.
 */
#define MTDCHAR_OTP_INFO_MAX	4096

static void mtd_otp_requests_take_what_the_kernel_reads(void)
{
	static struct syscallrecord rec;
	const struct ioctl_group *grp = fake_ioctl_group("mtd");
	unsigned int seen[MTD_OTP_USER + 1] = { 0 };
	unsigned int i;

	if (grp == NULL)
		BUG("ioctl args: the mtd group is not linked");

	for (i = 0; i < ROUNDS; i++) {
		int mode;

		memset(&rec, 0, sizeof(rec));
		fake_ioctl_request = OTPSELECT;
		grp->sanitise(grp, &rec);
		if (rec.a3 == FAKE_IOCTL_JUNK_ARG)
			BUG("ioctl args: OTPSELECT got no int");
		memcpy(&mode, (const void *) rec.a3, sizeof(mode));
		if (mode < MTD_OTP_OFF || mode > MTD_OTP_USER)
			BUG("ioctl args: OTPSELECT names a mode the kernel refuses");
		seen[mode]++;
	}
	for (i = 0; i < ARRAY_SIZE(seen); i++) {
		if (seen[i] == 0) {
			fprintf(stderr, "mode %u\n", i);
			BUG("ioctl args: OTPSELECT never draws an OTP mode");
		}
	}

	for (i = 0; i < ROUNDS; i++) {
		memset(&rec, 0, sizeof(rec));
		fake_ioctl_request = OTPGETREGIONINFO;
		grp->sanitise(grp, &rec);
		if (rec.a3 == FAKE_IOCTL_JUNK_ARG ||
		    reserved_after((const void *) rec.a3) < MTDCHAR_OTP_INFO_MAX)
			BUG("ioctl args: OTPGETREGIONINFO gets less than the 4096 bytes the kernel copies out");
	}
}

/*
 * What MEMGETINFO answers for the device the ranges below are drawn in: a
 * toy NAND of two 2 KiB erase blocks, 1 KiB pages and 16 bytes of OOB, small
 * enough that a range that ran past the end is a common draw, not a rare one.
 */
static const struct mtd_info_user mtd_geo = {
	.type = MTD_NANDFLASH, .size = 4096, .erasesize = 2048,
	.writesize = 1024, .oobsize = 16,
};

static int mtd_geometry_known(int fd, unsigned long request, void *arg)
{
	(void) fd;
	if (request != MEMGETINFO) {
		errno = ENOTTY;
		return -1;
	}
	memcpy(arg, &mtd_geo, sizeof(mtd_geo));
	return 0;
}

static int mtd_geometry_unknown(int fd, unsigned long request, void *arg)
{
	(void) fd;
	(void) request;
	(void) arg;
	errno = ENOTTY;
	return -1;
}

/* Whether the arg a read cmd drew lies inside mtd_geo as its kernel path takes it. */
static bool mtd_range_inside(unsigned long cmd, unsigned long arg)
{
	switch (cmd) {
	case MEMISLOCKED: {
		const struct erase_info_user *e = (const struct erase_info_user *) arg;

		return e->length != 0 && e->start % mtd_geo.erasesize == 0 &&
		       e->length % mtd_geo.erasesize == 0 &&
		       (uint64_t) e->start + e->length <= mtd_geo.size;
	}
	case MEMREADOOB: {
		const struct mtd_oob_buf *o = (const struct mtd_oob_buf *) arg;

		return o->start % mtd_geo.writesize == 0 && o->start < mtd_geo.size &&
		       o->length <= mtd_geo.oobsize;
	}
	case MEMREADOOB64: {
		const struct mtd_oob_buf64 *o = (const struct mtd_oob_buf64 *) arg;

		return o->start % mtd_geo.writesize == 0 && o->start < mtd_geo.size &&
		       o->length <= mtd_geo.oobsize;
	}
#ifdef MEMREAD
	case MEMREAD: {
		const struct mtd_read_req *r = (const struct mtd_read_req *) arg;

		return r->start % mtd_geo.writesize == 0 &&
		       r->start + r->len <= mtd_geo.size &&
		       r->ooblen <= mtd_geo.oobsize;
	}
#endif
	default: {
		const __u64 *off = (const __u64 *) arg;

		return *off % mtd_geo.erasesize == 0 && *off < mtd_geo.size;
	}
	}
}

/*
 * The offset and length cmds take a start and a length that the kernel's own
 * checks bound by the device: erase blocks for the erase and lock ranges and
 * the bad-block offset, pages and the OOB size for the OOB and page cmds.
 * Where MEMGETINFO gives the geometry the group draws inside it seven times
 * in eight, and the rest stay uniform for the refusals; where it gives none
 * the draws are all uniform.  The read cmds stand for the writes that share
 * their draw: the group sends no write to a device it does not know to be
 * emulated.
 */
static void mtd_ranges_fall_inside_the_device(void)
{
	static const unsigned long cmds[] = {
		MEMISLOCKED, MEMREADOOB, MEMREADOOB64, MEMGETBADBLOCK,
#ifdef MEMREAD
		MEMREAD,
#endif
	};
	static struct syscallrecord rec;
	const struct ioctl_group *grp = fake_ioctl_group("mtd");
	int fd = open("/dev/null", O_RDWR | O_CLOEXEC);
	unsigned int i, known, unknown;
	size_t j;

	if (grp == NULL || fd < 0)
		BUG("ioctl args: the mtd group is not linked");

	for (j = 0; j < ARRAY_SIZE(cmds); j++) {
		known = unknown = 0;
		for (i = 0; i < ROUNDS; i++) {
			fake_ioctl_hook = mtd_geometry_known;
			memset(&rec, 0, sizeof(rec));
			rec.a1 = (unsigned long) fd;
			fake_ioctl_request = cmds[j];
			grp->sanitise(grp, &rec);
			known += mtd_range_inside(cmds[j], rec.a3);

			fake_ioctl_hook = mtd_geometry_unknown;
			memset(&rec, 0, sizeof(rec));
			rec.a1 = (unsigned long) fd;
			grp->sanitise(grp, &rec);
			unknown += mtd_range_inside(cmds[j], rec.a3);
		}
		fake_ioctl_hook = NULL;
		if (known < ROUNDS * 3 / 4 || known == ROUNDS ||
		    unknown > ROUNDS / 8) {
			fprintf(stderr, "cmd %#lx: %u of %u inside with the geometry, %u without\n",
				cmds[j], known, ROUNDS, unknown);
			BUG("ioctl args: an mtd range is not drawn inside the device, or never outside it");
		}
	}
	close(fd);
}

#ifdef USE_AUTOFS_DEV_IOCTL
/*
 * _autofs_dev_ioctl() in fs/autofs/dev-ioctl.c answers -ENOTTY to a request
 * outside the run from AUTOFS_DEV_IOCTL_VERSION to
 * AUTOFS_DEV_IOCTL_ISMOUNTPOINT.  The AUTOFS_IOC_* commands are the root
 * directory of an autofs mount's, which trinity never has, so /dev/autofs's
 * group lists the dev-ioctl run alone.
 */
static void autofs_lists_only_the_dev_ioctls(void)
{
	const struct ioctl_group *grp = fake_ioctl_group("autofs");
	size_t i;

	if (grp == NULL || grp->ioctls_cnt == 0)
		BUG("ioctl args: the autofs group is not linked, or lists nothing");

	for (i = 0; i < grp->ioctls_cnt; i++) {
		unsigned int req = grp->ioctls[i].request;

		if (_IOC_TYPE(req) == AUTOFS_IOCTL &&
		    _IOC_NR(req) >= _IOC_NR(AUTOFS_DEV_IOCTL_VERSION) &&
		    _IOC_NR(req) <= _IOC_NR(AUTOFS_DEV_IOCTL_ISMOUNTPOINT))
			continue;
		fprintf(stderr, "%s\n", grp->ioctls[i].name);
		BUG("ioctl args: the autofs group lists a request /dev/autofs answers -ENOTTY");
	}
}
#endif

void ioctl_args_self_check(void);
void ioctl_args_self_check(void)
{
	if (get_writable_struct(1) == NULL)
		writable_pool_init();

#ifdef USE_DRM
	drm_draws_every_client_cap();
	drm_object_ioctls_name_a_known_object_type();
	drm_getters_give_room_for_what_they_copy();
	drm_gamma_and_blob_getters_give_room();
	drm_version_gets_room_for_its_strings();
	drm_creators_build_what_the_driver_takes();
	drm_syncobj_arrays_name_handles_a_file_has();
	drm_lists_no_ioctl_the_core_table_dropped();
#endif
	cdrom_and_scsi_list_no_cmd_without_a_handler();
	ext_lists_no_cmd_that_rewrites_the_fs();
#ifdef USE_AUTOFS_DEV_IOCTL
	autofs_lists_only_the_dev_ioctls();
#endif
	ext_getfsuuid_args_fit_the_copy();
	ext_get_es_cache_args_fit_the_extents();
	ext_checkpoint_never_flushes_the_journal();
	size_rewrites_rebuild_the_arg();
	size0_pointer_requests_get_a_buffer();
	filtered_children_send_no_probe();
	unclaimed_fds_send_no_probe();
	verdicts_are_per_kind_of_fd();
	uinput_bit_requests_take_a_value();
	rtc_setters_take_a_value();
	evdev_requests_take_a_value();
	hidraw_revoke_takes_a_value();
	seccomp_set_flags_takes_a_value();
	sonet_requests_are_wrapped_in_a_sioc();
#ifdef USE_VFIO
	vfio_extension_requests_take_a_value();
#endif
	hidraw_rdesc_gets_a_bounded_length();
	perf_requests_take_what_the_kernel_reads();
	userfaultfd_api_always_asks_sigbus();
	socket_bridge_requests_name_one_bridge();
	socket_tunnel_requests_name_their_device();
	cdrom_reads_get_a_block_buffer();
	epoll_params_pass_the_checks();
	mtd_writes_go_only_to_an_emulated_device();
	mtd_emulated_devices_are_named_by_sysfs();
	mtd_otp_requests_take_what_the_kernel_reads();
	mtd_ranges_fall_inside_the_device();
}
