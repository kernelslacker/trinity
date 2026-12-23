/*
 * Self-check for the structs the iommufd sanitisers (ioctls/iommufd.c) build
 * for the commands whose handlers refuse, with -EOPNOTSUPP and before any
 * lookup, a flag bit the command does not define or a reserved word that is
 * not zero: iommufd_ioas_alloc_ioctl(), iommufd_ioas_map(),
 * iommufd_ioas_iova_ranges(), iommufd_ioas_allow_iovas(), iommufd_hwpt_alloc()
 * with the valid_flags test of iommufd_hwpt_paging_alloc(),
 * iommufd_hwpt_set_dirty_tracking(), iommufd_hwpt_get_dirty_bitmap(),
 * iommufd_hwpt_invalidate() and iommufd_get_hw_info().  Random flags and
 * reserved words stop every call there, so no IOAS is made and no command
 * that names one gets as far as its lookup; one call in eight is meant to
 * trip the refusal, and the rest to pass it.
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

#ifdef USE_IOMMUFD
#include <linux/iommufd.h>

#define ROUNDS		4000

/* The two ways a handler refuses a struct before it looks anything up. */
#define BAD_FLAGS	1U
#define BAD_RESERVED	2U

/* What each handler checks. */
static unsigned int refusals(unsigned long cmd, const void *arg)
{
	switch (cmd) {
	case IOMMU_IOAS_ALLOC:
		return ((const struct iommu_ioas_alloc *) arg)->flags != 0 ?
			BAD_FLAGS : 0;
	case IOMMU_IOAS_MAP: {
		const struct iommu_ioas_map *m = arg;

		return ((m->flags & ~(IOMMU_IOAS_MAP_FIXED_IOVA |
				      IOMMU_IOAS_MAP_WRITEABLE |
				      IOMMU_IOAS_MAP_READABLE)) ? BAD_FLAGS : 0) |
		       (m->__reserved != 0 ? BAD_RESERVED : 0);
	}
	case IOMMU_IOAS_IOVA_RANGES:
		return ((const struct iommu_ioas_iova_ranges *) arg)->__reserved != 0 ?
			BAD_RESERVED : 0;
	case IOMMU_IOAS_ALLOW_IOVAS:
		return ((const struct iommu_ioas_allow_iovas *) arg)->__reserved != 0 ?
			BAD_RESERVED : 0;
	case IOMMU_HWPT_ALLOC: {
		const struct iommu_hwpt_alloc *a = arg;
		__u32 valid = IOMMU_HWPT_ALLOC_NEST_PARENT |
			      IOMMU_HWPT_ALLOC_DIRTY_TRACKING |
			      IOMMU_HWPT_FAULT_ID_VALID;

#ifdef HAVE_IOMMU_HWPT_ALLOC_PASID
		valid |= IOMMU_HWPT_ALLOC_PASID;
#endif
		/* A fault queue on a nesting parent is refused too. */
		return ((a->flags & ~valid) ||
			((a->flags & IOMMU_HWPT_FAULT_ID_VALID) &&
			 (a->flags & IOMMU_HWPT_ALLOC_NEST_PARENT)) ?
			BAD_FLAGS : 0) |
		       (a->__reserved != 0 ? BAD_RESERVED : 0);
	}
	case IOMMU_HWPT_SET_DIRTY_TRACKING:
		return (((const struct iommu_hwpt_set_dirty_tracking *) arg)->flags &
			~IOMMU_HWPT_DIRTY_TRACKING_ENABLE) != 0 ? BAD_FLAGS : 0;
	case IOMMU_HWPT_GET_DIRTY_BITMAP: {
		const struct iommu_hwpt_get_dirty_bitmap *g = arg;

		return ((g->flags & ~IOMMU_HWPT_GET_DIRTY_BITMAP_NO_CLEAR) ?
			BAD_FLAGS : 0) |
		       (g->__reserved != 0 ? BAD_RESERVED : 0);
	}
	case IOMMU_HWPT_INVALIDATE:
		return ((const struct iommu_hwpt_invalidate *) arg)->__reserved != 0 ?
			BAD_RESERVED : 0;
	case IOMMU_GET_HW_INFO: {
		const struct iommu_hw_info *h = arg;
		const unsigned char *r = (const unsigned char *) &h->__reserved;
		__u32 valid = 0;
		unsigned int bad = 0;
		size_t i;

#ifdef HAVE_IOMMU_HW_INFO_INPUT_TYPE
		valid = IOMMU_HW_INFO_FLAG_INPUT_TYPE;
#endif
		for (i = 0; i < sizeof(h->__reserved); i++)
			if (r[i] != 0)
				bad |= BAD_RESERVED;
		if (h->flags & ~valid)
			bad |= BAD_FLAGS;
		return bad;
	}
	}
	BUG("iommufd args: a command with no model");
}

/* The kinds of refusal the sanitiser trips for each command: the ones its
 * handler checks. */
static const struct {
	unsigned long cmd;
	unsigned int kinds;
} cmds[] = {
	{ IOMMU_IOAS_ALLOC, BAD_FLAGS },
	{ IOMMU_IOAS_MAP, BAD_FLAGS | BAD_RESERVED },
	{ IOMMU_IOAS_IOVA_RANGES, BAD_RESERVED },
	{ IOMMU_IOAS_ALLOW_IOVAS, BAD_RESERVED },
	{ IOMMU_HWPT_ALLOC, BAD_FLAGS | BAD_RESERVED },
	{ IOMMU_HWPT_SET_DIRTY_TRACKING, BAD_FLAGS },
	{ IOMMU_HWPT_GET_DIRTY_BITMAP, BAD_FLAGS | BAD_RESERVED },
	{ IOMMU_HWPT_INVALIDATE, BAD_RESERVED },
	{ IOMMU_GET_HW_INFO, BAD_FLAGS | BAD_RESERVED },
};

void iommufd_args_self_check(void);
void iommufd_args_self_check(void)
{
	static struct syscallrecord rec;
	const struct ioctl_group *grp = fake_ioctl_group("iommufd");
	unsigned int c;

	if (grp == NULL)
		BUG("iommufd args: the iommufd group is not linked");
	if (get_writable_struct(1) == NULL)
		writable_pool_init();

	for (c = 0; c < ARRAY_SIZE(cmds); c++) {
		unsigned int built = 0, bad = 0, flags = 0, reserved = 0, i;

		for (i = 0; i < ROUNDS; i++) {
			unsigned int kinds;

			memset(&rec, 0, sizeof(rec));
			fake_ioctl_request = cmds[c].cmd;
			grp->sanitise(grp, &rec);
			if (rec.a3 == FAKE_IOCTL_JUNK_ARG)
				continue;
			built++;
			kinds = refusals(cmds[c].cmd, (const void *) rec.a3);
			bad += kinds != 0;
			flags += (kinds & BAD_FLAGS) != 0;
			reserved += (kinds & BAD_RESERVED) != 0;
		}

		/* One in eight trips a refusal, and each kind the handler
		 * checks gets its share of them.  The bounds sit many
		 * standard deviations out of 4000 draws. */
		if (built < ROUNDS / 2 || bad < built * 9 / 100 ||
		    bad > built * 16 / 100 ||
		    ((cmds[c].kinds & BAD_FLAGS) && flags < built * 3 / 100) ||
		    ((cmds[c].kinds & BAD_RESERVED) && reserved < built * 3 / 100)) {
			fprintf(stderr, "iommufd args: cmd %#lx: %u of %u refused, %u for flags, %u for a reserved word\n",
				cmds[c].cmd, bad, built, flags, reserved);
			BUG("iommufd args: the refusals are not one call in eight");
		}
	}
}

#else  /* !USE_IOMMUFD */

void iommufd_args_self_check(void);
void iommufd_args_self_check(void)
{
}

#endif /* USE_IOMMUFD */
