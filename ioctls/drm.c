
#ifdef USE_DRM

#include <inttypes.h>

#include <drm/drm.h>
#ifdef USE_DRM_EXYNOS
#include <drm/exynos_drm.h>
#endif
#include <drm/i915_drm.h>
#include <drm/nouveau_drm.h>
#include <drm/radeon_drm.h>

#include "ioctls.h"
#include "random.h"
#include "rnd.h"
#include "sanitise.h"
#include "utils.h"

/*
 * Copyright 2005 Stephane Marchesin.
 * All Rights Reserved.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a
 * copy of this software and associated documentation files (the "Software"),
 * to deal in the Software without restriction, including without limitation
 * the rights to use, copy, modify, merge, publish, distribute, sublicense,
 * and/or sell copies of the Software, and to permit persons to whom the
 * Software is furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice (including the next
 * paragraph) shall be included in all copies or substantial portions of the
 * Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.  IN NO EVENT SHALL
 * VA LINUX SYSTEMS AND/OR ITS SUPPLIERS BE LIABLE FOR ANY CLAIM, DAMAGES OR
 * OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,
 * ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
 * OTHER DEALINGS IN THE SOFTWARE.
 */
/*
 * Compile-time: sanitiser struct sizes must match _IOC_SIZE.  A
 * failure means the DRM UAPI moved and the memset(sizeof(*p)) below
 * is sizing against a stale struct definition -- fix the sanitiser,
 * do not silence the assert.  Only fixed-shape ioctls appear here;
 * ioctls whose arg is a pointer/scalar or a flex-tail struct are
 * skipped.
 */
IOCTL_SIZE_ASSERT(DRM_IOCTL_VERSION, struct drm_version);
IOCTL_SIZE_ASSERT(DRM_IOCTL_GET_UNIQUE, struct drm_unique);
IOCTL_SIZE_ASSERT(DRM_IOCTL_GET_CLIENT, struct drm_client);
IOCTL_SIZE_ASSERT(DRM_IOCTL_GET_STATS, struct drm_stats);
#ifdef DRM_IOCTL_GET_CAP
IOCTL_SIZE_ASSERT(DRM_IOCTL_GET_CAP, struct drm_get_cap);
#endif
#ifdef DRM_IOCTL_SET_CLIENT_CAP
IOCTL_SIZE_ASSERT(DRM_IOCTL_SET_CLIENT_CAP, struct drm_set_client_cap);
#endif
IOCTL_SIZE_ASSERT(DRM_IOCTL_MODE_GETRESOURCES, struct drm_mode_card_res);
#ifdef DRM_IOCTL_MODE_GETPLANERESOURCES
IOCTL_SIZE_ASSERT(DRM_IOCTL_MODE_GETPLANERESOURCES, struct drm_mode_get_plane_res);
#endif
IOCTL_SIZE_ASSERT(DRM_IOCTL_MODE_GETCONNECTOR, struct drm_mode_get_connector);
IOCTL_SIZE_ASSERT(DRM_IOCTL_MODE_GETENCODER, struct drm_mode_get_encoder);
IOCTL_SIZE_ASSERT(DRM_IOCTL_MODE_GETCRTC, struct drm_mode_crtc);
#ifdef DRM_IOCTL_MODE_GETPLANE
IOCTL_SIZE_ASSERT(DRM_IOCTL_MODE_GETPLANE, struct drm_mode_get_plane);
#endif
IOCTL_SIZE_ASSERT(DRM_IOCTL_MODE_GETGAMMA, struct drm_mode_crtc_lut);
IOCTL_SIZE_ASSERT(DRM_IOCTL_MODE_GETPROPERTY, struct drm_mode_get_property);
IOCTL_SIZE_ASSERT(DRM_IOCTL_MODE_GETPROPBLOB, struct drm_mode_get_blob);
#ifdef DRM_IOCTL_MODE_OBJ_GETPROPERTIES
IOCTL_SIZE_ASSERT(DRM_IOCTL_MODE_OBJ_GETPROPERTIES, struct drm_mode_obj_get_properties);
#endif
#ifdef DRM_IOCTL_MODE_OBJ_SETPROPERTY
IOCTL_SIZE_ASSERT(DRM_IOCTL_MODE_OBJ_SETPROPERTY, struct drm_mode_obj_set_property);
#endif

#ifndef DRM_IOCTL_NOUVEAU_GETPARAM
struct drm_nouveau_getparam {
	uint64_t param;
	uint64_t value;
};
#define DRM_IOCTL_NOUVEAU_GETPARAM           DRM_IOWR(DRM_COMMAND_BASE + DRM_NOUVEAU_GETPARAM, struct drm_nouveau_getparam)
#endif

#ifndef DRM_IOCTL_NOUVEAU_CHANNEL_ALLOC
struct drm_nouveau_channel_alloc {
	uint32_t     fb_ctxdma_handle;
	uint32_t     tt_ctxdma_handle;

	int          channel;
	uint32_t     pushbuf_domains;

	/* Notifier memory */
	uint32_t     notifier_handle;

	/* DRM-enforced subchannel assignments */
	struct {
		uint32_t handle;
		uint32_t grclass;
	} subchan[8];
	uint32_t nr_subchan;
};
#define DRM_IOCTL_NOUVEAU_CHANNEL_ALLOC      DRM_IOWR(DRM_COMMAND_BASE + DRM_NOUVEAU_CHANNEL_ALLOC, struct drm_nouveau_channel_alloc)
#endif

#ifndef DRM_IOCTL_NOUVEAU_CHANNEL_FREE
struct drm_nouveau_channel_free {
	int channel;
};
#define DRM_IOCTL_NOUVEAU_CHANNEL_FREE       DRM_IOW (DRM_COMMAND_BASE + DRM_NOUVEAU_CHANNEL_FREE, struct drm_nouveau_channel_free)
#endif

#ifndef DRM_CLIENT_CAP_CURSOR_PLANE_HOTSPOT
#define DRM_CLIENT_CAP_CURSOR_PLANE_HOTSPOT	6
#endif
#ifndef DRM_CLIENT_CAP_PLANE_COLOR_PIPELINE
#define DRM_CLIENT_CAP_PLANE_COLOR_PIPELINE	7
#endif

#ifndef DRM_MODE_OBJECT_COLOROP
#define DRM_MODE_OBJECT_COLOROP			0xfafafafa
#endif

static const struct ioctl drm_ioctls[] = {
	/* drm/drm.h */
	IOCTL(DRM_IOCTL_VERSION),
	IOCTL(DRM_IOCTL_GET_UNIQUE),
	IOCTL(DRM_IOCTL_GET_MAGIC),
	IOCTL(DRM_IOCTL_GET_CLIENT),
	IOCTL(DRM_IOCTL_GET_STATS),
	IOCTL(DRM_IOCTL_SET_VERSION),
	IOCTL(DRM_IOCTL_GEM_CLOSE),
	IOCTL(DRM_IOCTL_GEM_FLINK),
	IOCTL(DRM_IOCTL_GEM_OPEN),
#ifdef DRM_IOCTL_GET_CAP
	IOCTL(DRM_IOCTL_GET_CAP),
#endif
	IOCTL(DRM_IOCTL_SET_UNIQUE),
	IOCTL(DRM_IOCTL_AUTH_MAGIC),
	IOCTL(DRM_IOCTL_BLOCK),
	IOCTL(DRM_IOCTL_UNBLOCK),
	IOCTL(DRM_IOCTL_SET_MASTER),
	IOCTL(DRM_IOCTL_DROP_MASTER),
	IOCTL(DRM_IOCTL_ADD_DRAW),
	IOCTL(DRM_IOCTL_RM_DRAW),
	IOCTL(DRM_IOCTL_FINISH),
#ifdef DRM_IOCTL_PRIME_HANDLE_TO_FD
	IOCTL(DRM_IOCTL_PRIME_HANDLE_TO_FD),
#endif
#ifdef DRM_IOCTL_PRIME_FD_TO_HANDLE
	IOCTL(DRM_IOCTL_PRIME_FD_TO_HANDLE),
#endif
	IOCTL(DRM_IOCTL_WAIT_VBLANK),
	IOCTL(DRM_IOCTL_UPDATE_DRAW),
	IOCTL(DRM_IOCTL_MODE_GETRESOURCES),
	IOCTL(DRM_IOCTL_MODE_GETCRTC),
	IOCTL(DRM_IOCTL_MODE_SETCRTC),
	IOCTL(DRM_IOCTL_MODE_CURSOR),
	IOCTL(DRM_IOCTL_MODE_GETGAMMA),
	IOCTL(DRM_IOCTL_MODE_SETGAMMA),
	IOCTL(DRM_IOCTL_MODE_GETENCODER),
	IOCTL(DRM_IOCTL_MODE_GETCONNECTOR),
	IOCTL(DRM_IOCTL_MODE_ATTACHMODE),
	IOCTL(DRM_IOCTL_MODE_DETACHMODE),
	IOCTL(DRM_IOCTL_MODE_GETPROPERTY),
	IOCTL(DRM_IOCTL_MODE_SETPROPERTY),
	IOCTL(DRM_IOCTL_MODE_GETPROPBLOB),
	IOCTL(DRM_IOCTL_MODE_GETFB),
	IOCTL(DRM_IOCTL_MODE_ADDFB),
	IOCTL(DRM_IOCTL_MODE_RMFB),
	IOCTL(DRM_IOCTL_MODE_PAGE_FLIP),
	IOCTL(DRM_IOCTL_MODE_DIRTYFB),
#ifdef DRM_IOCTL_MODE_CREATE_DUMB
	IOCTL(DRM_IOCTL_MODE_CREATE_DUMB),
#endif
#ifdef DRM_IOCTL_MODE_MAP_DUMB
	IOCTL(DRM_IOCTL_MODE_MAP_DUMB),
#endif
#ifdef DRM_IOCTL_MODE_DESTROY_DUMB
	IOCTL(DRM_IOCTL_MODE_DESTROY_DUMB),
#endif
#ifdef DRM_IOCTL_MODE_GETPLANERESOURCES
	IOCTL(DRM_IOCTL_MODE_GETPLANERESOURCES),
#endif
#ifdef DRM_IOCTL_MODE_GETPLANE
	IOCTL(DRM_IOCTL_MODE_GETPLANE),
#endif
#ifdef DRM_IOCTL_MODE_SETPLANE
	IOCTL(DRM_IOCTL_MODE_SETPLANE),
#endif
#ifdef DRM_IOCTL_MODE_ADDFB2
	IOCTL(DRM_IOCTL_MODE_ADDFB2),
#endif
#ifdef DRM_IOCTL_MODE_OBJ_GETPROPERTIES
	IOCTL(DRM_IOCTL_MODE_OBJ_GETPROPERTIES),
#endif
#ifdef DRM_IOCTL_MODE_OBJ_SETPROPERTY
	IOCTL(DRM_IOCTL_MODE_OBJ_SETPROPERTY),
#endif
#ifdef DRM_IOCTL_SET_CLIENT_CAP
	IOCTL(DRM_IOCTL_SET_CLIENT_CAP),
#endif
#ifdef DRM_IOCTL_MODE_CURSOR2
	IOCTL(DRM_IOCTL_MODE_CURSOR2),
#endif
#ifdef DRM_IOCTL_MODE_ATOMIC
	IOCTL(DRM_IOCTL_MODE_ATOMIC),
#endif
#ifdef DRM_IOCTL_MODE_CREATEPROPBLOB
	IOCTL(DRM_IOCTL_MODE_CREATEPROPBLOB),
#endif
#ifdef DRM_IOCTL_MODE_DESTROYPROPBLOB
	IOCTL(DRM_IOCTL_MODE_DESTROYPROPBLOB),
#endif
#ifdef DRM_IOCTL_MODE_GETFB2
	IOCTL(DRM_IOCTL_MODE_GETFB2),
#endif
#ifdef DRM_IOCTL_SYNCOBJ_CREATE
	IOCTL(DRM_IOCTL_SYNCOBJ_CREATE),
#endif
#ifdef DRM_IOCTL_SYNCOBJ_DESTROY
	IOCTL(DRM_IOCTL_SYNCOBJ_DESTROY),
#endif
#ifdef DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD
	IOCTL(DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD),
#endif
#ifdef DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE
	IOCTL(DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE),
#endif
#ifdef DRM_IOCTL_SYNCOBJ_WAIT
	IOCTL(DRM_IOCTL_SYNCOBJ_WAIT),
#endif
#ifdef DRM_IOCTL_SYNCOBJ_RESET
	IOCTL(DRM_IOCTL_SYNCOBJ_RESET),
#endif
#ifdef DRM_IOCTL_SYNCOBJ_SIGNAL
	IOCTL(DRM_IOCTL_SYNCOBJ_SIGNAL),
#endif
#ifdef DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT
	IOCTL(DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT),
#endif
#ifdef DRM_IOCTL_SYNCOBJ_QUERY
	IOCTL(DRM_IOCTL_SYNCOBJ_QUERY),
#endif
#ifdef DRM_IOCTL_SYNCOBJ_TRANSFER
	IOCTL(DRM_IOCTL_SYNCOBJ_TRANSFER),
#endif
#ifdef DRM_IOCTL_SYNCOBJ_TIMELINE_SIGNAL
	IOCTL(DRM_IOCTL_SYNCOBJ_TIMELINE_SIGNAL),
#endif
#ifdef DRM_IOCTL_SYNCOBJ_EVENTFD
	IOCTL(DRM_IOCTL_SYNCOBJ_EVENTFD),
#endif
#ifdef DRM_IOCTL_MODE_CREATE_LEASE
	IOCTL(DRM_IOCTL_MODE_CREATE_LEASE),
#endif
#ifdef DRM_IOCTL_MODE_LIST_LESSEES
	IOCTL(DRM_IOCTL_MODE_LIST_LESSEES),
#endif
#ifdef DRM_IOCTL_MODE_GET_LEASE
	IOCTL(DRM_IOCTL_MODE_GET_LEASE),
#endif
#ifdef DRM_IOCTL_MODE_REVOKE_LEASE
	IOCTL(DRM_IOCTL_MODE_REVOKE_LEASE),
#endif
#ifdef DRM_IOCTL_CRTC_GET_SEQUENCE
	IOCTL(DRM_IOCTL_CRTC_GET_SEQUENCE),
#endif
#ifdef DRM_IOCTL_CRTC_QUEUE_SEQUENCE
	IOCTL(DRM_IOCTL_CRTC_QUEUE_SEQUENCE),
#endif
#ifdef DRM_IOCTL_MODE_CLOSEFB
	IOCTL(DRM_IOCTL_MODE_CLOSEFB),
#endif
#ifdef DRM_IOCTL_SET_CLIENT_NAME
	IOCTL(DRM_IOCTL_SET_CLIENT_NAME),
#endif

#ifdef USE_DRM_EXYNOS
	/* exynos_drm.h */
	IOCTL(DRM_IOCTL_EXYNOS_GEM_CREATE),
#ifdef DRM_IOCTL_EXYNOS_GEM_MAP_OFFSET
	IOCTL(DRM_IOCTL_EXYNOS_GEM_MAP_OFFSET),
#endif
#ifdef DRM_IOCTL_EXYNOS_GEM_MMAP
	IOCTL(DRM_IOCTL_EXYNOS_GEM_MMAP),
#endif
#ifdef DRM_IOCTL_EXYNOS_GEM_GET
	IOCTL(DRM_IOCTL_EXYNOS_GEM_GET),
#endif
#ifdef DRM_IOCTL_EXYNOS_VIDI_CONNECTION
	IOCTL(DRM_IOCTL_EXYNOS_VIDI_CONNECTION),
#endif
#ifdef DRM_IOCTL_EXYNOS_G2D_GET_VER
	IOCTL(DRM_IOCTL_EXYNOS_G2D_GET_VER),
#endif
#ifdef DRM_IOCTL_EXYNOS_G2D_SET_CMDLIST
	IOCTL(DRM_IOCTL_EXYNOS_G2D_SET_CMDLIST),
#endif
#ifdef DRM_IOCTL_EXYNOS_G2D_EXEC
	IOCTL(DRM_IOCTL_EXYNOS_G2D_EXEC),
#endif
#endif

	/* i915_drm.h */
	IOCTL(DRM_IOCTL_I915_INIT),
	IOCTL(DRM_IOCTL_I915_FLUSH),
	IOCTL(DRM_IOCTL_I915_FLIP),
	IOCTL(DRM_IOCTL_I915_BATCHBUFFER),
	IOCTL(DRM_IOCTL_I915_IRQ_EMIT),
	IOCTL(DRM_IOCTL_I915_IRQ_WAIT),
	IOCTL(DRM_IOCTL_I915_GETPARAM),
	IOCTL(DRM_IOCTL_I915_SETPARAM),
	IOCTL(DRM_IOCTL_I915_ALLOC),
	IOCTL(DRM_IOCTL_I915_FREE),
	IOCTL(DRM_IOCTL_I915_INIT_HEAP),
	IOCTL(DRM_IOCTL_I915_CMDBUFFER),
	IOCTL(DRM_IOCTL_I915_DESTROY_HEAP),
	IOCTL(DRM_IOCTL_I915_SET_VBLANK_PIPE),
	IOCTL(DRM_IOCTL_I915_GET_VBLANK_PIPE),
	IOCTL(DRM_IOCTL_I915_VBLANK_SWAP),
#ifdef DRM_IOCTL_I915_HWS_ADDR
	IOCTL(DRM_IOCTL_I915_HWS_ADDR),
#endif
	IOCTL(DRM_IOCTL_I915_GEM_INIT),
	IOCTL(DRM_IOCTL_I915_GEM_EXECBUFFER),
	IOCTL(DRM_IOCTL_I915_GEM_EXECBUFFER2),
	IOCTL(DRM_IOCTL_I915_GEM_PIN),
	IOCTL(DRM_IOCTL_I915_GEM_UNPIN),
	IOCTL(DRM_IOCTL_I915_GEM_BUSY),
#ifdef DRM_IOCTL_I915_GEM_SET_CACHING
	IOCTL(DRM_IOCTL_I915_GEM_SET_CACHING),
#endif
#ifdef DRM_IOCTL_I915_GEM_GET_CACHING
	IOCTL(DRM_IOCTL_I915_GEM_GET_CACHING),
#endif
	IOCTL(DRM_IOCTL_I915_GEM_THROTTLE),
	IOCTL(DRM_IOCTL_I915_GEM_ENTERVT),
	IOCTL(DRM_IOCTL_I915_GEM_LEAVEVT),
	IOCTL(DRM_IOCTL_I915_GEM_CREATE),
	IOCTL(DRM_IOCTL_I915_GEM_PREAD),
	IOCTL(DRM_IOCTL_I915_GEM_PWRITE),
	IOCTL(DRM_IOCTL_I915_GEM_MMAP),
	IOCTL(DRM_IOCTL_I915_GEM_MMAP_GTT),
	IOCTL(DRM_IOCTL_I915_GEM_SET_DOMAIN),
	IOCTL(DRM_IOCTL_I915_GEM_SW_FINISH),
	IOCTL(DRM_IOCTL_I915_GEM_SET_TILING),
	IOCTL(DRM_IOCTL_I915_GEM_GET_TILING),
	IOCTL(DRM_IOCTL_I915_GEM_GET_APERTURE),
	IOCTL(DRM_IOCTL_I915_GET_PIPE_FROM_CRTC_ID),
	IOCTL(DRM_IOCTL_I915_GEM_MADVISE),
	IOCTL(DRM_IOCTL_I915_OVERLAY_PUT_IMAGE),
	IOCTL(DRM_IOCTL_I915_OVERLAY_ATTRS),
#ifdef DRM_IOCTL_I915_SET_SPRITE_COLORKEY
	IOCTL(DRM_IOCTL_I915_SET_SPRITE_COLORKEY),
#endif
#ifdef DRM_IOCTL_I915_GET_SPRITE_COLORKEY
	IOCTL(DRM_IOCTL_I915_GET_SPRITE_COLORKEY),
#endif
#ifdef DRM_IOCTL_I915_GEM_WAIT
	IOCTL(DRM_IOCTL_I915_GEM_WAIT),
#endif
#ifdef DRM_IOCTL_I915_GEM_CONTEXT_CREATE
	IOCTL(DRM_IOCTL_I915_GEM_CONTEXT_CREATE),
#endif
#ifdef DRM_IOCTL_I915_GEM_CONTEXT_DESTROY
	IOCTL(DRM_IOCTL_I915_GEM_CONTEXT_DESTROY),
#endif
#ifdef DRM_IOCTL_I915_REG_READ
	IOCTL(DRM_IOCTL_I915_REG_READ),
#endif
#ifdef DRM_IOCTL_I915_GEM_CONTEXT_GETPARAM
	IOCTL(DRM_IOCTL_I915_GEM_CONTEXT_GETPARAM),
#endif
#ifdef DRM_IOCTL_I915_GEM_CONTEXT_SETPARAM
	IOCTL(DRM_IOCTL_I915_GEM_CONTEXT_SETPARAM),
#endif
#ifdef DRM_IOCTL_I915_GEM_EXECBUFFER2_WR
	IOCTL(DRM_IOCTL_I915_GEM_EXECBUFFER2_WR),
#endif
#ifdef DRM_IOCTL_I915_GEM_MMAP_OFFSET
	IOCTL(DRM_IOCTL_I915_GEM_MMAP_OFFSET),
#endif
#ifdef DRM_IOCTL_I915_QUERY
	IOCTL(DRM_IOCTL_I915_QUERY),
#endif
#ifdef DRM_IOCTL_I915_PERF_OPEN
	IOCTL(DRM_IOCTL_I915_PERF_OPEN),
#endif
#ifdef DRM_IOCTL_I915_PERF_ADD_CONFIG
	IOCTL(DRM_IOCTL_I915_PERF_ADD_CONFIG),
#endif
#ifdef DRM_IOCTL_I915_PERF_REMOVE_CONFIG
	IOCTL(DRM_IOCTL_I915_PERF_REMOVE_CONFIG),
#endif

	/* nouveau_drm.h */
	IOCTL(DRM_IOCTL_NOUVEAU_GETPARAM),
	IOCTL(DRM_IOCTL_NOUVEAU_CHANNEL_ALLOC),
	IOCTL(DRM_IOCTL_NOUVEAU_CHANNEL_FREE),
#ifdef DRM_IOCTL_NOUVEAU_GEM_NEW
	IOCTL(DRM_IOCTL_NOUVEAU_GEM_NEW),
#endif
#ifdef DRM_IOCTL_NOUVEAU_GEM_PUSHBUF
	IOCTL(DRM_IOCTL_NOUVEAU_GEM_PUSHBUF),
#endif
#ifdef DRM_IOCTL_NOUVEAU_GEM_CPU_PREP
	IOCTL(DRM_IOCTL_NOUVEAU_GEM_CPU_PREP),
#endif
#ifdef DRM_IOCTL_NOUVEAU_GEM_CPU_FINI
	IOCTL(DRM_IOCTL_NOUVEAU_GEM_CPU_FINI),
#endif
#ifdef DRM_IOCTL_NOUVEAU_GEM_INFO
	IOCTL(DRM_IOCTL_NOUVEAU_GEM_INFO),
#endif

	/* radeon_drm.h */
	IOCTL(DRM_IOCTL_RADEON_CP_INIT),
	IOCTL(DRM_IOCTL_RADEON_CP_START),
	IOCTL(DRM_IOCTL_RADEON_CP_STOP),
	IOCTL(DRM_IOCTL_RADEON_CP_RESET),
	IOCTL(DRM_IOCTL_RADEON_CP_IDLE),
	IOCTL(DRM_IOCTL_RADEON_RESET),
	IOCTL(DRM_IOCTL_RADEON_FULLSCREEN),
	IOCTL(DRM_IOCTL_RADEON_SWAP),
	IOCTL(DRM_IOCTL_RADEON_CLEAR),
	IOCTL(DRM_IOCTL_RADEON_VERTEX),
	IOCTL(DRM_IOCTL_RADEON_INDICES),
	IOCTL(DRM_IOCTL_RADEON_STIPPLE),
	IOCTL(DRM_IOCTL_RADEON_INDIRECT),
	IOCTL(DRM_IOCTL_RADEON_TEXTURE),
	IOCTL(DRM_IOCTL_RADEON_VERTEX2),
	IOCTL(DRM_IOCTL_RADEON_CMDBUF),
	IOCTL(DRM_IOCTL_RADEON_GETPARAM),
	IOCTL(DRM_IOCTL_RADEON_FLIP),
	IOCTL(DRM_IOCTL_RADEON_ALLOC),
	IOCTL(DRM_IOCTL_RADEON_FREE),
	IOCTL(DRM_IOCTL_RADEON_INIT_HEAP),
	IOCTL(DRM_IOCTL_RADEON_IRQ_EMIT),
	IOCTL(DRM_IOCTL_RADEON_IRQ_WAIT),
	IOCTL(DRM_IOCTL_RADEON_CP_RESUME),
	IOCTL(DRM_IOCTL_RADEON_SETPARAM),
	IOCTL(DRM_IOCTL_RADEON_SURF_ALLOC),
	IOCTL(DRM_IOCTL_RADEON_SURF_FREE),
	IOCTL(DRM_IOCTL_RADEON_GEM_INFO),
	IOCTL(DRM_IOCTL_RADEON_GEM_CREATE),
	IOCTL(DRM_IOCTL_RADEON_GEM_MMAP),
	IOCTL(DRM_IOCTL_RADEON_GEM_PREAD),
	IOCTL(DRM_IOCTL_RADEON_GEM_PWRITE),
	IOCTL(DRM_IOCTL_RADEON_GEM_SET_DOMAIN),
	IOCTL(DRM_IOCTL_RADEON_GEM_WAIT_IDLE),
	IOCTL(DRM_IOCTL_RADEON_CS),
	IOCTL(DRM_IOCTL_RADEON_INFO),
#ifdef DRM_IOCTL_RADEON_GEM_SET_TILING
	IOCTL(DRM_IOCTL_RADEON_GEM_SET_TILING),
#endif
#ifdef DRM_IOCTL_RADEON_GEM_GET_TILING
	IOCTL(DRM_IOCTL_RADEON_GEM_GET_TILING),
#endif
	IOCTL(DRM_IOCTL_RADEON_GEM_BUSY),
#ifdef DRM_IOCTL_RADEON_GEM_VA
	IOCTL(DRM_IOCTL_RADEON_GEM_VA),
#endif
};

static const char *const drm_devs[] = {
	"drm",
};

/*
 * The getters that count what they copy out put element i of an array only
 * while i is below the count the caller passes, and fill an array only when
 * the count is what the device has: drm_mode_getresources() and its
 * kin.  A zero count and a null array ask for the counts alone, which the
 * first of userspace's two calls does; half the draws take that path and the
 * rest pass room for up to DRM_FUZZ_ROOM elements, two arrays of one count
 * together where a getter has them.
 */
#define DRM_FUZZ_ROOM	32
#define DRM_FUZZ_GAMMA	256		/* entries of a legacy gamma table */
#define DRM_FUZZ_BLOB_MAX	4096

static void drm_room_for(__u32 *count, __u64 *ptr, size_t elem,
			 __u64 *ptr2, size_t elem2)
{
	void *buf, *buf2 = NULL;
	unsigned int n;

	if (RAND_BOOL())
		return;
	n = 1 + rnd_modulo_u32(DRM_FUZZ_ROOM);
	buf = get_writable_address(n * elem);
	if (ptr2 != NULL)
		buf2 = get_writable_address(n * elem2);
	if (buf == NULL || (ptr2 != NULL && buf2 == NULL))
		return;
	*count = n;
	*ptr = (unsigned long) buf;
	if (ptr2 != NULL)
		*ptr2 = (unsigned long) buf2;
}

/*
 * drm_version() copies each of the driver's name, date and description into
 * the caller's buffer, up to the length given, and reports the length the
 * string has; a zero length asks for the lengths alone.  drm_getunique()
 * copies the bus id, 16 characters for a PCI device, once the length given
 * reaches it.  Half the draws, a string at a time, give a buffer of up to
 * DRM_FUZZ_STRING.
 */
#define DRM_FUZZ_STRING	64

static void drm_string_room(char **buf, size_t *len)
{
	size_t n;
	char *b;

	if (RAND_BOOL())
		return;
	n = 1 + rnd_modulo_u32(DRM_FUZZ_STRING);
	b = get_writable_address(n);
	if (b == NULL)
		return;
	*buf = b;
	*len = n;
}

static void drm_sanitise_version(struct syscallrecord *rec)
{
	struct drm_version *p = get_writable_struct(sizeof(*p));
	if (!p)
		return;
	memset(p, 0, sizeof(*p));
	drm_string_room(&p->name, &p->name_len);
	drm_string_room(&p->date, &p->date_len);
	drm_string_room(&p->desc, &p->desc_len);
	rec->a3 = (unsigned long) p;
}

#ifdef DRM_IOCTL_GET_CAP
static void drm_sanitise_get_cap(struct syscallrecord *rec)
{
	static const __u64 caps[] = {
		DRM_CAP_DUMB_BUFFER,
		DRM_CAP_VBLANK_HIGH_CRTC,
		DRM_CAP_DUMB_PREFERRED_DEPTH,
		DRM_CAP_DUMB_PREFER_SHADOW,
		DRM_CAP_PRIME,
		DRM_CAP_TIMESTAMP_MONOTONIC,
		DRM_CAP_ASYNC_PAGE_FLIP,
		DRM_CAP_CURSOR_WIDTH,
		DRM_CAP_CURSOR_HEIGHT,
		DRM_CAP_ADDFB2_MODIFIERS,
	};
	struct drm_get_cap *p = get_writable_struct(sizeof(*p));
	if (!p)
		return;
	memset(p, 0, sizeof(*p));
	p->capability = RAND_ARRAY(caps);
	rec->a3 = (unsigned long) p;
}
#endif

static void drm_sanitise_get_client(struct syscallrecord *rec)
{
	struct drm_client *p = get_writable_struct(sizeof(*p));
	if (!p)
		return;
	memset(p, 0, sizeof(*p));
	p->idx = rnd_modulo_u32(8);
	rec->a3 = (unsigned long) p;
}

#ifdef DRM_IOCTL_SET_CLIENT_CAP
static void drm_sanitise_set_client_cap(struct syscallrecord *rec)
{
	static const __u64 client_caps[] = {
		DRM_CLIENT_CAP_STEREO_3D,
		DRM_CLIENT_CAP_UNIVERSAL_PLANES,
		DRM_CLIENT_CAP_ATOMIC,
		DRM_CLIENT_CAP_ASPECT_RATIO,
		DRM_CLIENT_CAP_WRITEBACK_CONNECTORS,
		DRM_CLIENT_CAP_CURSOR_PLANE_HOTSPOT,
		DRM_CLIENT_CAP_PLANE_COLOR_PIPELINE,
	};
	struct drm_set_client_cap *p = get_writable_struct(sizeof(*p));
	if (!p)
		return;
	memset(p, 0, sizeof(*p));
	p->capability = RAND_ARRAY(client_caps);
	/*
	 * WRITEBACK_CONNECTORS, CURSOR_PLANE_HOTSPOT and PLANE_COLOR_PIPELINE
	 * are refused while the file has ATOMIC off, and a 0 turns it off
	 * again, so keep to 1 three calls in four (drm_setclientcap()).
	 */
	p->value = !ONE_IN(4);
	rec->a3 = (unsigned long) p;
}
#endif

static void drm_sanitise_mode_getresources(struct syscallrecord *rec)
{
	struct drm_mode_card_res *p = get_writable_struct(sizeof(*p));
	if (!p)
		return;
	memset(p, 0, sizeof(*p));
	drm_room_for(&p->count_fbs, &p->fb_id_ptr, sizeof(__u32), NULL, 0);
	drm_room_for(&p->count_crtcs, &p->crtc_id_ptr, sizeof(__u32), NULL, 0);
	drm_room_for(&p->count_connectors, &p->connector_id_ptr, sizeof(__u32),
		     NULL, 0);
	drm_room_for(&p->count_encoders, &p->encoder_id_ptr, sizeof(__u32),
		     NULL, 0);
	rec->a3 = (unsigned long) p;
}

#ifdef DRM_IOCTL_MODE_GETPLANERESOURCES
static void drm_sanitise_mode_getplaneresources(struct syscallrecord *rec)
{
	struct drm_mode_get_plane_res *p = get_writable_struct(sizeof(*p));
	if (!p)
		return;
	memset(p, 0, sizeof(*p));
	drm_room_for(&p->count_planes, &p->plane_id_ptr, sizeof(__u32), NULL, 0);
	rec->a3 = (unsigned long) p;
}
#endif

static void drm_sanitise_mode_getconnector(struct syscallrecord *rec)
{
	struct drm_mode_get_connector *p = get_writable_struct(sizeof(*p));
	if (!p)
		return;
	memset(p, 0, sizeof(*p));
	p->connector_id = rnd_modulo_u32(64);
	drm_room_for(&p->count_encoders, &p->encoders_ptr, sizeof(__u32), NULL, 0);
	drm_room_for(&p->count_modes, &p->modes_ptr,
		     sizeof(struct drm_mode_modeinfo), NULL, 0);
	drm_room_for(&p->count_props, &p->props_ptr, sizeof(__u32),
		     &p->prop_values_ptr, sizeof(__u64));
	rec->a3 = (unsigned long) p;
}

static void drm_sanitise_mode_getencoder(struct syscallrecord *rec)
{
	struct drm_mode_get_encoder *p = get_writable_struct(sizeof(*p));
	if (!p)
		return;
	memset(p, 0, sizeof(*p));
	p->encoder_id = rnd_modulo_u32(64);
	rec->a3 = (unsigned long) p;
}

static void drm_sanitise_mode_getcrtc(struct syscallrecord *rec)
{
	struct drm_mode_crtc *p = get_writable_struct(sizeof(*p));
	if (!p)
		return;
	memset(p, 0, sizeof(*p));
	p->crtc_id = rnd_modulo_u32(64);
	rec->a3 = (unsigned long) p;
}

#ifdef DRM_IOCTL_MODE_GETPLANE
static void drm_sanitise_mode_getplane(struct syscallrecord *rec)
{
	struct drm_mode_get_plane *p = get_writable_struct(sizeof(*p));
	if (!p)
		return;
	memset(p, 0, sizeof(*p));
	p->plane_id = rnd_modulo_u32(64);
	drm_room_for(&p->count_format_types, &p->format_type_ptr, sizeof(__u32),
		     NULL, 0);
	rec->a3 = (unsigned long) p;
}
#endif

static void drm_sanitise_get_unique(struct syscallrecord *rec)
{
	struct drm_unique *p = get_writable_struct(sizeof(*p));
	if (!p)
		return;
	memset(p, 0, sizeof(*p));
	drm_string_room(&p->unique, &p->unique_len);
	rec->a3 = (unsigned long) p;
}

static void drm_sanitise_get_stats(struct syscallrecord *rec)
{
	struct drm_stats *p = get_writable_struct(sizeof(*p));
	if (!p)
		return;
	memset(p, 0, sizeof(*p));
	rec->a3 = (unsigned long) p;
}

static void drm_sanitise_mode_getgamma(struct syscallrecord *rec)
{
	struct drm_mode_crtc_lut *p = get_writable_struct(sizeof(*p));
	if (!p)
		return;
	memset(p, 0, sizeof(*p));
	p->crtc_id = rnd_modulo_u32(64);

	/*
	 * drm_mode_gamma_get_ioctl() copies the three tables only where
	 * gamma_size is the CRTC's own, 256 for one with a gamma table and
	 * 0 for one with none, which every call before passed.
	 */
	if (RAND_BOOL()) {
		__u16 *tables = get_writable_address(3 * DRM_FUZZ_GAMMA * sizeof(__u16));

		if (tables != NULL) {
			p->gamma_size = DRM_FUZZ_GAMMA;
			p->red = (unsigned long) tables;
			p->green = (unsigned long) (tables + DRM_FUZZ_GAMMA);
			p->blue = (unsigned long) (tables + 2 * DRM_FUZZ_GAMMA);
		}
	}
	rec->a3 = (unsigned long) p;
}

static void drm_sanitise_mode_getproperty(struct syscallrecord *rec)
{
	struct drm_mode_get_property *p = get_writable_struct(sizeof(*p));
	if (!p)
		return;
	memset(p, 0, sizeof(*p));
	p->prop_id = rnd_modulo_u32(128);
	drm_room_for(&p->count_values, &p->values_ptr, sizeof(__u64), NULL, 0);
	drm_room_for(&p->count_enum_blobs, &p->enum_blob_ptr,
		     sizeof(struct drm_mode_property_enum), NULL, 0);
	rec->a3 = (unsigned long) p;
}

static void drm_sanitise_mode_getpropblob(struct syscallrecord *rec)
{
	struct drm_mode_get_blob *p = get_writable_struct(sizeof(*p));
	if (!p)
		return;
	memset(p, 0, sizeof(*p));
	p->blob_id = rnd_modulo_u32(128);

	/*
	 * drm_mode_getblob_ioctl() copies the blob only when the length is its
	 * own, which a caller learns from the first call, and none is zero
	 * bytes.  Guess one of the sizes the blobs of a connector or a CRTC
	 * have: a mode, a CTM, an EDID, a gamma table.
	 */
	if (RAND_BOOL()) {
		static const unsigned int lengths[] = {
			68, 72, 128, 256, 512, 1024, 2048, 4096,
		};
		void *buf = get_writable_address(DRM_FUZZ_BLOB_MAX);

		if (buf != NULL) {
			p->length = RAND_ARRAY(lengths);
			p->data = (unsigned long) buf;
		}
	}
	rec->a3 = (unsigned long) p;
}

#if defined(DRM_IOCTL_MODE_OBJ_GETPROPERTIES) || defined(DRM_IOCTL_MODE_OBJ_SETPROPERTY)
/*
 * What drm_mode_object_find() matches an object's own type against.  The
 * color operations of a plane's color pipeline (vkms, i915 and amdgpu make
 * them) are objects with properties of their own.
 */
static const __u32 drm_obj_types[] = {
	DRM_MODE_OBJECT_CRTC,
	DRM_MODE_OBJECT_CONNECTOR,
	DRM_MODE_OBJECT_ENCODER,
	DRM_MODE_OBJECT_MODE,
	DRM_MODE_OBJECT_PROPERTY,
	DRM_MODE_OBJECT_FB,
	DRM_MODE_OBJECT_BLOB,
	DRM_MODE_OBJECT_PLANE,
	DRM_MODE_OBJECT_COLOROP,
};
#endif

#ifdef DRM_IOCTL_MODE_OBJ_GETPROPERTIES
static void drm_sanitise_mode_obj_getproperties(struct syscallrecord *rec)
{
	struct drm_mode_obj_get_properties *p = get_writable_struct(sizeof(*p));
	if (!p)
		return;
	memset(p, 0, sizeof(*p));
	p->obj_id = rnd_modulo_u32(64);
	p->obj_type = RAND_ARRAY(drm_obj_types);
	drm_room_for(&p->count_props, &p->props_ptr, sizeof(__u32),
		     &p->prop_values_ptr, sizeof(__u64));
	rec->a3 = (unsigned long) p;
}
#endif

#ifdef DRM_IOCTL_MODE_OBJ_SETPROPERTY
/*
 * drm_mode_obj_set_property_ioctl() answers -ENOENT for an id and type no
 * object has, -EINVAL for an object with no properties and for a property id
 * the object lacks, and only then judges the value.  The ioctl is DRM_MASTER,
 * which drm_master_open() gives the first opener of a primary node while the
 * device has none.
 */
static void drm_sanitise_mode_obj_setproperty(struct syscallrecord *rec)
{
	struct drm_mode_obj_set_property *p = get_writable_struct(sizeof(*p));
	if (!p)
		return;
	memset(p, 0, sizeof(*p));
	p->obj_id = rnd_modulo_u32(64);
	p->obj_type = RAND_ARRAY(drm_obj_types);
	p->prop_id = rnd_modulo_u32(128);

	/*
	 * A bool, an enum and most ranges take a small value and an object or
	 * blob property takes an id; a wide one only meets the range checks.
	 */
	switch (rnd_modulo_u32(4)) {
	case 0:
		p->value = rnd_u64();
		break;
	case 1:
		p->value = rnd_modulo_u32(128);
		break;
	default:
		p->value = rnd_modulo_u32(4);
		break;
	}
	rec->a3 = (unsigned long) p;
}
#endif

/*
 * A GEM or syncobj handle is the lowest number from 1 that its file's table has
 * free, so the handles a destroy or a map names are the few the creates made
 * and not the 32 bits a random draw takes.  A dumb buffer this size is 64 KiB
 * at most, and destroys drawn from the same few free what the creates make, so
 * a file holds about that many.
 */
#define DRM_FUZZ_HANDLES	32
#define DRM_FUZZ_DUMB_DIM	128

#ifdef DRM_IOCTL_MODE_CREATE_DUMB
/*
 * drm_mode_create_dumb() answers -EINVAL to a zero width, height or bpp and to
 * a size that overflows 32 bits, which a random struct nearly always names.
 */
static void drm_sanitise_mode_create_dumb(struct syscallrecord *rec)
{
	static const __u32 depths[] = { 8, 16, 24, 32 };
	struct drm_mode_create_dumb *p = get_writable_struct(sizeof(*p));

	if (!p)
		return;
	memset(p, 0, sizeof(*p));
	p->width = 1 + rnd_modulo_u32(DRM_FUZZ_DUMB_DIM);
	p->height = 1 + rnd_modulo_u32(DRM_FUZZ_DUMB_DIM);
	p->bpp = RAND_ARRAY(depths);
	rec->a3 = (unsigned long) p;
}
#endif

#ifdef DRM_IOCTL_MODE_MAP_DUMB
static void drm_sanitise_mode_map_dumb(struct syscallrecord *rec)
{
	struct drm_mode_map_dumb *p = get_writable_struct(sizeof(*p));

	if (!p)
		return;
	memset(p, 0, sizeof(*p));
	p->handle = 1 + rnd_modulo_u32(DRM_FUZZ_HANDLES);
	rec->a3 = (unsigned long) p;
}
#endif

#ifdef DRM_IOCTL_MODE_DESTROY_DUMB
static void drm_sanitise_mode_destroy_dumb(struct syscallrecord *rec)
{
	struct drm_mode_destroy_dumb *p = get_writable_struct(sizeof(*p));

	if (!p)
		return;
	memset(p, 0, sizeof(*p));
	p->handle = 1 + rnd_modulo_u32(DRM_FUZZ_HANDLES);
	rec->a3 = (unsigned long) p;
}
#endif

#ifdef DRM_IOCTL_SYNCOBJ_CREATE
/*
 * drm_syncobj_create_ioctl() answers -EINVAL to any flag but
 * DRM_SYNCOBJ_CREATE_SIGNALED.
 */
static void drm_sanitise_syncobj_create(struct syscallrecord *rec)
{
	struct drm_syncobj_create *p = get_writable_struct(sizeof(*p));

	if (!p)
		return;
	memset(p, 0, sizeof(*p));
	p->flags = RAND_BOOL() ? DRM_SYNCOBJ_CREATE_SIGNALED : 0;
	rec->a3 = (unsigned long) p;
}
#endif

#if defined(DRM_IOCTL_SYNCOBJ_RESET) || defined(DRM_IOCTL_SYNCOBJ_SIGNAL) || \
    defined(DRM_IOCTL_SYNCOBJ_WAIT)
/*
 * The requests that take an array of syncobj handles: drm_syncobj_array_find()
 * answers -ENOENT unless the file has every one, and a reset and a signal
 * answer -EINVAL to a zero count.  A few handles of the 32 a file has, in
 * memory, are ones its creates made about half the time.
 */
static __u64 drm_syncobj_handles(__u32 *count)
{
	const unsigned int n = 1 + rnd_modulo_u32(4);
	__u32 *handles = get_writable_address(n * sizeof(*handles));
	unsigned int i;

	if (handles == NULL)
		return 0;
	for (i = 0; i < n; i++)
		handles[i] = 1 + rnd_modulo_u32(DRM_FUZZ_HANDLES);
	*count = n;
	return (unsigned long) handles;
}
#endif

#if defined(DRM_IOCTL_SYNCOBJ_RESET) || defined(DRM_IOCTL_SYNCOBJ_SIGNAL)
static void drm_sanitise_syncobj_array(struct syscallrecord *rec)
{
	struct drm_syncobj_array *p = get_writable_struct(sizeof(*p));

	if (!p)
		return;
	memset(p, 0, sizeof(*p));
	p->handles = drm_syncobj_handles(&p->count_handles);
	rec->a3 = (unsigned long) p;
}
#endif

#ifdef DRM_IOCTL_SYNCOBJ_WAIT
/*
 * drm_syncobj_wait_ioctl() takes only WAIT_ALL, WAIT_FOR_SUBMIT and
 * WAIT_DEADLINE, against an absolute CLOCK_MONOTONIC timeout; 0 is long past,
 * so the wait polls and never sleeps, as does the deadline hint.
 */
static void drm_sanitise_syncobj_wait(struct syscallrecord *rec)
{
	struct drm_syncobj_wait *p = get_writable_struct(sizeof(*p));

	if (!p)
		return;
	memset(p, 0, sizeof(*p));
	p->handles = drm_syncobj_handles(&p->count_handles);
	if (RAND_BOOL())
		p->flags |= DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL;
	if (RAND_BOOL())
		p->flags |= DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT;
	if (RAND_BOOL())
		p->flags |= DRM_SYNCOBJ_WAIT_FLAGS_WAIT_DEADLINE;
	rec->a3 = (unsigned long) p;
}
#endif

#ifdef DRM_IOCTL_SYNCOBJ_DESTROY
/* drm_syncobj_destroy_ioctl() answers -EINVAL to a non-zero pad. */
static void drm_sanitise_syncobj_destroy(struct syscallrecord *rec)
{
	struct drm_syncobj_destroy *p = get_writable_struct(sizeof(*p));

	if (!p)
		return;
	memset(p, 0, sizeof(*p));
	p->handle = 1 + rnd_modulo_u32(DRM_FUZZ_HANDLES);
	rec->a3 = (unsigned long) p;
}
#endif

static void drm_sanitise(const struct ioctl_group *grp, struct syscallrecord *rec)
{
	pick_random_ioctl(grp, rec);

	switch (rec->a2) {
	case DRM_IOCTL_VERSION:
		drm_sanitise_version(rec);
		break;

#ifdef DRM_IOCTL_GET_CAP
	case DRM_IOCTL_GET_CAP:
		drm_sanitise_get_cap(rec);
		break;
#endif

	case DRM_IOCTL_GET_CLIENT:
		drm_sanitise_get_client(rec);
		break;

#ifdef DRM_IOCTL_SET_CLIENT_CAP
	case DRM_IOCTL_SET_CLIENT_CAP:
		drm_sanitise_set_client_cap(rec);
		break;
#endif

	case DRM_IOCTL_MODE_GETRESOURCES:
		drm_sanitise_mode_getresources(rec);
		break;

#ifdef DRM_IOCTL_MODE_GETPLANERESOURCES
	case DRM_IOCTL_MODE_GETPLANERESOURCES:
		drm_sanitise_mode_getplaneresources(rec);
		break;
#endif

	case DRM_IOCTL_MODE_GETCONNECTOR:
		drm_sanitise_mode_getconnector(rec);
		break;

	case DRM_IOCTL_MODE_GETENCODER:
		drm_sanitise_mode_getencoder(rec);
		break;

	case DRM_IOCTL_MODE_GETCRTC:
		drm_sanitise_mode_getcrtc(rec);
		break;

#ifdef DRM_IOCTL_MODE_GETPLANE
	case DRM_IOCTL_MODE_GETPLANE:
		drm_sanitise_mode_getplane(rec);
		break;
#endif

	case DRM_IOCTL_GET_UNIQUE:
		drm_sanitise_get_unique(rec);
		break;

	case DRM_IOCTL_GET_STATS:
		drm_sanitise_get_stats(rec);
		break;

	case DRM_IOCTL_MODE_GETGAMMA:
		drm_sanitise_mode_getgamma(rec);
		break;

	case DRM_IOCTL_MODE_GETPROPERTY:
		drm_sanitise_mode_getproperty(rec);
		break;

	case DRM_IOCTL_MODE_GETPROPBLOB:
		drm_sanitise_mode_getpropblob(rec);
		break;

#ifdef DRM_IOCTL_MODE_OBJ_GETPROPERTIES
	case DRM_IOCTL_MODE_OBJ_GETPROPERTIES:
		drm_sanitise_mode_obj_getproperties(rec);
		break;
#endif

#ifdef DRM_IOCTL_MODE_OBJ_SETPROPERTY
	case DRM_IOCTL_MODE_OBJ_SETPROPERTY:
		drm_sanitise_mode_obj_setproperty(rec);
		break;
#endif

#ifdef DRM_IOCTL_MODE_CREATE_DUMB
	case DRM_IOCTL_MODE_CREATE_DUMB:
		drm_sanitise_mode_create_dumb(rec);
		break;
#endif

#ifdef DRM_IOCTL_MODE_MAP_DUMB
	case DRM_IOCTL_MODE_MAP_DUMB:
		drm_sanitise_mode_map_dumb(rec);
		break;
#endif

#ifdef DRM_IOCTL_MODE_DESTROY_DUMB
	case DRM_IOCTL_MODE_DESTROY_DUMB:
		drm_sanitise_mode_destroy_dumb(rec);
		break;
#endif

#ifdef DRM_IOCTL_SYNCOBJ_CREATE
	case DRM_IOCTL_SYNCOBJ_CREATE:
		drm_sanitise_syncobj_create(rec);
		break;
#endif

#ifdef DRM_IOCTL_SYNCOBJ_DESTROY
	case DRM_IOCTL_SYNCOBJ_DESTROY:
		drm_sanitise_syncobj_destroy(rec);
		break;
#endif

#ifdef DRM_IOCTL_SYNCOBJ_RESET
	case DRM_IOCTL_SYNCOBJ_RESET:
#endif
#ifdef DRM_IOCTL_SYNCOBJ_SIGNAL
	case DRM_IOCTL_SYNCOBJ_SIGNAL:
#endif
#if defined(DRM_IOCTL_SYNCOBJ_RESET) || defined(DRM_IOCTL_SYNCOBJ_SIGNAL)
		drm_sanitise_syncobj_array(rec);
		break;
#endif

#ifdef DRM_IOCTL_SYNCOBJ_WAIT
	case DRM_IOCTL_SYNCOBJ_WAIT:
		drm_sanitise_syncobj_wait(rec);
		break;
#endif

	/*
	 * The one cmd here that returns its fd.  The prime, syncobj and
	 * lease ones write theirs into the arg and return 0.
	 */
#ifdef DRM_IOCTL_I915_PERF_OPEN
	case DRM_IOCTL_I915_PERF_OPEN:
		rec->rettype = RET_FD;
		break;
#endif

	default:
		break;
	}
}

static const struct ioctl_group drm_grp = {
	.name = "drm",
	.devtype = DEV_CHAR,
	.devs = drm_devs,
	.devs_cnt = ARRAY_SIZE(drm_devs),
	.sanitise = drm_sanitise,
	.ioctls = drm_ioctls,
	.ioctls_cnt = ARRAY_SIZE(drm_ioctls),
};

REG_IOCTL_GROUP(drm_grp)

#endif /* USE_DRM */
