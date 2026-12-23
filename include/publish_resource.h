#pragma once

#include "object-types.h"

/*
 * publish_resource() — single typed entry point for surfacing a freshly
 * minted kernel handle (fd, aio context, key serial, pid, sysv id, ...)
 * into the per-child OBJ_LOCAL pool of the requested type.
 *
 * Post handlers and the post-handler-shaped childops sites currently
 * open-code the three-line pattern
 *
 *     obj = alloc_object();
 *     obj-><typed-union-field> = id;
 *     [obj-><other-field>      = flags;]
 *     add_object(obj, OBJ_LOCAL, OBJ_<TYPE>);
 *
 * across ~70 producers, each one stamping the union member by hand
 * for the matching OBJ_<TYPE>.  The shape of the stamp varies — some
 * carry only the fd, some carry a flags word, some carry a bpf
 * subtype, a memfd name pointer, ... — but the routing decision is the
 * same enum switch every time.
 *
 * Centralising the switch behind one call lets producers stop
 * hand-rolling the publish path and lets diagnostic / audit tooling
 * grep one symbol (`publish_resource(`) instead of chasing the
 * scattered alloc_object()/add_object() pairs.  The wrapper is
 * additive — existing producers keep working; consumers are migrated
 * one site at a time.
 */

/*
 * Optional secondary metadata.  All fields default to zero / NULL;
 * callers fill only the ones their object type actually consumes.
 *
 * Field-to-pool mapping (NULL meta == every field zero):
 *
 *   flags       — eventfd/inotify/userfaultfd/fanotify/memfd/
 *                 memfd_secret/perf primary flags word
 *   aux         — fanotify event_f_flags (secondary flags),
 *                 timerfd clockid
 *   subtype     — bpf map_type / prog_type / attach_type
 *   extra_int   — eventfd count
 *   name        — memfd display name.  The wrapper stores the pointer
 *                 as-is; the caller (or the per-pool destroy callback)
 *                 retains lifetime ownership.  No strdup happens here.
 *
 * Pools whose per-object struct carries fields the unified shape
 * cannot cleanly hold (sockinfo's triplet, pipe's reader bool, epoll's
 * create1/pool_idx) take the "id only" path: publish_resource()
 * stamps the primary handle and returns the obj pointer so the caller
 * can patch any remaining pool-specific fields before the obj escapes
 * the publish site.  mmap (a strdup'd name + ptr + size + prot + flags
 * + type tuple) and watch_queue (peer_fd) are not routed at all.
 */
struct resource_meta {
	unsigned int flags;
	unsigned int aux;
	unsigned int subtype;
	int extra_int;
	char *name;
};

struct object;

/*
 * Publish @id into the OBJ_LOCAL pool for @type, with optional
 * @meta secondary state.
 *
 * @id is interpreted by the per-type stamp:
 *   - FD pools           — (int)@id is the kernel fd
 *   - OBJ_AIO_CTX        — @id is the io_setup context cookie
 *   - OBJ_KEY_SERIAL     — (int32_t)@id is the keyring serial
 *   - OBJ_PKEY           — (int)@id is the protection-key index
 *   - OBJ_TIMERID        — (int32_t)@id is the POSIX timer id
 *   - OBJ_PID            — (pid_t)@id is the owning pid
 *   - OBJ_SYSV_SEM/MSG   — (int)@id is the sem/msq id
 *
 * Returns the published object on success so callers that need to
 * patch a not-covered field can chase it; it is in its pool, and the
 * prune that follows the add leaves it there.  Returns NULL on
 * alloc_object() failure, when add_object() turns the object away (an
 * fd outside [0, FD_NR_MAX), no pool for @type), or when @type is not
 * routed by the wrapper (mmap, watch_queue, aio_iocb, futex/sysv_shm
 * and the dev_template, sparse-file, pagecache, canary and
 * scratch_block pools — these carry pool-specific allocations that the
 * unified shape cannot represent).  On failure the caller still owns
 * @id; the wrapper performs no cleanup of the kernel handle.
 */
struct object *publish_resource(enum objecttype type, unsigned long id,
				const struct resource_meta *meta);
