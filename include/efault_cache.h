#pragma once

#include <stdbool.h>
#include <stdint.h>

struct ioctl_group;

/*
 * Capacity of the (group_idx, request, kind of fd) cache that backs the
 * EFAULT probe.  Open-addressing with linear probe; defined here because the
 * shm-resident array lives in struct shm_s and the access path lives
 * in ioctls/efault_cache.c.  The registered groups hold about 1500
 * requests, and the vfs and socket groups key each of theirs once per kind
 * of fd they claim, a few dozen address families for sockets, so 16384
 * slots leave the table under a quarter full with room for collision
 * chains.
 */
#define IOCTL_EFAULT_CACHE_SIZE	16384u

/*
 * Classification produced by the EFAULT-probe pass over (group, request)
 * for one kind of fd.
 * Cached values live in shm so a verdict reached by one child applies
 * to every other child without re-running the side-effecting probe.
 *
 *   IOCTL_ARG_UNKNOWN       — never probed.  Doubles as the empty-slot
 *                             sentinel and the "transient probe failure
 *                             we don't want to memoise" return (e.g.
 *                             EBADF on an fd whose group affinity
 *                             didn't actually match).
 *   IOCTL_ARG_SCALAR        — probe rejected the bogus arg without any
 *                             attempt to dereference it (EINVAL/ENOTTY/
 *                             ENOSYS, or success).  Hand the kernel a
 *                             scalar.
 *   IOCTL_ARG_POINTER       — probe rejected the bogus arg with EFAULT
 *                             on both rounds.  Hand the kernel a
 *                             writable buffer.
 *   IOCTL_ARG_INCONCLUSIVE  — probe rounds disagreed or returned an
 *                             unexpected errno.  Caller falls back to
 *                             the legacy 50/50 generator.
 */
enum ioctl_arg_class {
	IOCTL_ARG_UNKNOWN = 0,
	IOCTL_ARG_SCALAR = 1,
	IOCTL_ARG_POINTER = 2,
	IOCTL_ARG_INCONCLUSIVE = 3,
};

/*
 * Whether the group now sanitising a call claimed the call's fd.
 * sanitise_ioctl() clears it for the groups it draws without regard to
 * the fd (the random draw, and the one after find_ioctl_group() found
 * none): their requests reach whatever driver owns the fd, whose answer
 * says nothing about them and would be cached for every child.
 * ioctl_efault_classify() only looks the cache up while it is clear.
 * True outside a group's sanitiser.
 */
extern bool ioctl_fd_claimed;

/*
 * Look up the cached classification for (grp, request); on miss, run
 * the EFAULT probe (with side effects), memoise the result, and return
 * it.  Returns IOCTL_ARG_UNKNOWN when the group is on the side-effect
 * opt-out list, when no stable group identity is available, when
 * ioctl_fd_claimed is false and the cache holds no verdict, or when
 * the probe itself failed in a way we don't want to cache (e.g. EBADF
 * on a mismatched fd).  The caller treats UNKNOWN and INCONCLUSIVE the
 * same way — fall through to the legacy generator.
 */
enum ioctl_arg_class ioctl_efault_classify(const struct ioctl_group *grp,
					   int fd, unsigned int request);

/*
 * Record the EFAULT-probe eligibility verdict for `grp` at `group_idx`.
 * Called once per group at ioctl-group registration time so the classify
 * path can answer the opt-out question with an O(1) array lookup instead
 * of rescanning the device-name / group-name opt-out string lists on
 * every UNKNOWN classification.  Group indexes are stable post-
 * registration, so the verdict stored here is valid for the rest of the
 * fuzz run.
 */
void ioctl_efault_register_group(const struct ioctl_group *grp, int group_idx);

/*
 * Index of grp in the registered-groups table, or -1 if not registered.
 * Stable after constructor-time registration, so usable as a cache key.
 * Defined in ioctls/ioctls.c next to the table itself.
 */
int ioctl_group_index(const struct ioctl_group *grp);
