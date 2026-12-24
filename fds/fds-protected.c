#include <fcntl.h>
#include <limits.h>
#include <stddef.h>
#include <sys/stat.h>
#include <unistd.h>

#include "canary.h"
#include "child.h"
#include "fd.h"
#include "pids.h"
#include "rotation_event.h"
#include "signals.h"
#include "syscall.h"
#include "taint.h"
#include "utils-macros.h"
#include "writer-watch.h"

#include "kernel/fcntl.h"

/*
 * Protected-fd registry: the fds trinity itself depends on, which a fuzzed
 * close, dup2 over or size-changing write on would silently lose what they
 * carry.  The close family (close, dup2, dup3, close_range), the
 * size-changing fd-arg sanitisers (see reroll_protected_fd_arg()) and the
 * random-syscall chain-substitution path consult it to keep them out of the
 * fuzz picker pool; the contract is in include/fd.h.
 *
 * They are the calling child's kcov PC and cmp fds (coverage), its taint
 * and fail-nth fds, STDERR_FILENO and the stderr capture memfd and the
 * bug-log directory handle (the crash log, which a multi-GB sparse extension
 * of the memfd would swamp the host with), the rotation-events sink (one
 * O_APPEND description the whole fleet shares), the canary pool's directory
 * and the --writer-watch breakpoint.  Most are parked above
 * PROTECTED_FD_HIGH_BASE, out of reach of the low-slot pickers, but a
 * dup2() target or a close_range() walk still reaches them.
 *
 * Every predicate reads live_protected_fds(), so a new protected fd is added
 * there and nowhere else.
 */

#define PROTECTED_FDS_MAX	16

/*
 * The protected fd numbers that are open now, in no order, and how many.
 * The parent (this_child() == NULL) has no per-child fds; its own taint
 * cache is registered all the same, so parent-side arg generation never
 * hands it out.  The rotation sink needs no this_child() gate: its static is
 * per-process and names whichever number this process holds.
 */
static unsigned int live_protected_fds(int fds[PROTECTED_FDS_MAX])
{
	/* Not reached from fork grandchildren; this_child() returns the child's own slot. */
	struct childdata *child = this_child();
	const int candidates[] = {
		STDERR_FILENO,
		trinity_stderr_memfd(),
		trinity_buglog_dir_fd(),
		trinity_tainted_fd_cached(),
		stats_rotation_event_fd(),
		canary_dir_fd(),
		writer_watch_child_fd(),
		child != NULL ? child->kcov.fd : -1,
		child != NULL ? child->kcov.cmp_fd : -1,
		child != NULL ? child->tainted_fd : -1,
		child != NULL ? child->fail_nth_fd : -1,
	};
	unsigned int i, n = 0;

	_Static_assert(ARRAY_SIZE(candidates) <= PROTECTED_FDS_MAX,
		       "more protected fds than live_protected_fds() has room for");
	for (i = 0; i < ARRAY_SIZE(candidates); i++) {
		if (candidates[i] >= 0)
			fds[n++] = candidates[i];
	}
	return n;
}

bool fd_is_protected(int fd)
{
	int fds[PROTECTED_FDS_MAX];
	unsigned int i, n;

	if (fd < 0)
		return false;
	n = live_protected_fds(fds);
	for (i = 0; i < n; i++) {
		if (fds[i] == fd)
			return true;
	}
	return false;
}

/*
 * Bounds typed as unsigned int to mirror the kernel's close_range ABI:
 * the syscall takes (unsigned int first, unsigned int last) and walks
 * the fd table when first <= last as unsigned.  A signed int
 * comparison here treats rec->a2 == (unsigned long)-1 (the gen_arg_fd
 * exhaustion fallback, which surfaces to the kernel as 0xFFFFFFFF) as
 * a negative "hi", makes hi < lo true, and returns -1 -- skipping the
 * truncation that should have stopped the kernel-side walk before it
 * reached the kcov fd at PROTECTED_FD_HIGH_BASE.  All real protected fds
 * fit in int (STDERR_FILENO is 2; PROTECTED_FD_HIGH_BASE is 60000; the
 * stderr memfd is well below INT_MAX), so widening the comparison
 * operand to unsigned int doesn't shrink the range we cover.
 */
int lowest_protected_fd_in_range(unsigned int lo, unsigned int hi)
{
	int fds[PROTECTED_FDS_MAX];
	unsigned int i, n;
	int lowest = -1;

	if (hi < lo)
		return -1;

	n = live_protected_fds(fds);
	for (i = 0; i < n; i++) {
		if ((unsigned int) fds[i] >= lo && (unsigned int) fds[i] <= hi &&
		    (lowest < 0 || fds[i] < lowest))
			lowest = fds[i];
	}
	return lowest;
}

/*
 * True when @st is the file one of the protected fds holds.  The registry
 * knows numbers, and a path that reopens a protected file
 * (/proc/self/fd/N) hands back a number it does not: a write or an ftruncate
 * on that one tears the stderr capture or the rotation sink as surely as on
 * the original.  Walks the registry through
 * lowest_protected_fd_in_range(), so it covers whatever the registry does.
 */
bool stat_names_protected_file(const struct stat *st)
{
	int fd;

	for (fd = lowest_protected_fd_in_range(0, UINT_MAX); fd >= 0;
	     fd = lowest_protected_fd_in_range((unsigned int) fd + 1, UINT_MAX)) {
		struct stat held;

		if (fstat(fd, &held) == 0 && held.st_dev == st->st_dev &&
		    held.st_ino == st->st_ino)
			return true;
	}
	return false;
}

/*
 * Belt-and-suspenders gate for size-changing fd-arg syscalls
 * (ftruncate / ftruncate64, fallocate, lseek / llseek, write / writev /
 * pwrite64 / pwritev / pwritev2).  gen_arg_fd() already filters
 * fd_is_protected() picks out of the ARG_FD pool, and hands out -1 when
 * its bounded reroll ends on one, but the per-syscall RAND_RANGE /
 * typed-fd-pool buckets in the size-changing sanitisers can
 * independently land on a protected slot.  Per-syscall sanitisers feed rec->a1 through this gate after
 * their own rewrites and before any snap->fd capture: if the slot
 * names a protected fd, reroll up to FAILED_FD_REROLL_LIMIT times via
 * get_random_fd(); on exhaustion stamp the slot with (unsigned long)-1
 * so the kernel returns EBADF and the call cannot extend the stderr
 * capture memfd (or any other trinity-internal fd) into a multi-GB
 * sparse file that the SIGABRT-handler bug-log drain would then
 * materialise into the on-disk log.  Refusing is correct -- these fds
 * are never legitimate fuzz targets.
 */
void reroll_protected_fd_arg(unsigned long *slot)
{
	int fd;
	unsigned int tries;

	if (slot == NULL)
		return;
	if (!fd_is_protected((int) *slot))
		return;

	for (tries = 0; tries < FAILED_FD_REROLL_LIMIT; tries++) {
		fd = get_random_fd();
		if (!fd_is_protected(fd)) {
			*slot = (unsigned long) fd;
			return;
		}
	}
	*slot = (unsigned long) -1;
}

int fd_relocate_high(int fd)
{
	int new_fd;

	if (fd < 0 || (unsigned int) fd >= PROTECTED_FD_HIGH_BASE)
		return fd;

	new_fd = fcntl(fd, F_DUPFD_CLOEXEC, (int) PROTECTED_FD_HIGH_BASE);
	if (new_fd < 0)
		return fd;

	close(fd);
	return new_fd;
}
