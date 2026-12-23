/*
 * SYSCALL_DEFINE2(fstatfs, unsigned int, fd, struct statfs __user *, buf)
 *
 * On success, zero is returned.
 * On error, -1 is returned, and errno is set appropriately.
 */
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <unistd.h>
#include "arch.h"
#include "output-poison.h"
#include "random.h"
#include "sanitise.h"
#include "shm.h"
#include "trinity.h"
#include "utils.h"

/*
 * Snapshot of the fstatfs buf read by the post oracle, captured at
 * sanitise time and consumed by the post handler.  Lives in
 * rec->post_state, a slot the syscall ABI does not expose, so a sibling
 * syscall scribbling rec->aN between the syscall returning and the post
 * handler running cannot redirect the source memcpy at a foreign user
 * buffer.  The fd the re-issue asks about is read from the slot the
 * kernel was handed instead.
 */
#define FSTATFS_POST_STATE_MAGIC	0x46535446UL	/* "FSTF" */
struct fstatfs_post_state {
	unsigned long magic;
	unsigned long buf;
	uint64_t poison_seed;
};

static void sanitise_fstatfs(struct syscallrecord *rec)
{
	struct fstatfs_post_state *snap;

	rec->post_state = 0;

	avoid_shared_buffer_out(&rec->a2, page_size);

	/*
	 * Snapshot the buf for the post oracle.  Without this the post
	 * handler reads rec->a2 at post-time, when a sibling syscall may
	 * have scribbled the slot: looks_like_corrupted_ptr() cannot tell a
	 * real-but-wrong heap address from the original user buf pointer,
	 * so the source memcpy would touch a foreign allocation.
	 * post_state is private to the post handler.
	 */
	snap = zmalloc_tracked(sizeof(*snap));
	snap->magic = FSTATFS_POST_STATE_MAGIC;
	snap->buf = rec->a2;

	/*
	 * Stamp a per-call poison across the OUT struct the kernel is
	 * about to fill.  On success the post handler asks
	 * check_output_struct() whether every byte still matches -- an
	 * intact pattern after retval==0 means the kernel returned success
	 * without a copy_to_user() of the writeback (short or absent copy
	 * leaks whatever was in the user page before).  Gate on
	 * range_readable_user() so a NULL or short user pointer from the
	 * ARG_NON_NULL_ADDRESS pool cannot SIGSEGV inside the byte walk;
	 * on skip the seed stays zero and the post check no-ops.  Poison
	 * after avoid_shared_buffer_out() so it lands on the final buffer
	 * the kernel will see.
	 */
	if (rec->a2 != 0 &&
	    range_readable_user((void *)(unsigned long) rec->a2,
				sizeof(struct statfs)))
		snap->poison_seed = poison_output_struct(
			(void *)(unsigned long) rec->a2,
			sizeof(struct statfs), 0);

	post_state_install(rec, snap);
}

/*
 * Oracle: fstatfs(fd, buf) writes filesystem-wide statistics for the
 * mount that backs the open file referenced by fd.  This is the
 * simplest entry of the statfs-family oracle — the descriptor itself
 * names the mount, so there is no path string to snapshot and no
 * name-resolution TOCTOU window for a sibling to widen by scribbling
 * user memory between original return and re-call.
 *
 * The fields compared are the ones nothing outside the kernel moves
 * on the filesystem the fd pins:
 *
 *   - f_type    filesystem magic; pinned for an open inode's mount
 *   - f_bsize   preferred block size; stable for the mount lifetime
 *   - f_namelen max filename length; stable per FS type
 *   - f_frsize  fragment size; stable per FS type
 *   - f_fsid    filesystem identifier (two ints); pinned per mount
 *
 * The free-space counters (f_bfree, f_bavail, f_ffree) are excluded
 * — every concurrent write, allocate, or unlink legitimately moves
 * them and including them would dwarf any real signal in benign
 * drift.  So are f_blocks, f_files and f_flags, which siblings move
 * as well: xfs derives f_files from the free blocks
 * (xfs_statfs_inodes()), f_flags is the mount's and the superblock's
 * flags (calculate_f_flags()), which a remount or mount_setattr()
 * moves, and a tmpfs remount with size= or nr_inodes= moves f_blocks
 * and f_files.  f_spare[] is also excluded; the kernel zeroes it but
 * the field is reserved padding with no defined stable contract.  A
 * divergence in the remaining five fields points at one of:
 *
 *   - copy_to_user mis-write that leaves a torn struct statfs in
 *     user memory (partial write, wrong-offset fill, residual stack
 *     data).
 *   - struct-layout shift on a kernel/glibc skew that lands f_type in
 *     the f_bsize slot.
 *   - sibling-thread scribble of the user receive buffer between the
 *     original syscall return and our post-hook re-read.
 *
 * The only benign-divergence path is a sibling closing the fd between
 * the original syscall and the recheck — that just makes the recheck
 * fail with -EBADF.  Treat any non-zero return from
 * syscall(SYS_fstatfs) as "give up, sample skipped" so we never
 * report on a torn-down fd.  Sample one in a hundred to stay in line
 * with the rest of the oracle family; compare each field individually
 * with no early-return so multi-field corruption surfaces in a single
 * sample, but bump the anomaly counter only once per sample.
 */
static void post_fstatfs(struct syscallrecord *rec)
{
	struct fstatfs_post_state *snap;
	struct statfs first, recheck;
	int fd;
	int diverged = 0;

	snap = post_state_claim_owned(rec, FSTATFS_POST_STATE_MAGIC, __func__);
	if (snap == NULL)
		return;

	/*
	 * Output-struct poison check: runs on every success (cheap memcmp
	 * against a stack pattern, no re-issue), before the ONE_IN(100)
	 * mount-recheck sample below.  Intact poison after retval==0 means
	 * the kernel skipped copy_to_user() entirely, or short-copied and
	 * left an uninitialised tail readable in user memory
	 * (kernel->user infoleak).  Counts against the shared
	 * post_handler_untouched_out_buf slot alongside the other
	 * untouched-buffer signals.
	 */
	if ((long) rec->retval == 0 && snap->buf != 0 &&
	    snap->poison_seed != 0 &&
	    check_output_struct_user_or_skip((void *)(unsigned long) snap->buf,
					     sizeof(struct statfs),
					     snap->poison_seed))
		__atomic_add_fetch(&shm->stats.post_handler_untouched_out_buf,
				   1, __ATOMIC_RELAXED);

	if (!ONE_IN(100))
		goto out_release;

	if ((long) rec->retval != 0)
		goto out_release;

	if (snap->buf == 0)
		goto out_release;

	/* A compat call writes a struct compat_statfs, every field at 32
	 * bits, which the native compare cannot read. */
	if (rec->do32bit)
		goto out_release;

	/* The fd the kernel answered for. */
	fd = (int) get_arg_snapshot(rec, 1);

	if (!post_snapshot_or_skip(&first,
				   (void *)(unsigned long) snap->buf,
				   sizeof(first)))
		goto out_release;

	if (syscall(SYS_fstatfs, fd, &recheck) != 0)
		goto out_release;

	if (first.f_type    != recheck.f_type)    diverged = 1;
	if (first.f_bsize   != recheck.f_bsize)   diverged = 1;
	if (first.f_namelen != recheck.f_namelen) diverged = 1;
	if (first.f_frsize  != recheck.f_frsize)  diverged = 1;
	if (first.f_fsid.__val[0] != recheck.f_fsid.__val[0]) diverged = 1;
	if (first.f_fsid.__val[1] != recheck.f_fsid.__val[1]) diverged = 1;

	if (!diverged)
		goto out_release;

	output(0,
	       "fstatfs oracle anomaly: fd=%d "
	       "first={type=%lx,bsize=%ld,blocks=%llu,files=%llu,"
	       "namelen=%ld,frsize=%ld,flags=%lx,fsid=%x:%x} "
	       "recall={type=%lx,bsize=%ld,blocks=%llu,files=%llu,"
	       "namelen=%ld,frsize=%ld,flags=%lx,fsid=%x:%x}\n",
	       fd,
	       (unsigned long) first.f_type, (long) first.f_bsize,
	       (unsigned long long) first.f_blocks,
	       (unsigned long long) first.f_files,
	       (long) first.f_namelen, (long) first.f_frsize,
	       (unsigned long) first.f_flags,
	       (unsigned int) first.f_fsid.__val[0],
	       (unsigned int) first.f_fsid.__val[1],
	       (unsigned long) recheck.f_type, (long) recheck.f_bsize,
	       (unsigned long long) recheck.f_blocks,
	       (unsigned long long) recheck.f_files,
	       (long) recheck.f_namelen, (long) recheck.f_frsize,
	       (unsigned long) recheck.f_flags,
	       (unsigned int) recheck.f_fsid.__val[0],
	       (unsigned int) recheck.f_fsid.__val[1]);

	__atomic_add_fetch(&shm->stats.oracle.fstatfs_oracle_anomalies, 1,
			   __ATOMIC_RELAXED);

out_release:
	post_state_release(rec, snap);
}

struct syscallentry syscall_fstatfs = {
	.name = "fstatfs",
	.num_args = 2,
	.argtype = { [0] = ARG_FD, [1] = ARG_NON_NULL_ADDRESS },
	.argname = { [0] = "fd", [1] = "buf" },
	.sanitise = sanitise_fstatfs,
	.post = post_fstatfs,
	/* fd (a1): the re-call asks about the filesystem the kernel did,
	 * which chain substitution or a RedQueen pin may have rewritten
	 * after the sanitiser drew its own. */
	.arg_snapshot_mask = (1u << 0),
	.rettype = RET_ZERO_SUCCESS,
	.flags = NEED_ALARM | REEXEC_SANITISE_OK,
	.group = GROUP_VFS_STAT,
};


/*
 * SYSCALL_DEFINE3(fstatfs64, unsigned int, fd, size_t, sz, struct statfs64 __user *, buf)
 *
 * On success, zero is returned.
 * On error, -1 is returned, and errno is set appropriately.
 */

#ifdef SYS_fstatfs64
/*
 * Snapshot of the fstatfs64 buf read by the post oracle, captured at
 * sanitise time and consumed by the post handler.  Lives in
 * rec->post_state, a slot the syscall ABI does not expose, so a sibling
 * syscall scribbling rec->aN between the syscall returning and the post
 * handler running cannot steer the source memcpy at a foreign user
 * buffer.  The fd and the buffer-size word the re-issue takes are read
 * from the slots the kernel was handed instead.
 */
#define FSTATFS64_POST_STATE_MAGIC	0x46534636UL	/* "FSF6" */
struct fstatfs64_post_state {
	unsigned long magic;
	unsigned long buf;
	uint64_t poison_seed;
};
#endif

static void sanitise_fstatfs64(struct syscallrecord *rec)
{
	avoid_shared_buffer_out(&rec->a3, rec->a2 ? rec->a2 : page_size);

#ifdef SYS_fstatfs64
	{
		struct fstatfs64_post_state *snap;

		rec->post_state = 0;

		/*
		 * Snapshot the buf for the post oracle.  Without this the
		 * post handler reads rec->a3 at post-time, when a sibling
		 * syscall may have scribbled the slot:
		 * looks_like_corrupted_ptr() cannot tell a real-but-wrong
		 * heap address from the original user buf pointer, so the
		 * source memcpy would touch a foreign allocation.
		 * post_state is private to the post handler.
		 */
		snap = zmalloc_tracked(sizeof(*snap));
		snap->magic = FSTATFS64_POST_STATE_MAGIC;
		snap->buf = rec->a3;

		/*
		 * Stamp a per-call poison across the OUT struct so the post
		 * handler can detect a success-with-no-copy_to_user leak.
		 * fstatfs64 requires sz == sizeof(struct statfs64) or the
		 * kernel rejects with -EINVAL before touching the buffer, so
		 * on the retval==0 path the kernel overwrites exactly
		 * sizeof(struct statfs64) bytes.  Gate on
		 * range_readable_user() so a NULL or short user pointer
		 * cannot SIGSEGV inside the byte walk; on skip the seed
		 * stays zero and the post check no-ops.  Poison after
		 * avoid_shared_buffer_out() so it lands on the final buffer.
		 */
		if (rec->a3 != 0 &&
		    range_readable_user((void *)(unsigned long) rec->a3,
					sizeof(struct statfs64)))
			snap->poison_seed = poison_output_struct(
				(void *)(unsigned long) rec->a3,
				sizeof(struct statfs64), 0);

		post_state_install(rec, snap);
	}
#endif
}

/*
 * Oracle: fstatfs64(fd, sz, buf) is the explicit-size sibling of
 * fstatfs.  The struct shape is the same (struct statfs64, typically
 * 88 bytes on x86_64); the only wire difference is the sz argument
 * the caller passes to identify the buffer length.  The kernel
 * rejects any sz that does not match its own sizeof(struct statfs64)
 * with -EINVAL, so once we have gated on retval == 0 we know the
 * caller-supplied sz matches the kernel's expected size and the full
 * struct was filled.
 *
 * The same five fields apply for the same reasons as fstatfs:
 * f_type, f_bsize, f_namelen, f_frsize and the two halves of f_fsid.
 * f_bfree, f_bavail and f_ffree drift legitimately under sibling
 * allocator activity, and f_blocks, f_files and f_flags under writes,
 * remounts and mount_setattr(), so they stay excluded; f_spare[] is
 * reserved padding with no contract.
 *
 * Re-issue the syscall on the fd and with the sz the kernel was handed so
 * the recheck mirrors the original call exactly — if a sibling closes the
 * fd between the two calls the recheck returns -EBADF and we benign-skip
 * the sample.  ONE_IN(100) sampling, single counter bump per anomalous
 * sample, no early-return on first divergence so multi-field damage
 * surfaces in one log line.
 *
 * fstatfs64 is a 32-bit-compat-only syscall — the syscall number is
 * not defined on x86_64 and other LP64 archs that fold the fstatfs
 * and fstatfs64 entry points together.  Gate the recheck on
 * SYS_fstatfs64 being present so the file still compiles on those
 * archs; the syscall table on those builds never reaches
 * syscall_fstatfs64 anyway, so the .post hook is unreachable in
 * practice.
 */
#ifdef SYS_fstatfs64
static void post_fstatfs64(struct syscallrecord *rec)
{
	struct fstatfs64_post_state *snap;
	struct statfs64 first, recheck;
	int fd;
	size_t sz;
	int diverged = 0;

	snap = post_state_claim_owned(rec, FSTATFS64_POST_STATE_MAGIC, __func__);
	if (snap == NULL)
		return;

	/*
	 * Output-struct poison check: runs on every success (cheap memcmp,
	 * no re-issue), before the ONE_IN(100) mount-recheck sample below.
	 * Intact poison after retval==0 means the kernel skipped
	 * copy_to_user() entirely, or short-copied and left an
	 * uninitialised tail readable in user memory (kernel->user
	 * infoleak).  Counts against the shared
	 * post_handler_untouched_out_buf slot.
	 */
	if ((long) rec->retval == 0 && snap->buf != 0 &&
	    snap->poison_seed != 0 &&
	    check_output_struct_user_or_skip((void *)(unsigned long) snap->buf,
					     sizeof(struct statfs64),
					     snap->poison_seed))
		__atomic_add_fetch(&shm->stats.post_handler_untouched_out_buf,
				   1, __ATOMIC_RELAXED);

	if (!ONE_IN(100))
		goto out_release;

	if ((long) rec->retval != 0)
		goto out_release;

	if (snap->buf == 0)
		goto out_release;

	/* The call the kernel answered. */
	fd = (int) get_arg_snapshot(rec, 1);
	sz = (size_t) get_arg_snapshot(rec, 2);

	if (!post_snapshot_or_skip(&first,
				   (void *)(unsigned long) snap->buf,
				   sizeof(first)))
		goto out_release;

	if (syscall(SYS_fstatfs64, fd, sz, &recheck) != 0)
		goto out_release;

	if (first.f_type    != recheck.f_type)    diverged = 1;
	if (first.f_bsize   != recheck.f_bsize)   diverged = 1;
	if (first.f_namelen != recheck.f_namelen) diverged = 1;
	if (first.f_frsize  != recheck.f_frsize)  diverged = 1;
	if (first.f_fsid.__val[0] != recheck.f_fsid.__val[0]) diverged = 1;
	if (first.f_fsid.__val[1] != recheck.f_fsid.__val[1]) diverged = 1;

	if (!diverged)
		goto out_release;

	output(0,
	       "fstatfs64 oracle anomaly: fd=%d sz=%zu "
	       "first={type=%lx,bsize=%ld,blocks=%llu,files=%llu,"
	       "namelen=%ld,frsize=%ld,flags=%lx,fsid=%x:%x} "
	       "recall={type=%lx,bsize=%ld,blocks=%llu,files=%llu,"
	       "namelen=%ld,frsize=%ld,flags=%lx,fsid=%x:%x}\n",
	       fd, sz,
	       (unsigned long) first.f_type, (long) first.f_bsize,
	       (unsigned long long) first.f_blocks,
	       (unsigned long long) first.f_files,
	       (long) first.f_namelen, (long) first.f_frsize,
	       (unsigned long) first.f_flags,
	       (unsigned int) first.f_fsid.__val[0],
	       (unsigned int) first.f_fsid.__val[1],
	       (unsigned long) recheck.f_type, (long) recheck.f_bsize,
	       (unsigned long long) recheck.f_blocks,
	       (unsigned long long) recheck.f_files,
	       (long) recheck.f_namelen, (long) recheck.f_frsize,
	       (unsigned long) recheck.f_flags,
	       (unsigned int) recheck.f_fsid.__val[0],
	       (unsigned int) recheck.f_fsid.__val[1]);

	__atomic_add_fetch(&shm->stats.oracle.fstatfs64_oracle_anomalies, 1,
			   __ATOMIC_RELAXED);

out_release:
	post_state_release(rec, snap);
}
#endif

struct syscallentry syscall_fstatfs64 = {
	.name = "fstatfs64",
	.num_args = 3,
	.argtype = { [0] = ARG_FD, [1] = ARG_LEN, [2] = ARG_NON_NULL_ADDRESS },
	.coupled_len = { .addr_slot = 3, .len_slot = 2, .elem_size = 1 },
	.argname = { [0] = "fd", [1] = "sz", [2] = "buf" },
	.sanitise = sanitise_fstatfs64,
#ifdef SYS_fstatfs64
	.post = post_fstatfs64,
#endif
	/* fd (a1) and sz (a2): the re-call repeats the call the kernel
	 * answered, which chain substitution or a RedQueen pin may have
	 * rewritten after the sanitiser drew its own. */
	.arg_snapshot_mask = (1u << 0) | (1u << 1),
	.rettype = RET_ZERO_SUCCESS,
	.flags = NEED_ALARM | REEXEC_SANITISE_OK,
	.group = GROUP_VFS_STAT,
};
