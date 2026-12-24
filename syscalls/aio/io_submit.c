/*
 * SYSCALL_DEFINE3(io_submit, aio_context_t, ctx_id, long, nr,
	 struct iocb __user * __user *, iocbpp)
 */
#include <linux/aio_abi.h>
#include <poll.h>
#include <sys/uio.h>
#include <string.h>
#include "objects.h"
#include "random.h"
#include "rnd.h"
#include "sanitise.h"
#include "fd.h"
#include "shm.h"
#include "utils.h"

/* The most iocbs one call's batch holds. */
#define IO_SUBMIT_MAX_NR	4

/*
 * The iocb pointer array the sanitiser built, how many entries it holds
 * and how wide they are, for the post handler to walk instead of
 * rec->a3, rec->a2 and rec->do32bit: a sibling can stomp any of them
 * after the call, and chain substitution can rewrite nr, letting the
 * kernel take entries past the built ones.
 */
#define IO_SUBMIT_POST_STATE_MAGIC	0x494F5355424D4954UL	/* "IOSUBMIT" */
struct io_submit_post_state {
	unsigned long magic;
	unsigned long iocbpp;
	unsigned int nr;
	bool compat;
};

static int iocb_cmds[] = {
	IOCB_CMD_PREAD, IOCB_CMD_PWRITE,
	IOCB_CMD_PREADV, IOCB_CMD_PWRITEV,
	IOCB_CMD_FSYNC, IOCB_CMD_FDSYNC,
	IOCB_CMD_POLL, IOCB_CMD_NOOP,
};

/*
 * Bias the iocb opcode against the underlying fd type so a meaningful
 * fraction of submissions reach the kernel's filesystem path instead
 * of bouncing off -ESPIPE / -EINVAL at io_submit_one().  PREAD/PWRITE
 * on a socket always -ESPIPEs; FSYNC on a pipe always -EINVALs; etc.
 *
 * A 15% slice keeps the original uncorrelated random pick so the
 * EINVAL/ESPIPE error paths still get coverage.  When the fd is not
 * tracked in the global fd hash (child-private, just-accepted socket,
 * untracked kernel-opened fd) fall back to the random pick — we have
 * no information to bias on.
 */
static int pick_iocb_opcode_for_fd(int fd)
{
	struct fd_hash_entry *e;

	if (rnd_modulo_u32(100) < 15)
		return iocb_cmds[rnd_modulo_u32(ARRAY_SIZE(iocb_cmds))];

	if (fd < 0)
		return iocb_cmds[rnd_modulo_u32(ARRAY_SIZE(iocb_cmds))];

	e = fd_hash_lookup(fd);
	if (e == NULL)
		return iocb_cmds[rnd_modulo_u32(ARRAY_SIZE(iocb_cmds))];

	switch (e->type) {
	case OBJ_FD_TESTFILE:
	case OBJ_FD_PAGECACHE:
	case OBJ_FD_MEMFD:
	case OBJ_FD_MEMFD_SECRET:
	case OBJ_FD_DEVFILE: {
		static const int file_cmds[] = {
			IOCB_CMD_PREAD, IOCB_CMD_PWRITE,
			IOCB_CMD_PREADV, IOCB_CMD_PWRITEV,
			IOCB_CMD_FSYNC, IOCB_CMD_FDSYNC,
			IOCB_CMD_NOOP,
		};
		return file_cmds[rnd_modulo_u32(ARRAY_SIZE(file_cmds))];
	}
	case OBJ_FD_PIPE:
		/*
		 * FSYNC/FDSYNC on a pipe -EINVAL.  PREAD on the writer
		 * end (and PWRITE on the reader end) -EBADF.  Route each
		 * side to the operation that actually exercises the
		 * pipe ->read_iter / ->write_iter path, mixing in POLL
		 * since pipes feed ->poll correctly.
		 */
		if (objpool_check(e->obj, OBJ_FD_PIPE) &&
		    e->obj->pipeobj.reader)
			return (rnd_modulo_u32(2) == 0) ?
				IOCB_CMD_PREAD : IOCB_CMD_POLL;
		return (rnd_modulo_u32(2) == 0) ?
			IOCB_CMD_PWRITE : IOCB_CMD_POLL;
	case OBJ_FD_SOCKET:
	case OBJ_FD_EVENTFD:
	case OBJ_FD_TIMERFD:
	case OBJ_FD_SIGNALFD:
	case OBJ_FD_INOTIFY:
	case OBJ_FD_FANOTIFY: {
		static const int pollable_cmds[] = {
			IOCB_CMD_POLL, IOCB_CMD_NOOP,
		};
		return pollable_cmds[rnd_modulo_u32(ARRAY_SIZE(pollable_cmds))];
	}
	default:
		return iocb_cmds[rnd_modulo_u32(ARRAY_SIZE(iocb_cmds))];
	}
}

static void sanitise_io_submit(struct syscallrecord *rec)
{
	/* The iocb pointers, compat_uptr_t entries for a compat call, whose
	 * kernel reads them at that width (fs/aio.c). */
	size_t ptr_size = rec->do32bit ? sizeof(uint32_t) : sizeof(struct iocb *);
	struct io_submit_post_state *snap;
	void *iocbpp;
	struct iocb *iocbs;
	char *buf;
	unsigned long ctx;
	unsigned int nr, i;

	/*
	 * Precondition: ctx_id (a1) must be a live aio_context_t the kernel
	 * has on hand or io_submit short-circuits with -EINVAL inside
	 * lookup_ioctx() before the iocb import / queueing path runs.
	 * gen_arg_aio_ctx returns 0 (or 1/8 of the time a raw rand64) until
	 * a real io_setup has published into OBJ_AIO_CTX; seed one inline so
	 * io_submit reaches the productive kernel path even on the very
	 * first call in the child.
	 */
	ctx = seed_aio_ctx_if_empty();
	if (ctx != 0)
		rec->a1 = ctx;

	nr = 1 + rnd_modulo_u32(IO_SUBMIT_MAX_NR);
	iocbs = (struct iocb *) get_writable_address(nr * sizeof(*iocbs));
	if (iocbs == NULL)
		return;
	memset(iocbs, 0, nr * sizeof(*iocbs));
	iocbpp = get_writable_address(nr * ptr_size);

	buf = (char *) get_writable_address(4096);
	if (iocbpp == NULL || buf == NULL) {
		rec->a2 = 0;
		rec->a3 = 0;
		return;
	}

	/*
	 * Per-opcode aio_buf / aio_nbytes have different meanings inside the
	 * kernel: PREAD/PWRITE want a byte buffer + byte count, PREADV/PWRITEV
	 * want a struct iovec[] + iovec count, POLL packs the requested poll
	 * events into the low 16 bits of aio_buf (kernel rejects with -EINVAL
	 * if any high bit is set: see aio_poll() / aio_prep_rw()), and FSYNC
	 * / FDSYNC / NOOP ignore both.  The previous unconditional
	 * "aio_buf = buf, aio_nbytes = 4096" fill -EFAULT'd inside import_iovec
	 * on PREADV/PWRITEV (4096 bogus iovecs interpreted from raw data)
	 * and -EINVAL'd on POLL (a heap address has high bits set), so those
	 * opcodes never reached the kernel's productive vectored-IO / poll
	 * paths.  Build a small shared iovec[] scratch pool inside `buf` and
	 * dispatch by opcode below.
	 */
	{
		struct iovec *iovec_pool;
		unsigned int j;
		const unsigned int IOV_POOL_LEN = 4;
		const unsigned int IOV_SLICE_SZ = 1024;

		iovec_pool = (struct iovec *)
			get_writable_address(IOV_POOL_LEN * sizeof(*iovec_pool));
		if (iovec_pool != NULL) {
			for (j = 0; j < IOV_POOL_LEN; j++) {
				iovec_pool[j].iov_base = buf + j * IOV_SLICE_SZ;
				iovec_pool[j].iov_len = IOV_SLICE_SZ;
			}
		}

		for (i = 0; i < nr; i++) {
			int fd = -1;
			unsigned int tries;

			/*
			 * get_random_fd() has -1 return paths (budget
			 * exhaustion, empty provider pool).  aio_fildes == -1
			 * makes io_submit_one() fail with -EBADF, and fs/aio.c's
			 * submit loop breaks on the first error -- every later
			 * iocb in the batch is silently discarded.  Reroll each
			 * slot up to FAILED_FD_REROLL_LIMIT times; if a slot
			 * still can't be filled, shorten the batch to the iocbs
			 * already filled rather than queueing one that will
			 * bounce and drop its successors (same idiom as the
			 * SCM_RIGHTS reroll in build_scm_rights()).
			 *
			 * The pool can also name a protected fd, and a PWRITE or
			 * PWRITEV iocb on one writes through it: it would tear the
			 * rotation-events sink every child shares or grow the stderr
			 * capture memfd.  Reroll those too.
			 */
			for (tries = 0; tries < FAILED_FD_REROLL_LIMIT; tries++) {
				int cand = get_random_fd();

				if (cand >= 0 && !fd_is_protected(cand)) {
					fd = cand;
					break;
				}
			}
			if (fd < 0) {
				nr = i;
				break;
			}

			iocbs[i].aio_fildes = fd;
			iocbs[i].aio_lio_opcode = pick_iocb_opcode_for_fd(fd);
			iocbs[i].aio_data = rnd_u64();

			switch (iocbs[i].aio_lio_opcode) {
			case IOCB_CMD_PREAD:
			case IOCB_CMD_PWRITE:
				iocbs[i].aio_buf = (__u64)(uintptr_t) buf;
				iocbs[i].aio_nbytes = 4096;
				iocbs[i].aio_offset = rnd_modulo_u32(65536);
				break;
			case IOCB_CMD_PREADV:
			case IOCB_CMD_PWRITEV:
				if (iovec_pool == NULL) {
					/* No iovec scratch -- downgrade to NOOP
					 * rather than feed import_iovec garbage. */
					iocbs[i].aio_lio_opcode = IOCB_CMD_NOOP;
					iocbs[i].aio_buf = 0;
					iocbs[i].aio_nbytes = 0;
					iocbs[i].aio_offset = 0;
					break;
				}
				iocbs[i].aio_buf = (__u64)(uintptr_t) iovec_pool;
				iocbs[i].aio_nbytes = 1 + rnd_modulo_u32(IOV_POOL_LEN);
				iocbs[i].aio_offset = rnd_modulo_u32(65536);
				break;
			case IOCB_CMD_POLL: {
				/* aio_poll reads the requested events as a
				 * __poll_t (u16) from the low bits of aio_buf
				 * and the kernel rejects any value that does
				 * not fit in u16.  Pack a small mask. */
				static const unsigned short poll_masks[] = {
					POLLIN, POLLOUT, POLLIN | POLLOUT,
					POLLPRI, POLLRDNORM, POLLWRNORM,
					POLLERR, POLLHUP,
				};
				iocbs[i].aio_buf =
					poll_masks[rnd_modulo_u32(ARRAY_SIZE(poll_masks))];
				iocbs[i].aio_nbytes = 0;
				iocbs[i].aio_offset = 0;
				break;
			}
			case IOCB_CMD_FSYNC:
			case IOCB_CMD_FDSYNC:
			case IOCB_CMD_NOOP:
			default:
				/* aio_buf / aio_nbytes / aio_offset are
				 * ignored by these opcodes; leave them zero
				 * so a future opcode addition does not inherit
				 * stale fields. */
				iocbs[i].aio_buf = 0;
				iocbs[i].aio_nbytes = 0;
				iocbs[i].aio_offset = 0;
				break;
			}

			/* aio_resfd is only signalled, and the kernel takes an eventfd
			 * alone there, which no protected fd is: it needs no reroll. */
			if (rnd_modulo_u32(100) < 30) {
				int eventfd_fd = get_typed_fd(ARG_FD_EVENTFD);
				if (eventfd_fd >= 0) {
					iocbs[i].aio_flags |= IOCB_FLAG_RESFD;
					iocbs[i].aio_resfd = eventfd_fd;
				}
			}
			if (rec->do32bit)
				((uint32_t *) iocbpp)[i] = (uint32_t) (unsigned long) &iocbs[i];
			else
				((struct iocb **) iocbpp)[i] = &iocbs[i];
		}
	}

	rec->a2 = nr;
	rec->a3 = (unsigned long) iocbpp;
	avoid_shared_buffer_inout(&rec->a3, nr * ptr_size);

	/* The post-relocation array, which is the one the kernel reads. */
	snap = zmalloc_tracked(sizeof(*snap));
	snap->magic = IO_SUBMIT_POST_STATE_MAGIC;
	snap->iocbpp = rec->a3;
	snap->nr = nr;
	snap->compat = rec->do32bit;
	post_state_install(rec, snap);
}

static void post_io_submit(struct syscallrecord *rec)
{
	struct io_submit_post_state *snap;
	/* Zeroed, the widest member first so the initializer covers it all:
	 * a copy shorter than the walk then leaves NULL entries, which are
	 * skipped, rather than stack bytes read as iocb pointers. */
	union {
		struct iocb *native[IO_SUBMIT_MAX_NR];
		uint32_t compat[IO_SUBMIT_MAX_NR];
	} iocbpp = { { NULL } };
	long ret = (long) rec->retval;
	unsigned long ctx;
	long i, n;

	snap = post_state_claim_owned(rec, IO_SUBMIT_POST_STATE_MAGIC, __func__);

	if (ret == -1L)
		goto out_release;
	if (ret < 0 || ret > (long) get_arg_snapshot(rec, 2)) {
		post_handler_corrupt_ptr_bump(rec, NULL);
		goto out_release;
	}
	if (ret == 0)
		goto out_release;

	__atomic_add_fetch(&shm->stats.aio.submitted, (unsigned long) ret,
			   __ATOMIC_RELAXED);

	if (snap == NULL)
		return;

	/*
	 * Only the iocbs the sanitiser built are ours to pool; the clamp to
	 * IO_SUBMIT_MAX_NR bounds the copy into iocbpp.  The entries live in
	 * a call buffer pool, where a sibling munmap can take them away, so
	 * they are copied out under post_snapshot_or_skip() before the walk.
	 */
	n = min(ret, (long) snap->nr);
	if (n > IO_SUBMIT_MAX_NR)
		n = IO_SUBMIT_MAX_NR;
	if (!post_snapshot_or_skip(&iocbpp, (const void *) snap->iocbpp,
				   n * (snap->compat ? sizeof(uint32_t) :
						       sizeof(struct iocb *))))
		goto out_release;
	ctx = get_arg_snapshot(rec, 1);

	/*
	 * Publish the (ctx, aio_data) cookie for every iocb the kernel
	 * accepted, so sanitise_io_cancel can pick one and build a
	 * cancel request the kernel will actually find.  Iocbs the
	 * kernel rejected (indices >= ret) are skipped — io_submit
	 * guarantees the first `ret` iocbs were the ones queued, and
	 * those beyond it never reached io_submit_one().
	 */
	for (i = 0; i < n; i++) {
		struct iocb *iocb = snap->compat ?
			(struct iocb *) (unsigned long) iocbpp.compat[i] :
			iocbpp.native[i];
		struct object *obj;
		__u64 aio_data;

		if (iocb == NULL)
			continue;
		if (looks_like_corrupted_ptr(rec, iocb))
			continue;

		/*
		 * looks_like_corrupted_ptr is shape-only -- a heap-shaped
		 * iocb whose iocbpp[i] slot was scribbled by a sibling to a
		 * heap-band value pointing at unmapped memory, or whose
		 * underlying iocbs[] region was torn down by a raw munmap
		 * that bypassed trinity's get_writable_address bookkeeping,
		 * still reaches the aio_data load below.  Range-probe + copy
		 * through the post_snapshot_or_skip sigsetjmp window so the
		 * .post sample is dropped instead of faulting on the load.
		 */
		if (!post_snapshot_or_skip(&aio_data, &iocb->aio_data,
					   sizeof(aio_data)))
			continue;

		obj = alloc_object();
		obj->aio_iocb_obj.ctx = ctx;
		obj->aio_iocb_obj.aio_data = aio_data;
		add_object(obj, OBJ_LOCAL, OBJ_AIO_IOCB);
	}

out_release:
	post_state_release(rec, snap);
}

struct syscallentry syscall_io_submit = {
	.name = "io_submit",
	.num_args = 3,
	.argtype = { [0] = ARG_AIO_CTX, [1] = ARG_LEN, [2] = ARG_ADDRESS },
	/* nr counts iocb pointers, a compat call's 32 bits wide. */
	.coupled_len = { .addr_slot = 3, .len_slot = 2,
			 .elem_size = sizeof(struct iocb *),
			 .compat_elem_size = sizeof(uint32_t) },
	.argname = { [0] = "ctx_id", [1] = "nr", [2] = "iocbpp" },
	.rettype = RET_NUM_BYTES,
	.flags = NEED_ALARM | REEXEC_SANITISE_OK,
	.group = GROUP_VFS_IO,
	.sanitise = sanitise_io_submit,
	.post = post_io_submit,
	/* ctx_id (a1), which chain substitution can rewrite after the
	 * sanitiser, names the context the iocbs went to; nr (a2) bounds the
	 * return. */
	.arg_snapshot_mask = (1u << 0) | (1u << 1),
};
