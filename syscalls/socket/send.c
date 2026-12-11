/*
 *  SYSCALL_DEFINE4(send, int, fd, void __user *, buff, size_t, len,
		unsigned, flags)
 */
#include <sys/socket.h>
#include <sys/uio.h>
#include <stdlib.h>
#include <string.h>
#include "cmsg_build.h"
#include "maps.h"
#include "net.h"
#include "random.h"
#include "rnd.h"
#include "sanitise.h"
#include "deferred-free.h"
#include "shm.h"
#include "trinity.h"
#include "utils.h"

#include "kernel/socket.h"
#include "kernel/uio.h"

static void sanitise_send(struct syscallrecord *rec)
{
	struct socketinfo *si = (struct socketinfo *) rec->a1;
	struct map *map = (struct map *) rec->a2;
	size_t size;

	rec->a1 = fd_from_socketinfo(si);

	/* ARG_MMAP hands us a struct map, and the buffer the kernel reads
	 * what it sends from is the mapping it describes, not the pool
	 * object. */
	rec->a2 = 0;
	if (map != NULL && !looks_like_corrupted_ptr(rec, map))
		rec->a2 = (unsigned long) map->ptr;

	/* The rest of this function is only used as a fallback, if the per-proto
	 * send()'s aren't implemented.
	 */
	if (RAND_BOOL())
		size = 1;
	else
		size = rnd_modulo_u32(page_size);

	rec->a3 = size;
}

static unsigned long sendflags[] = {
	MSG_OOB, MSG_PEEK, MSG_DONTROUTE, MSG_CTRUNC,
	MSG_PROBE, MSG_TRUNC, MSG_DONTWAIT, MSG_EOR,
	MSG_WAITALL, MSG_FIN, MSG_SYN, MSG_CONFIRM,
	MSG_RST, MSG_ERRQUEUE, MSG_NOSIGNAL, MSG_MORE,
	MSG_WAITFORONE, MSG_FASTOPEN, MSG_CMSG_CLOEXEC, MSG_CMSG_COMPAT,
	MSG_BATCH, MSG_ZEROCOPY,
};

/*
 * sendmsg / sendmmsg reject MSG_CMSG_COMPAT at the native syscall
 * prologue (__sys_sendmsg / __sys_sendmmsg pass forbid_cmsg_compat=true),
 * bouncing ~3/8 of attempts with -EINVAL before any structured msghdr,
 * cmsg, or gen_msg payload is exercised.  Keep the bit out of the
 * flag pool for these two entries; send / sendto still carry it above
 * where it is harmlessly unvalidated.
 */
static unsigned long sendmsg_flags[] = {
	MSG_OOB, MSG_PEEK, MSG_DONTROUTE, MSG_CTRUNC,
	MSG_PROBE, MSG_TRUNC, MSG_DONTWAIT, MSG_EOR,
	MSG_WAITALL, MSG_FIN, MSG_SYN, MSG_CONFIRM,
	MSG_RST, MSG_ERRQUEUE, MSG_NOSIGNAL, MSG_MORE,
	MSG_WAITFORONE, MSG_FASTOPEN, MSG_CMSG_CLOEXEC,
	MSG_BATCH, MSG_ZEROCOPY,
};

struct syscallentry syscall_send = {
	.name = "send",
	.num_args = 4,
	.argtype = { [0] = ARG_SOCKETINFO, [1] = ARG_MMAP, [2] = ARG_LEN, [3] = ARG_LIST },
	.argname = { [0] = "fd", [1] = "buff", [2] = "len", [3] = "flags" },
	.arg_params[3].list = ARGLIST(sendflags),
	.flags = NEED_ALARM | REEXEC_SANITISE_OK,
	.group = GROUP_NET,
	.sanitise = sanitise_send,
	.bound_arg = 3,
	.rettype = RET_NUM_BYTES,
};


/*
 * Whether a send names its destination.  An AF_UNIX or vsock stream
 * socket refuses one outright (-EISCONN, or -EOPNOTSUPP unconnected),
 * before it reads the payload or takes the SCM_RIGHTS fds, TCP reads one
 * only for a fast-open connect, and a connected socket of any type sends
 * to its peer without one.
 */
static bool send_names_dest(const struct socketinfo *si)
{
	if ((si->triplet.type & SOCK_TYPE_MASK) == SOCK_STREAM)
		return ONE_IN(8);
	return !ONE_IN(4);
}

/*
 * sendto() takes the destination sendmsg() finds in its msghdr, so it
 * names one as sendmsg() does: as often as send_names_dest() says, and
 * in the socket's own family, since a socket refuses nearly every other
 * family at its family check.  The rest is send()'s.
 */
static void sanitise_sendto(struct syscallrecord *rec)
{
	struct socketinfo *si = (struct socketinfo *) rec->a1;
	struct sockaddr *sa = NULL;
	socklen_t salen = 0;

	if (si != NULL && send_names_dest(si))
		generate_sockaddr(&sa, &salen, si->triplet.family);
	rec->a5 = (unsigned long) sa;
	rec->a6 = salen;

	sanitise_send(rec);
}

/*
 * SYSCALL_DEFINE6(sendto, int, fd, void __user *, buff, size_t, len,
	 unsigned, flags, struct sockaddr __user *, addr,
	 int, addr_len)
 */
struct syscallentry syscall_sendto = {
	.name = "sendto",
	.num_args = 6,
	.argtype = { [0] = ARG_SOCKETINFO, [1] = ARG_MMAP, [2] = ARG_LEN, [3] = ARG_LIST, [4] = ARG_SOCKADDR, [5] = ARG_SOCKADDRLEN },
	.argname = { [0] = "fd", [1] = "buff", [2] = "len", [3] = "flags", [4] = "addr", [5] = "addr_len" },
	.arg_params[3].list = ARGLIST(sendflags),
	.flags = NEED_ALARM | REEXEC_SANITISE_OK,
	.group = GROUP_NET,
	.sanitise = sanitise_sendto,
	.sanitiser_owned_mask = (1u << 4) | (1u << 5),
	.bound_arg = 3,
	.rettype = RET_NUM_BYTES,
};

/*
 * SYSCALL_DEFINE3(sendmsg, int, fd, struct msghdr __user *, msg, unsigned, flags)
 */
/*
 * Snapshot for the post handler.  rec->a2 (the msghdr pointer) may be
 * scribbled by a sibling syscall before post_sendmsg() runs, and the
 * msghdr's iov array is just as exposed to a sibling-thread torn write
 * of msg->msg_iovlen / msg->msg_iov[].iov_len that the count-bound
 * validator below relies on.  Captured at sanitise time into a
 * post_state-private heap struct that no syscall ABI slot points at.
 *
 * Leading magic cookie because the heap-shape check on rec->post_state
 * is value-based only -- a sibling scribbling rec->post_state with any
 * heap-shaped 8-byte aligned pointer (a different syscall's post_state,
 * a stale alloc_iovec(1) in the same free-list bucket, ...) sails past
 * looks_like_corrupted_ptr() and the post handler then loads snap->msg
 * from foreign bytes, treats the result as a struct msghdr *, and
 * dereferences into poisoned heap.  That is the dominant non-ASAN
 * crash cluster (__zmalloc -> malloc -> malloc_printerr -> abort).
 * Mirrors RECVMSG_POST_STATE_MAGIC at recv.c.
 *
 * The inner pointer field (name) is also snapshotted here.
 * sendmsg(2) is mostly a kernel-read of the buffers, but some paths
 * (SCM_RIGHTS cmsg, copy_from_iter_full fault-in) do write back
 * through the msghdr, and a sibling iov_base aliased inside the
 * msghdr struct can let the kernel scribble msg_name with a
 * heap-shaped within-array offset of an unrelated allocation.  Such
 * a value passes the inner shape-only validator but free() of an
 * interior offset aborts in libasan's PoisonShadow alignment CHECK.
 * Stash the original at sanitise time so the post handler frees the
 * allocation we made, not the value left in the live msghdr.
 *
 * gen_msg payloads (the structured per-protocol buffers built by
 * proto->gen_msg) are NOT snapshotted here: they are copied into a
 * writable-pool buffer in sanitise_sendmsg so the iov_base lives in
 * the mmap-backed pool region, outside the libc brk arena that
 * scrub_iovec_for_kernel_write() defangs.  The msg_iov array itself
 * also lives in the writable-pool now (see sanitise_sendmsg) so the
 * iov walk past a sibling-scribbled msg_iovlen cannot read the next
 * libc chunk's bytes as (iov_base, iov_len) pairs.  Pool buffers
 * recycle via the pool allocator, so the post handler frees neither
 * the gen_msg payload nor the iov array.  The alloc_iovec path's
 * per-entry iov_base buffers still flow through the alloc_iovec
 * tracking that release_obj / generic_free_arg handle separately
 * from the iov array itself.
 *
 * Sized 32 bytes, landing in the 32-byte glibc malloc chunk bucket,
 * still clear of the 16-byte free-list bucket that holds
 * alloc_iovec(1).
 */
#define SENDMSG_POST_STATE_MAGIC	0x53454E44505354UL	/* "SENDPST" */
struct sendmsg_post_state {
	unsigned long magic;
	struct msghdr *msg;
	unsigned long iov_len_sum;
	void *name;
	/* si->triplet.family at sanitise time; used by the post handler to
	 * call the per-protocol post_send hook when the gen_msg path was
	 * taken (rec->a4 == 1).  0 when si is NULL. */
	unsigned int family;
	unsigned int _pad;
};

/*
 * Compat twin of sanitise_sendmsg().  A compat call's kernel reads a
 * struct compat_msghdr at the low 32 bits of the pointer and
 * 32-bit iovec entries, so the native msghdr -- a heap struct the
 * 32-bit pointer truncates, read field-by-field as compat layout --
 * would hand it msg_control as the high half of msg_iov.  Build the
 * compat layout in the low pool instead, with a compat iovec array,
 * through fill_compat_msghdr(), which places the name and control
 * buffers and builds no ancillary data.  A gen_msg payload that does
 * not fit in 32 bits drops rather than truncating to a different
 * mapping.  The msghdr itself is pool memory, not a tracked
 * allocation, so it is never rec_owned and its name is NULL in the
 * snapshot; the post handler frees nothing for it.
 */
static void sanitise_sendmsg_compat(struct syscallrecord *rec)
{
	struct socketinfo *si = (struct socketinfo *) rec->a1;
	struct compat_msghdr *msg;
	struct compat_iovec *iov = NULL;
	struct sockaddr *sa = NULL;
	socklen_t salen = 0;
	struct sendmsg_post_state *snap;
	unsigned long iov_len_sum = 0;
	unsigned int iovlen = 0;

	rec->a4 = 0;

	if (si == NULL)
		goto skip_si;

	si = lane_netlink_socketinfo(si);
	rec->a1 = fd_from_socketinfo(si);
	if (send_names_dest(si))
		generate_sockaddr((struct sockaddr **) &sa, (socklen_t *) &salen, si->triplet.family);

skip_si:
	msg = get_writable_struct(sizeof(struct compat_msghdr));
	if (msg == NULL || (unsigned long) msg > UINT_MAX)
		goto no_msg;
	memset(msg, 0, sizeof(*msg));

	if (si != NULL && !ONE_IN(4)) {
		const struct netproto *proto;
		unsigned int family = si->triplet.family;

		if (family < TRINITY_PF_MAX) {
			proto = net_protocols[family].proto;
			if (proto != NULL && proto->gen_msg != NULL) {
				void *gen_buf = NULL;
				size_t gen_len = 0;
				void *kbuf;

				proto->gen_msg(&si->triplet, &gen_buf, &gen_len);
				if (gen_buf != NULL && gen_len != 0) {
					kbuf = get_writable_struct(gen_len);
					if (kbuf != NULL &&
					    (unsigned long) kbuf <= UINT_MAX) {
						memcpy(kbuf, gen_buf, gen_len);
						iov = get_writable_address(
							UIO_MAXIOV * sizeof(struct compat_iovec));
						if (iov != NULL) {
							memset(iov, 0,
							       UIO_MAXIOV * sizeof(struct compat_iovec));
							iov[0].iov_base = (unsigned int)(unsigned long) kbuf;
							iov[0].iov_len = (unsigned int) gen_len;
							iovlen = 1;
							rec->a4 = 1;
						}
					}
					free(gen_buf);
				} else {
					free(gen_buf);
				}
			}
		}
	}

	if (iov == NULL) {
		iov = alloc_compat_iovec(1, IOV_KERNEL_READ);
		if (iov != NULL)
			iovlen = 1;
	}

	if (iov != NULL) {
		msg->msg_iov = (unsigned int)(unsigned long) iov;
		msg->msg_iovlen = iovlen;
	}

	fill_compat_msghdr(msg, sa, salen, IOV_KERNEL_READ);
	tracked_free_now(sa);

	/* Summed after the scrub, as in the native path. */
	if (msg->msg_iov != 0 && msg->msg_iovlen != 0)
		iov_len_sum = iov[0].iov_len;

	rec->a2 = (unsigned long) msg;
	avoid_shared_buffer_inout(&rec->a2, sizeof(struct compat_msghdr));

	snap = zmalloc_tracked(sizeof(*snap));
	snap->magic = SENDMSG_POST_STATE_MAGIC;
	snap->msg = (struct msghdr *) msg;
	snap->iov_len_sum = iov_len_sum;
	snap->name = NULL;
	snap->family = (si != NULL) ? (unsigned int) si->triplet.family : 0u;
	snap->_pad = 0;
	rec->post_state = (unsigned long) snap;
	post_state_register(snap);
	return;

no_msg:
	tracked_free_now(sa);
	snap = zmalloc_tracked(sizeof(*snap));
	snap->magic = SENDMSG_POST_STATE_MAGIC;
	snap->msg = NULL;
	snap->iov_len_sum = 0;
	snap->name = NULL;
	snap->family = 0;
	snap->_pad = 0;
	rec->post_state = (unsigned long) snap;
	post_state_register(snap);
	rec->a2 = 0;
}

static void sanitise_sendmsg(struct syscallrecord *rec)
{
	struct socketinfo *si = (struct socketinfo *) rec->a1;
	struct msghdr *msg;
	struct sockaddr *sa = NULL;
	socklen_t salen = 0;
	struct sendmsg_post_state *snap;
	unsigned long iov_len_sum = 0;
	unsigned int cmsg_family;

	if (rec->do32bit) {
		sanitise_sendmsg_compat(rec);
		return;
	}

	rec->a4 = 0;	/* sendmsg_used_gen_msg: set to 1 if gen_msg path taken */

	if (si == NULL)	// handle --disable-fds=sockets
		goto skip_si;

	si = lane_netlink_socketinfo(si);
	rec->a1 = fd_from_socketinfo(si);

	if (send_names_dest(si))
		generate_sockaddr((struct sockaddr **) &sa, (socklen_t *) &salen, si->triplet.family);

skip_si:
	cmsg_family = (si != NULL) ? (unsigned int) si->triplet.family : 0;
	msg = zmalloc_tracked(sizeof(struct msghdr));
	rec_own(rec, msg);
	msg->msg_name = sa;
	msg->msg_namelen = salen;

	/*
	 * If the protocol has a gen_msg hook, use it to build a structured
	 * message instead of random garbage. Fall back to random iovecs
	 * with some probability to keep testing the unstructured path too.
	 */
	if (si != NULL && !ONE_IN(4)) {
		const struct netproto *proto;
		unsigned int family = si->triplet.family;

		if (family < TRINITY_PF_MAX) {
			proto = net_protocols[family].proto;
			if (proto != NULL && proto->gen_msg != NULL) {
				struct iovec *iov;
				void *gen_buf = NULL;
				size_t gen_len = 0;
				void *kbuf;

				proto->gen_msg(&si->triplet, &gen_buf, &gen_len);
				if (gen_buf == NULL || gen_len == 0) {
					free(gen_buf);
					goto skip_gen_msg;
				}
				/*
				 * gen_msg returns a glibc-heap (zmalloc) buffer.
				 * Leaving it as iov[0].iov_base means
				 * scrub_iovec_for_kernel_write() defangs it
				 * (libc brk overlap), zeroing iov_base and len
				 * so the kernel sees an empty payload, and the
				 * post snapshot captures NULL so the heap buffer
				 * leaks.  Copy the bytes into a writable-pool
				 * buffer (mmap-backed, no brk overlap), free the
				 * heap buffer immediately, and hand the pool
				 * address to the kernel.  Pool buffers recycle
				 * via the pool allocator, so the post handler
				 * does not need to free them.
				 */
				kbuf = get_writable_struct(gen_len);
				if (kbuf == NULL) {
					free(gen_buf);
					goto skip_gen_msg;
				}
				memcpy(kbuf, gen_buf, gen_len);
				free(gen_buf);

				/*
				 * Migrate the iov to the writable-pool; see
				 * recv.c::sanitise_recvmsg for the structural
				 * rationale.  The one entry msg_iovlen names
				 * is all that is drawn: the pool never clears
				 * a slot, so bytes past it hold an earlier
				 * call's leftovers, not NULL / 0 pairs.  Fall
				 * back to the alloc_iovec arm when the pool is
				 * exhausted.
				 */
				iov = get_writable_address(sizeof(struct iovec));
				if (iov == NULL)
					goto skip_gen_msg;
				iov->iov_base = kbuf;
				iov->iov_len = gen_len;
				msg->msg_iov = iov;
				msg->msg_iovlen = 1;
				rec->a4 = 1;
				goto set_control;
			}
		}
	}
skip_gen_msg:;

	if (RAND_BOOL()) {
		unsigned int num_entries;
		struct iovec *iov;

		num_entries = RAND_RANGE(1, 3);
		/*
		 * alloc_iovec() returns a writable-pool slot; see
		 * recv.c::sanitise_recvmsg for the structural rationale.
		 * Read direction means the kernel doesn't write back
		 * through iov_base, but the OOB iov-array walk past a
		 * sibling-scribbled msg_iovlen still treats the next
		 * pool slot's bytes as (iov_base, iov_len) pairs -- the
		 * pool migration keeps that read target out of the libc
		 * arena.  Drop to NULL / 0 when the pool cannot surface
		 * a slot.
		 */
		iov = alloc_iovec(num_entries, IOV_KERNEL_READ);
		if (iov != NULL) {
			msg->msg_iov = iov;
			msg->msg_iovlen = num_entries;
		} else {
			msg->msg_iov = NULL;
			msg->msg_iovlen = 0;
		}
	}

set_control:
	/*
	 * Three branches: properly-shaped cmsg via cmsg_build()
	 * (exercises the kernel's per-cmsg attach logic), the
	 * historical random-bytes pattern (exercises the cmsg-walk
	 * early-reject path), and the empty-control control (exercises
	 * the no-cmsg fast path).  Builder is a third of the time so
	 * the existing random-bytes coverage is preserved.
	 */
	if (ONE_IN(3) && cmsg_build(msg, pick_cmsg_kind(cmsg_family),
				    cmsg_family) == 0) {
		/* msg_control / msg_controllen populated by cmsg_build */
	} else if (RAND_BOOL()) {
		msg->msg_controllen = rnd_modulo_u32(20480);	// /proc/sys/net/core/optmem_max
		msg->msg_control = get_address();
	} else {
		msg->msg_controllen = 0;
	}

	if (ONE_IN(100))
		msg->msg_flags = rand32();
	else
		msg->msg_flags = 0;

	/*
	 * Second-pass scrub of msg_iov before the kernel walks the array.
	 * Even though sendmsg is a kernel-read of the iov_base buffers,
	 * net/skbuff.c paths that copy the user data sometimes fault back
	 * in via copy_from_iter_full() and on the gen_msg / SCM_RIGHTS
	 * path the kernel writes the cmsg back into the iovec.  An
	 * iov_base scribbled into the libc brk arena by a sibling between
	 * this sanitiser returning and the kernel reading the array would
	 * then surface as a glibc heap-corruption assert via the next
	 * malloc anywhere in trinity (__zmalloc -> malloc ->
	 * malloc_printerr -> abort).  Mirrors recvmsg.
	 */
	scrub_msghdr_for_kernel_write(msg);

	/*
	 * Recompute iov_len_sum AFTER the scrub pass.  scrub_msghdr_for_
	 * kernel_write() zeros iov_len on any entry whose iov_base overlapped
	 * an alloc_shared region or the libc brk arena, so a sum captured
	 * before the scrub would over-count and let the post handler's
	 * retval bound reject legitimate kernel returns up to the actual
	 * post-scrub Σ iov_len.  Covers both the gen_msg single-iov path and
	 * the alloc_iovec multi-iov path uniformly -- both fall through to
	 * the scrub above with msg_iov / msg_iovlen populated.
	 */
	if (msg->msg_iov != NULL && msg->msg_iovlen != 0) {
		unsigned int i;

		for (i = 0; i < msg->msg_iovlen; i++)
			iov_len_sum += msg->msg_iov[i].iov_len;
	}

	rec->a2 = (unsigned long) msg;
	avoid_shared_buffer_inout(&rec->a2, sizeof(struct msghdr));

	snap = zmalloc_tracked(sizeof(*snap));
	snap->magic = SENDMSG_POST_STATE_MAGIC;
	snap->msg = msg;
	snap->iov_len_sum = iov_len_sum;
	snap->name = msg->msg_name;
	snap->family = (si != NULL) ? (unsigned int) si->triplet.family : 0u;
	snap->_pad = 0;
	rec->post_state = (unsigned long) snap;
	post_state_register(snap);
}

static void post_sendmsg(struct syscallrecord *rec)
{
	struct sendmsg_post_state *snap =
		(struct sendmsg_post_state *) rec->post_state;
	struct msghdr *msg;
	unsigned long retval = rec->retval;

	if (snap == NULL)
		return;

	/*
	 * post_state is private to the post handler, but the whole
	 * syscallrecord can still be wholesale-stomped, so guard the
	 * snapshot pointer before dereferencing it.
	 */
	if (looks_like_corrupted_ptr(rec, snap)) {
		outputerr("post_sendmsg: rejected suspicious post_state=%p "
			  "(pid-scribbled?)\n", snap);
		rec->a2 = 0;
		rec->post_state = 0;
		return;
	}

	/*
	 * Ownership-table check: must be the FIRST gate that touches snap
	 * after the shape check, BEFORE any field read.  A foreign chunk
	 * could carry a matching magic cookie by coincidence (another
	 * in-flight sendmsg child's snap, or a stale snap a sibling stomp
	 * resurrected by redirecting rec->post_state at it before the
	 * deferred-free ring evicted it), in which case reading snap->magic
	 * touches the wrong struct.  The ownership table proves "this is
	 * THIS attempt's snapshot"; everything below trusts that.  Reject
	 * before tracked_free_now(snap->name) hands a foreign inner pointer
	 * to a raw free().  Mirrors prctl.c / pipe.c / execve.c.
	 */
	if (!post_state_is_owned(snap)) {
		outputerr("post_sendmsg: rejected post_state=%p not in "
			  "ownership table (post_state-redirected?)\n", snap);
		post_handler_corrupt_ptr_bump(rec, NULL);
		rec->a2 = 0;
		rec->post_state = 0;
		return;
	}

	/*
	 * Magic-cookie check: ownership table confirmed this is our snap,
	 * so reading snap->magic is now safe.  A mismatch here means the
	 * snapshot itself was wholesale-scribbled in place -- abandon both
	 * the snap and the msghdr cleanup rather than feed wild bytes into
	 * the inner-field deref.  Mirrors recv.c:212.
	 */
	if (snap->magic != SENDMSG_POST_STATE_MAGIC) {
		outputerr("post_sendmsg: rejected snap with bad magic 0x%lx "
			  "(post_state-stomped to foreign allocation?)\n",
			  snap->magic);
		post_handler_corrupt_ptr_bump(rec, NULL);
		rec->a2 = 0;
		rec->post_state = 0;
		return;
	}

	msg = snap->msg;

	if (msg == NULL || looks_like_corrupted_ptr(rec, msg)) {
		outputerr("post_sendmsg: rejected suspicious msg=%p "
			  "(post_state-scribbled?)\n", msg);
		rec->a2 = 0;
		goto out_free;
	}

	/*
	 * STRONG-VAL count bound: __sys_sendmsg() returns the count of
	 * bytes sent (0..Σ msg->msg_iov[].iov_len) on success or -1 on
	 * failure.  Anything > Σ iov_len (excluding -1UL) is a structural
	 * ABI regression: a sign-extension tear, a torn write of the count
	 * by a parallel signal-restart path, or -errno leaking through the
	 * success slot.  iov_len_sum was snapshotted at sanitise time into
	 * the post_state-private slot rather than re-walked from the
	 * sibling-stomp-vulnerable msghdr.  Mirrors recvmsg's bound on the
	 * returned byte count.
	 */
	if ((long) retval == -1L)
		goto skip_bound;
	if (retval > snap->iov_len_sum) {
		outputerr("post_sendmsg: rejecting retval %lu > iov_len_sum %lu\n",
			  retval, snap->iov_len_sum);
		post_handler_corrupt_ptr_bump(rec, NULL);
		/* Not a fall-through to the free below: the post-send hook
		 * sits between, and would act on this retval. */
		tracked_free_now(snap->name);
		rec->a2 = 0;
		goto out_free;
	}
skip_bound:
	/*
	 * Per-protocol post-send hook: called when the gen_msg path was
	 * taken (rec->a4 == 1) so protocol observers can drain pending
	 * replies from the fuzz socket without blocking.  The fd is still
	 * in rec->a1 (set by fd_from_socketinfo at sanitise time; not
	 * cleared until the framework drains args after .post returns).
	 * snap->family carries si->triplet.family from sanitise time.
	 */
	if (rec->a4 == 1 && snap->family < TRINITY_PF_MAX) {
		const struct netproto *proto = net_protocols[snap->family].proto;

		if (proto != NULL && proto->post_send != NULL)
			proto->post_send((int) rec->a1, (long) retval);
	}

	/*
	 * Free msg_name from the trusted snap, not from the live
	 * msghdr.  The kernel can write back through msghdr fields on
	 * SCM_RIGHTS / fault-in paths, and a sibling iov_base aliased
	 * inside the msghdr can leave a heap-shaped within-array offset
	 * in msg_name that passes the inner shape-only check but aborts
	 * in libasan free().  snap->name holds the sanitise-time
	 * allocation regardless of what the kernel (or a sibling) left
	 * in the live msghdr.  The msghdr itself is owned by the rec
	 * carrier (rec_own at sanitise time) and gets reclaimed
	 * unconditionally by rec_owned_drain after .post runs -- that
	 * also closes the leak on paths where .post is skipped entirely
	 * (retfd-rejected, killed grandchild, ...).  msg_iov is not
	 * freed -- it lives in the writable-pool now (see
	 * sanitise_sendmsg) and pool allocations are never released by
	 * trinity.
	 */
	tracked_free_now(snap->name);	// free sockaddr
	rec->a2 = 0;

out_free:
	post_state_release(rec, snap);
}

/*
 * The userns-admin lane's entry: sanitise_sendmsg() is the only
 * sanitiser that builds structured netlink messages (the gen_msg
 * hook), so the GENL_UNS_ADMIN_PERM / rtnl / nfnetlink grammars
 * reach their handlers only from a child in a private user+net
 * namespace, sending on a socket it opened there
 * (lane_netlink_socketinfo()).  The lane decision walks the run's
 * active set, so this engages the lane for every child while
 * sendmsg is active; a child that never sends netlink still runs
 * in the private netns, which holds only lo.  The cap-drop
 * oracle's net_admin probe still expects EPERM while the lane is
 * active: sockopt_capable() checks init_user_ns, never ns_capable().
 */
struct syscallentry syscall_sendmsg = {
	.name = "sendmsg",
	.num_args = 3,
	.argtype = { [0] = ARG_SOCKETINFO, [1] = ARG_ADDRESS, [2] = ARG_LIST },
	.argname = { [0] = "fd", [1] = "msg", [2] = "flags" },
	.arg_params[2].list = ARGLIST(sendmsg_flags),
	.sanitise = sanitise_sendmsg,
	.post = post_sendmsg,
	.flags = NEED_ALARM | KCOV_REMOTE_HEAVY | REEXEC_SANITISE_OK,
	.group = GROUP_NET,
	.rettype = RET_NUM_BYTES,
	.userns_admin_lane = true,
};
/*
 * SYSCALL_DEFINE4(sendmmsg, int, fd, struct mmsghdr __user *, mmsg,
 *	unsigned int, vlen, unsigned int, flags)
 */
#define SENDMMSG_MAX_VLEN	4

/*
 * Snapshot for the post handler.  rec->a2 (the msgs pointer) and rec->a3
 * (vlen) are both exposed to a sibling syscall scribbling an ABI slot
 * between sanitise returning and post_sendmmsg() running.  Both the
 * msgs pointer (rec->a2) and vlen (rec->a3) must be captured into a
 * post_state-private heap struct; a sibling fuzzed value-result
 * syscall scribbling rec->a3 to any value in [2, SENDMMSG_MAX_VLEN]
 * above the original vlen makes the cleanup loop walk past the
 * vlen * sizeof(struct mmsghdr) zmalloc — heap-buffer-overflow on
 * the msgs[i].msg_hdr.msg_iov read.  ASAN caught exactly that:
 * original vlen=1 (64-byte allocation), rec->a3 scribbled to
 * vlen>=2, post handler read msgs[1] = 16 bytes OOB.  Capture both
 * into a post_state-private heap struct that no syscall ABI slot
 * points at.  Mirrors capset_post_state.
 *
 * Leading magic cookie because the heap-shape check on rec->post_state
 * is value-based only -- a sibling scribbling rec->post_state with any
 * heap-shaped 8-byte aligned pointer to a foreign allocation sails past
 * looks_like_corrupted_ptr() and the post handler then loads snap->msgs
 * from foreign bytes; the subsequent cleanup-loop walk into wild memory
 * surfaces as the dominant __zmalloc -> malloc -> malloc_printerr ->
 * abort crash cluster.  Mirrors RECVMSG_POST_STATE_MAGIC at recv.c.
 *
 * The per-i msg_name slots are also snapshotted here.  A sibling
 * iov_base aliased inside the msgs[] allocation can let SCM_RIGHTS /
 * fault-in write-backs scribble msgs[i].msg_hdr.msg_name with a
 * heap-shaped within-array offset of msgs[] itself (e.g. &msgs[5]
 * for a 4-elem array); the inner shape-only check accepts it but
 * free() of an interior offset aborts in libasan.  Stash the
 * originals at sanitise time so the post handler frees the
 * allocations we made.  Neither msg_iov nor iov_base is snapshotted
 * here: the iov array lives in the writable-pool (see
 * sanitise_sendmmsg) and pool allocations are never released by
 * trinity, and the per-entry iov_base buffers are handled separately
 * by the alloc_iovec tracking that release_obj / generic_free_arg
 * already drive.  There is no per-i gen_msg path.
 */
#define SENDMMSG_POST_STATE_MAGIC	0x53454E444D5453UL	/* "SENDMTS" */
struct sendmmsg_post_state {
	unsigned long magic;
	/* The native struct mmsghdr array, or the compat twin's struct
	 * compat_mmsghdr one; the post handler only shape-checks it. */
	void *msgs;
	unsigned int vlen;
	unsigned int _pad;
	void *name[SENDMMSG_MAX_VLEN];
};

/*
 * Compat twin of sanitise_sendmmsg().  A compat call's kernel reads
 * struct compat_mmsghdr at the low 32 bits of the array pointer and
 * 32-bit entries, so the native mmsghdr array -- a heap array the
 * 32-bit pointer truncates, read field-by-field as compat layout --
 * would hand it msg_len as the high half of msg_hdr.msg_flags and
 * every following entry misaligned.  Build the compat array in the
 * low pool instead, each entry a compat iovec array filled through
 * fill_compat_msghdr().  msg_len is a kernel OUT field and stays
 * zeroed.  The per-i names are pool memory, so NULL in the snapshot;
 * the post handler frees nothing for them, as for the compat sendmsg
 * twin.
 */
static void sanitise_sendmmsg_compat(struct syscallrecord *rec)
{
	struct socketinfo *si = (struct socketinfo *) rec->a1;
	struct compat_mmsghdr *msgs;
	struct sendmmsg_post_state *snap;
	unsigned int vlen;
	unsigned int i;

	rec->a1 = fd_from_socketinfo(si);

	vlen = RAND_RANGE(1, SENDMMSG_MAX_VLEN);
	msgs = get_writable_struct(vlen * sizeof(struct compat_mmsghdr));
	if (msgs == NULL || (unsigned long) msgs > UINT_MAX)
		goto no_msgs;
	memset(msgs, 0, vlen * sizeof(struct compat_mmsghdr));

	snap = zmalloc_tracked(sizeof(*snap));
	snap->magic = SENDMMSG_POST_STATE_MAGIC;
	snap->msgs = msgs;
	snap->vlen = vlen;

	for (i = 0; i < vlen; i++) {
		struct compat_msghdr *msg = &msgs[i].msg_hdr;
		unsigned int num_entries = RAND_RANGE(1, 3);
		struct sockaddr *sa = NULL;
		socklen_t salen = 0;
		struct compat_iovec *iov;

		/*
		 * alloc_compat_iovec() returns a MAP_32BIT pool slot;
		 * see sanitise_sendmmsg for the structural rationale.
		 * Left NULL / 0 when the pool cannot surface a slot.
		 */
		iov = alloc_compat_iovec(num_entries, IOV_KERNEL_READ);
		if (iov != NULL) {
			msg->msg_iov = (unsigned int)(unsigned long) iov;
			msg->msg_iovlen = num_entries;
		}

		if (si != NULL && send_names_dest(si))
			generate_sockaddr(&sa, &salen, si->triplet.family);
		fill_compat_msghdr(msg, sa, salen, IOV_KERNEL_READ);
		tracked_free_now(sa);
		snap->name[i] = NULL;
	}

	rec->a2 = (unsigned long) msgs;
	avoid_shared_buffer_inout(&rec->a2, vlen * sizeof(struct compat_mmsghdr));
	rec->a3 = vlen;
	rec->post_state = (unsigned long) snap;
	post_state_register(snap);
	return;

no_msgs:
	snap = zmalloc_tracked(sizeof(*snap));
	snap->magic = SENDMMSG_POST_STATE_MAGIC;
	snap->msgs = NULL;
	snap->vlen = vlen;
	rec->post_state = (unsigned long) snap;
	post_state_register(snap);
	rec->a2 = 0;
}

static void sanitise_sendmmsg(struct syscallrecord *rec)
{
	struct socketinfo *si = (struct socketinfo *) rec->a1;
	struct mmsghdr *msgs;
	struct sendmmsg_post_state *snap;
	unsigned int vlen;
	unsigned int i;

	if (rec->do32bit) {
		sanitise_sendmmsg_compat(rec);
		return;
	}
	rec->a1 = fd_from_socketinfo(si);

	vlen = RAND_RANGE(1, SENDMMSG_MAX_VLEN);
	msgs = zmalloc_tracked(vlen * sizeof(struct mmsghdr));
	rec_own(rec, msgs);

	snap = zmalloc_tracked(sizeof(*snap));
	snap->magic = SENDMMSG_POST_STATE_MAGIC;
	snap->msgs = msgs;
	snap->vlen = vlen;

	for (i = 0; i < vlen; i++) {
		struct msghdr *msg = &msgs[i].msg_hdr;
		unsigned int num_entries = RAND_RANGE(1, 3);
		struct sockaddr *sa = NULL;
		socklen_t salen = 0;
		struct iovec *iov;
		unsigned int family = (si != NULL) ?
			(unsigned int) si->triplet.family : 0;

		/*
		 * alloc_iovec() returns a writable-pool slot; see
		 * recv.c::sanitise_recvmsg for the structural rationale.
		 * Drop to NULL / 0 when the pool cannot surface a slot.
		 */
		iov = alloc_iovec(num_entries, IOV_KERNEL_READ);
		if (iov != NULL) {
			msg->msg_iov = iov;
			msg->msg_iovlen = num_entries;
		} else {
			msg->msg_iov = NULL;
			msg->msg_iovlen = 0;
		}

		if (si != NULL && send_names_dest(si))
			generate_sockaddr(&sa, &salen, si->triplet.family);
		msg->msg_name = sa;
		msg->msg_namelen = salen;
		snap->name[i] = sa;

		/*
		 * Per-slot cmsg builder coin-flip; see sanitise_sendmsg
		 * for the three-branch rationale.  sendmmsg cleanup never
		 * frees msg_control (the existing random-bytes path uses
		 * get_address() which is a non-owning pointer, and the
		 * builder path uses a writable-pool buffer that the pool
		 * allocator recycles), so the branches stay symmetric.
		 */
		if (ONE_IN(3) && cmsg_build(msg, pick_cmsg_kind(family),
					    family) == 0) {
			/* msg_control / msg_controllen populated by cmsg_build */
		} else if (RAND_BOOL()) {
			msg->msg_controllen = rnd_modulo_u32(20480);
			msg->msg_control = get_address();
		}

		/*
		 * Second-pass scrub of this entry's msg_iov before the
		 * kernel walks the array.  Mirrors sanitise_sendmsg --
		 * a sibling scribble of the iovec heap allocation can
		 * leave an iov_base in the libc brk arena, and a kernel
		 * write back via cmsg / copy_from_iter fault-in would
		 * scribble glibc chunk metadata.
		 */
		scrub_msghdr_for_kernel_write(msg);
	}

	rec->a2 = (unsigned long) msgs;
	avoid_shared_buffer_inout(&rec->a2, vlen * sizeof(struct mmsghdr));
	rec->a3 = vlen;
	rec->post_state = (unsigned long) snap;
	post_state_register(snap);
}

/*
 * The kernel walks vlen mmsghdr entries and writes msg_len back into each
 * one it sends, so a vlen chain substitution or a RedQueen pin raised past
 * the entries the sanitiser built would have it read msghdrs off the end of
 * the array and write into whatever follows it.  A smaller vlen sends
 * fewer.  Without the call's own snapshot there is nothing to hold it to.
 */
static int vet_final_sendmmsg(struct syscallrecord *rec,
			      const struct syscallentry *entry)
{
	const struct sendmmsg_post_state *snap =
		(const struct sendmmsg_post_state *) rec->post_state;
	unsigned int vlen = (unsigned int) rec->a3;

	if (is_corrupt_ptr_shape(snap) || !post_state_is_owned(snap) ||
	    snap->magic != SENDMMSG_POST_STATE_MAGIC)
		snap = NULL;

	if (vlen != 0 && (snap == NULL || vlen > snap->vlen)) {
		outputerr("arg-coupling: %s rejected: vlen runs past the entries sanitise built\n",
			  entry->name);
		return -1;
	}
	return 0;
}

static void post_sendmmsg(struct syscallrecord *rec)
{
	struct sendmmsg_post_state *snap =
		(struct sendmmsg_post_state *) rec->post_state;
	void *msgs;
	unsigned int vlen, kernel_vlen;
	unsigned int i;
	unsigned long retval = rec->retval;

	if (snap == NULL)
		return;

	/*
	 * post_state is private to the post handler, but the whole
	 * syscallrecord can still be wholesale-stomped, so guard the
	 * snapshot pointer before dereferencing it.
	 */
	if (looks_like_corrupted_ptr(rec, snap)) {
		outputerr("post_sendmmsg: rejected suspicious post_state=%p "
			  "(pid-scribbled?)\n", snap);
		rec->a2 = 0;
		rec->post_state = 0;
		return;
	}

	/*
	 * Ownership-table check: must be the FIRST gate that touches snap
	 * after the shape check, BEFORE any field read.  A foreign chunk
	 * could carry a matching magic cookie by coincidence (another
	 * in-flight sendmmsg child's snap, or a stale snap a sibling stomp
	 * resurrected by redirecting rec->post_state at it before the
	 * deferred-free ring evicted it), in which case reading snap->magic
	 * touches the wrong struct.  The ownership table proves "this is
	 * THIS attempt's snapshot"; everything below trusts that.  Reject
	 * before the per-i tracked_free_now() loop hands foreign inner
	 * pointers to a raw free().  Mirrors prctl.c / pipe.c / execve.c.
	 */
	if (!post_state_is_owned(snap)) {
		outputerr("post_sendmmsg: rejected post_state=%p not in "
			  "ownership table (post_state-redirected?)\n", snap);
		post_handler_corrupt_ptr_bump(rec, NULL);
		rec->a2 = 0;
		rec->post_state = 0;
		return;
	}

	/*
	 * Magic-cookie check: ownership table confirmed this is our snap,
	 * so reading snap->magic is now safe.  A mismatch here means the
	 * snapshot itself was wholesale-scribbled in place -- abandon both
	 * the snap and the msgs cleanup rather than walk the cleanup loop
	 * over foreign memory.  Mirrors recv.c:212.
	 */
	if (snap->magic != SENDMMSG_POST_STATE_MAGIC) {
		outputerr("post_sendmmsg: rejected snap with bad magic 0x%lx "
			  "(post_state-stomped to foreign allocation?)\n",
			  snap->magic);
		post_handler_corrupt_ptr_bump(rec, NULL);
		rec->a2 = 0;
		rec->post_state = 0;
		return;
	}

	msgs = snap->msgs;
	vlen = snap->vlen;

	/*
	 * Defense in depth: even with the post_state snapshot, a wholesale
	 * stomp could rewrite the snapshot's inner fields.  Reject before
	 * the loop touches msgs[].
	 */
	if (msgs == NULL || looks_like_corrupted_ptr(rec, msgs)) {
		outputerr("post_sendmmsg: rejected suspicious msgs=%p "
			  "(post_state-scribbled?)\n", msgs);
		rec->a2 = 0;
		goto out_free;
	}

	/*
	 * Paranoid bound on snap->vlen.  Set by sanitise into post_state-
	 * private storage no syscall ABI slot points at, so should never
	 * fire -- a hit means the snapshot itself was wholesale-scribbled.
	 */
	if (vlen > SENDMMSG_MAX_VLEN) {
		outputerr("post_sendmmsg: rejected suspicious vlen=%u "
			  "(post_state-scribbled?)\n", vlen);
		rec->a2 = 0;
		goto out_free;
	}

	/*
	 * STRONG-VAL count bound: net/socket.c::__sys_sendmmsg() returns
	 * the count of successfully-sent mmsghdr entries (1..vlen) on
	 * success or -1UL on failure.  Compare against the vlen the kernel
	 * was handed, which vet_final_sendmmsg() held to the entries the
	 * sanitiser built: read from the dispatch-time shadow, a sibling
	 * scribble of rec->a3 after the call cannot launder an oversized
	 * retval past this bound.  Mirrors the ready-fd bound in epoll_wait
	 * and epoll_pwait.
	 */
	kernel_vlen = (unsigned int) get_arg_snapshot(rec, 3);
	if ((long) retval != -1L && retval > kernel_vlen) {
		outputerr("post_sendmmsg: rejected retval=0x%lx > vlen=%u\n",
			  retval, kernel_vlen);
		post_handler_corrupt_ptr_bump(rec, NULL);
	}

	/*
	 * Free from the trusted per-i snap, not from the live msgs[]
	 * array.  A sibling iov_base aliased inside msgs[] can let
	 * SCM_RIGHTS / fault-in write-backs scribble msg_name with a
	 * heap-shaped within-array offset of msgs[] that passes the
	 * inner shape-only check but aborts in libasan free().  The
	 * snap fields are wrapped in the magic-cookie struct above
	 * and hold the sanitise-time allocations.  msg_iov is no
	 * longer freed -- it lives in the writable-pool now (see
	 * sanitise_sendmmsg) and pool allocations are never released
	 * by trinity.  The msgs[] array itself is owned by the rec
	 * carrier (rec_own at sanitise time) and gets reclaimed
	 * unconditionally by rec_owned_drain after .post runs -- no
	 * explicit free here.
	 */
	for (i = 0; i < vlen; i++)
		tracked_free_now(snap->name[i]);
	rec->a2 = 0;

out_free:
	post_state_release(rec, snap);
}

struct syscallentry syscall_sendmmsg = {
	.name = "sendmmsg",
	.num_args = 4,
	.argtype = { [0] = ARG_SOCKETINFO, [1] = ARG_ADDRESS, [2] = ARG_RANGE, [3] = ARG_LIST },
	.argname = { [0] = "fd", [1] = "mmsg", [2] = "vlen", [3] = "flags" },
	.arg_params[3].list = ARGLIST(sendmsg_flags),
	.arg_params[2].range.low = 1, .arg_params[2].range.hi = 1024,
	.flags = NEED_ALARM | KCOV_REMOTE_HEAVY | REEXEC_SANITISE_OK,
	.group = GROUP_NET,
	.sanitise = sanitise_sendmmsg,
	.vet_final = vet_final_sendmmsg,
	.post = post_sendmmsg,
	/* vlen (a3): the post handler holds the return to the vlen the
	 * kernel was handed, which chain substitution or a RedQueen pin may
	 * have rewritten after the sanitiser drew its own. */
	.arg_snapshot_mask = (1u << 2),
	.rettype = RET_BORING,
};
