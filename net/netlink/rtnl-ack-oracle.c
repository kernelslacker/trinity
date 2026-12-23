/*
 * Sampled ACK oracle for the NETLINK_ROUTE fuzz path.
 *
 * netlink_nested_attrs_emitted counts nested-attr containers written into
 * generated messages whether the kernel accepted or discarded them.  For
 * 1-in-N messages the oracle has the kernel send an NLMSG_ERROR reply,
 * drains it after the real sendmsg, and bins the verdict into the
 * rtnl_ack_oracle stats, accepted counts per RTM group.
 */

#include <errno.h>
#include <stdbool.h>
#include <sys/socket.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include "shm.h"
#include "rtnl-ack-oracle.h"

/*
 * 1-in-N sampling: probe every Nth eligible message.  32 gives ~300
 * probes/s at the typical ~10 000 rtnl sends/s per worker -- enough to see
 * a ratio shift within seconds -- and costs one MSG_DONTWAIT recv per
 * probe.  Lower N gives denser signal at more recv cost.
 */
#define RTNL_ACK_ORACLE_SAMPLE_RATE	32

/*
 * Maximum MSG_DONTWAIT recvs (datagrams) per probe.  Each recv() may carry
 * more than one nlmsghdr; the inner NLMSG_OK/NLMSG_NEXT loop classifies
 * every message in the datagram before the outer loop moves to the next
 * recv().  DRAIN_MAX therefore caps datagrams, not individual messages.
 * Non-dump probes should see their NLMSG_ERROR in at most one or two
 * datagrams; the cap exists as a safety bound against spinning on a
 * socket with a long queue of stale replies from earlier dump traffic.
 */
#define RTNL_ACK_ORACLE_DRAIN_MAX	8

/*
 * Per-worker-process oracle state.  Each child inherits a fresh copy
 * from the parent fork; no cross-process locking is needed.
 *
 * counter:    modular send counter; active when counter % SAMPLE_RATE == 0.
 * active:     1 when the current message was sampled and a drain is due.
 * nlmsg_type: RTM_* type of the sampled message, captured for group accounting.
 * nlmsg_seq:  sequence number of the sampled message; used in the drain loop
 *             to verify that an NLMSG_ERROR reply belongs to this probe and
 *             not to a stale earlier message still in the receive queue.
 */
static struct {
	unsigned int      counter;
	int               active;
	unsigned short    nlmsg_type;
	__u32             nlmsg_seq;
} oracle_state;

/*
 * rtnl_oracle_sample - mark a message for oracle sampling.
 *
 * Called from netlink_gen_msg() AFTER build_one_nlmsg() has finalised the
 * buffer (including any nlmsg_len corruption arm).  On sampled calls it
 * ORs NLM_F_ACK into the first nlmsghdr so the kernel generates an
 * NLMSG_ERROR reply when the message is sent by the real fuzz path.
 *
 * The buffer is the one that will be handed directly to sendmsg() --
 * generation is complete, so ORing NLM_F_ACK here is purely in-place
 * annotation of an already-built payload, not a pre-flight send.
 */
void rtnl_oracle_sample(unsigned short nlmsg_type, unsigned char *msg)
{
	struct nlmsghdr *nlh = (struct nlmsghdr *)(void *)msg;

	oracle_state.active = 0;

	oracle_state.counter++;
	if ((oracle_state.counter % RTNL_ACK_ORACLE_SAMPLE_RATE) != 0)
		return;

	/*
	 * netlink_rcv_skb() hands rtnetlink_rcv_msg() only a request of a
	 * type from NLMSG_MIN_TYPE up, and ACKs any other message with
	 * error 0 without handling it, which the drain would file under
	 * accepted.  One message in ten has a random flags word, and half
	 * of those lack NLM_F_REQUEST.  Roll the counter back as for a
	 * dump, below, so the sample slot goes to the next message the
	 * kernel handles.
	 */
	if (!(nlh->nlmsg_flags & NLM_F_REQUEST) || nlmsg_type < NLMSG_MIN_TYPE) {
		oracle_state.counter--;
		return;
	}

	/*
	 * Dump requests produce NLMSG_DONE on success, not NLMSG_ERROR.
	 * __netlink_dump_start() returns -EINTR to suppress the ACK even
	 * when NLM_F_ACK is set, so sampling a dump yields no drainable
	 * reply: every successful dump would be filed as no_reply,
	 * corrupting the accepted-rate signal, and each drain recv() would
	 * advance the running dump (cb_running), leaving the next recv on
	 * this fd to continue a stale one.
	 *
	 * Roll the counter back before returning so the budget slot is not
	 * wasted: counter-- leaves it at (SAMPLE_RATE-1) mod SAMPLE_RATE,
	 * and the next non-dump increment brings it to 0 mod SAMPLE_RATE,
	 * firing the gate for the next eligible message.  gen_nlmsg_flags()
	 * sends more than half the GETs to their dumpit, so without the
	 * rollback those slots would be lost and the effective rate would
	 * fall below 1-in-32.
	 *
	 * rtnetlink_rcv_msg() routes only a GET, the third type of each
	 * group of four, to a dumpit, on either dump bit.  On the other kinds
	 * the two bits are the REPLACE/NONREC and EXCL/BULK modifiers, and
	 * the request is ACKed like any other, as is a type past RTM_MAX.
	 */
	if (nlmsg_type >= RTM_BASE && nlmsg_type <= RTM_MAX &&
	    (nlmsg_type - RTM_BASE) % 4 == 2 &&
	    (nlh->nlmsg_flags & NLM_F_DUMP)) {
		oracle_state.counter--;
		__atomic_add_fetch(&shm->stats.rtnl_ack_oracle.dump_skipped,
				   1, __ATOMIC_RELAXED);
		return;
	}

	/*
	 * Request an ACK from the kernel.  OR-in rather than assign so
	 * any chaos flags already set by gen_nlmsg_flags() are preserved.
	 * NLM_F_ACK causes the kernel to emit NLMSG_ERROR regardless of
	 * whether the operation succeeds or fails.
	 */
	nlh->nlmsg_flags |= (unsigned short)NLM_F_ACK;
	oracle_state.nlmsg_type  = nlmsg_type;
	oracle_state.nlmsg_seq   = nlh->nlmsg_seq;
	oracle_state.active = 1;
}

/*
 * Bin the kernel's verdict on the probe: @e is its NLMSG_ERROR's error,
 * 0 on success, negated errno on failure.
 */
static void rtnl_oracle_bin_verdict(int e)
{
	int grp;

	/*
	 * RTM group index: (nlmsg_type - RTM_BASE) / 4.  -1 means past the
	 * last group the stats keep (a chaos-mode random type); a probe is
	 * never of a type below RTM_BASE, which rtnl_oracle_sample() passes
	 * over.
	 */
	grp = ((int)(unsigned short)oracle_state.nlmsg_type - RTM_BASE) / 4;
	if (grp >= RTNL_ACK_ORACLE_MAX_GROUPS)
		grp = -1;

	if (e == 0) {
		__atomic_add_fetch(&shm->stats.rtnl_ack_oracle.accepted,
				   1, __ATOMIC_RELAXED);
		__atomic_add_fetch(&shm->stats.netlink_nested_attrs_accepted,
				   1, __ATOMIC_RELAXED);
		if (grp >= 0)
			__atomic_add_fetch(
				&shm->stats.rtnl_ack_oracle
				 .type_accepted_per_group[grp],
				1, __ATOMIC_RELAXED);
	} else if (e == -EINVAL) {
		__atomic_add_fetch(&shm->stats.rtnl_ack_oracle.einval,
				   1, __ATOMIC_RELAXED);
	} else if (e == -ERANGE) {
		__atomic_add_fetch(&shm->stats.rtnl_ack_oracle.erange,
				   1, __ATOMIC_RELAXED);
	} else if (e == -EOPNOTSUPP) {
		__atomic_add_fetch(&shm->stats.rtnl_ack_oracle.eopnotsupp,
				   1, __ATOMIC_RELAXED);
	} else if (e == -EPERM) {
		__atomic_add_fetch(&shm->stats.rtnl_ack_oracle.eperm,
				   1, __ATOMIC_RELAXED);
	} else {
		__atomic_add_fetch(&shm->stats.rtnl_ack_oracle.other,
				   1, __ATOMIC_RELAXED);
	}
}

/*
 * Walk the messages packed into one received datagram, @nleft bytes
 * of @rbuf.  Returns true once the probe is settled: its NLMSG_ERROR
 * found and binned, or cut short.
 */
static bool rtnl_oracle_walk_datagram(unsigned char *rbuf, ssize_t nleft)
{
	struct nlmsghdr *nlh;
	struct nlmsgerr *err;
	int inner_loop_ran = 0;

	/*
	 * Walk every message packed into this datagram.
	 * inner_loop_ran is set to 1 on the first iteration so we can
	 * detect the case where NLMSG_OK fails immediately (e.g. an
	 * oversized single message clipped to 4096 bytes whose header
	 * indicates a longer payload) and count that uncounted budget
	 * slot into stale_unparsed.
	 */
	for (nlh = (struct nlmsghdr *)(void *)rbuf;
	     NLMSG_OK(nlh, nleft);
	     nlh = NLMSG_NEXT(nlh, nleft)) {
		inner_loop_ran = 1;

		if (nlh->nlmsg_type == NLMSG_DONE) {
			/*
			 * NLMSG_DONE from an unsampled dump in the
			 * queue.  NLM_F_DUMP is excluded from sampling
			 * so this cannot belong to our probe.
			 */
			__atomic_add_fetch(
				&shm->stats.rtnl_ack_oracle.stale_done,
				1, __ATOMIC_RELAXED);
			continue;
		}

		if (nlh->nlmsg_type != NLMSG_ERROR) {
			/* data or multipart payload message */
			__atomic_add_fetch(
				&shm->stats.rtnl_ack_oracle.stale_other,
				1, __ATOMIC_RELAXED);
			continue;
		}

		/* Found NLMSG_ERROR: check payload is intact */
		if (nlh->nlmsg_len < NLMSG_HDRLEN + sizeof(struct nlmsgerr)) {
			__atomic_add_fetch(
				&shm->stats.rtnl_ack_oracle.bad_framing,
				1, __ATOMIC_RELAXED);
			return true; /* truncated ACK -- framing failure, not a dropped probe */
		}

		err = (struct nlmsgerr *)NLMSG_DATA(nlh);
		/*
		 * Correlate by sequence number: the NLMSG_ERROR
		 * payload echoes the original nlmsghdr, whose
		 * nlmsg_seq must match the one we recorded at sample
		 * time.  A mismatch means this reply belongs to a
		 * different (unsampled) message that happened to have
		 * NLM_F_ACK set; treat it as stale and keep draining.
		 */
		if (err->msg.nlmsg_seq != oracle_state.nlmsg_seq) {
			/* NLMSG_ERROR for a different probe: another path
			 * in this process used NLM_F_ACK.  Count into
			 * stale_foreign_ack; a rising rate confirms foreign
			 * NLM_F_ACK traffic is polluting the receive queue. */
			__atomic_add_fetch(
				&shm->stats.rtnl_ack_oracle.stale_foreign_ack,
				1, __ATOMIC_RELAXED);
			continue;
		}

		rtnl_oracle_bin_verdict(err->error);
		return true;
	}
	if (!inner_loop_ran)
		__atomic_add_fetch(
			&shm->stats.rtnl_ack_oracle.stale_unparsed,
			1, __ATOMIC_RELAXED);
	return false;
}

/*
 * rtnl_oracle_drain - drain the ACK reply after the real sendmsg.
 *
 * Called from the proto->post_send hook in syscalls/socket/send.c after
 * the sendmsg() syscall has returned.  Returns immediately if this
 * message was not sampled (oracle_state.active == 0).
 *
 * send_ok is 1 when sendmsg() returned a non-negative byte count (the
 * message reached the kernel) and 0 when sendmsg() returned -1 (the
 * message never left userspace).  On a failed send the NLM_F_ACK flag
 * we ORed in is moot; the oracle counts the event as send_fail rather
 * than draining the socket.
 *
 * MSG_DONTWAIT is used throughout: a corrupted nlmsg_len that causes the
 * kernel to drop the message (and emit no reply) produces EAGAIN in
 * microseconds rather than blocking for a timeout.
 */
void rtnl_oracle_drain(int fd, int send_ok)
{
	unsigned char rbuf[4096];
	ssize_t nleft;
	ssize_t n;
	int i;

	if (!oracle_state.active)
		return;

	/*
	 * Clear active before the recv loop so a signal or async event
	 * during draining cannot double-count this probe.
	 */
	oracle_state.active = 0;

	/*
	 * The message never reached the kernel: sendmsg() itself failed.
	 * Count as send_fail so the caller can distinguish 'kernel dropped'
	 * (no_reply) from 'never sent' (send_fail).  No recv to drain.
	 */
	if (!send_ok) {
		__atomic_add_fetch(&shm->stats.rtnl_ack_oracle.send_fail,
				   1, __ATOMIC_RELAXED);
		return;
	}

	/*
	 * Drain up to DRAIN_MAX datagrams (recv() calls) with MSG_DONTWAIT.
	 * Each recv() may return a datagram containing multiple nlmsghdr
	 * messages packed end-to-end; the inner NLMSG_OK/NLMSG_NEXT loop
	 * classifies every message in the datagram before the outer loop
	 * moves on to the next recv().
	 *
	 * DRAIN_MAX therefore caps recv() calls (datagrams), not individual
	 * messages.  This avoids silently discarding an NLMSG_ERROR ACK that
	 * happens to be packed behind a data message in the same datagram
	 * — a situation that caused the outer loop to classify by the first
	 * header only, drop the ACK, and book no_reply instead.
	 *
	 * MSG_TRUNC is added so that datagrams larger than rbuf are flagged:
	 * recv() returns the wire length rather than sizeof(rbuf) when the
	 * datagram was clipped.  We do not act on truncation beyond detecting
	 * it; the NLMSG_OK/NLMSG_NEXT walk naturally stops at the last
	 * complete header within the received bytes.
	 *
	 * Stop on NLMSG_ERROR (the ACK path for non-dump probes).
	 * NLMSG_DONE cannot be attributed to our probe because NLM_F_DUMP is
	 * excluded from sampling (see rtnl_oracle_sample()); each DONE
	 * terminator is counted into stale_done.  Ordinary data/multipart
	 * payload messages are counted into stale_other — per-message, not
	 * per-datagram.  If the budget is exhausted without seeing NLMSG_ERROR
	 * the probe books no_reply_exhausted; an early EAGAIN books
	 * no_reply_clean.  A truncated NLMSG_ERROR (framing failure) is counted
	 * into bad_framing and does not touch no_reply_clean.
	 */
	/*
	 * Every recv() that consumes a budget slot now increments at least
	 * one counter: stale_truncated records MSG_TRUNC clips, stale_unparsed
	 * catches datagrams whose first NLMSG_OK fails (e.g. oversized
	 * single-message RTM_NEWLINK with IFLA_VFINFO_LIST clipped to 4096
	 * bytes), and the remaining stale_* counters cover the inner-loop
	 * paths.  A slot that reaches the end of the outer body without any
	 * stale_* increment means the inner loop ran but every message fell
	 * through to the verdict — which terminates the function before the
	 * outer loop continues.
	 */
	for (i = 0; i < RTNL_ACK_ORACLE_DRAIN_MAX; i++) {
		n = recv(fd, rbuf, sizeof(rbuf), MSG_DONTWAIT | MSG_TRUNC);
		if (n < 0) {
			int saved_errno = errno;

			if (saved_errno == EAGAIN)
				goto out_noreply; /* queue empty: probe not replied */
			if (saved_errno == ENOBUFS) {
				/*
				 * Receive-queue overflow: sk_err is self-clearing.
				 * The ACK may be sitting behind the overflow marker;
				 * consume this budget slot and keep draining rather
				 * than laundering ENOBUFS into no_reply_clean.
				 */
				__atomic_add_fetch(
					&shm->stats.rtnl_ack_oracle.recv_enobufs,
					1, __ATOMIC_RELAXED);
				continue;
			}
			if (saved_errno == EINTR) {
				/*
				 * Signal interrupted recv(); do not consume a
				 * budget slot — retry this iteration.
				 */
				__atomic_add_fetch(
					&shm->stats.rtnl_ack_oracle.recv_eintr,
					1, __ATOMIC_RELAXED);
				i--;
				continue;
			}
			/* Real socket error: give up on this probe. */
			__atomic_add_fetch(
				&shm->stats.rtnl_ack_oracle.recv_error,
				1, __ATOMIC_RELAXED);
			goto out_noreply;
		}

		if ((size_t)n < NLMSG_HDRLEN) {
			/* Too short to hold even one nlmsghdr; skip but count.
			 * Kept separate from stale_other (data/multipart messages
			 * classified inside the NLMSG_OK walk) so that stale_other
			 * remains strictly per-message while stale_undersized flags
			 * a distinct recv-level anomaly. */
			__atomic_add_fetch(
				&shm->stats.rtnl_ack_oracle.stale_undersized,
				1, __ATOMIC_RELAXED);
			continue;
		}

		/*
		 * MSG_TRUNC: recv() returned the wire length rather than the
		 * number of bytes copied.  Count it so the flag is visible in
		 * stats; we still attempt the NLMSG_OK walk over the received
		 * bytes (clamped below) because a partial datagram may still
		 * contain a complete NLMSG_ERROR if the probe reply arrived
		 * with other messages appended after the ACK payload.
		 */
		if ((size_t)n > sizeof(rbuf))
			__atomic_add_fetch(
				&shm->stats.rtnl_ack_oracle.stale_truncated,
				1, __ATOMIC_RELAXED);

		/*
		 * Clamp nleft to the bytes we actually received (sizeof(rbuf)
		 * at most).  When MSG_TRUNC causes recv() to return the wire
		 * length (n > sizeof(rbuf)) we must not walk beyond the buffer;
		 * the walk stays safe because kernel netlink messages are
		 * 4-byte aligned (__nlmsg_put() uses NLMSG_ALIGN), so nleft
		 * stays ≡ 0 mod 4 and NLMSG_ALIGN(nlmsg_len) <= nleft whenever
		 * nlmsg_len <= nleft — NLMSG_NEXT never overshoots.
		 *
		 * nleft must stay signed so an overshoot goes negative and
		 * fails NLMSG_OK.  It is ssize_t, not int, so that NLMSG_OK's
		 * u32 nlmsg_len <= nleft compares against a wider type and
		 * does not trip -Wsign-compare.
		 */
		nleft = (ssize_t)((size_t)n <= sizeof(rbuf)
				  ? (size_t)n : sizeof(rbuf));

		if (rtnl_oracle_walk_datagram(rbuf, nleft))
			return;
	}
	/* Exhausted the drain limit without seeing NLMSG_ERROR */
out_noreply:
	if (i == RTNL_ACK_ORACLE_DRAIN_MAX)
		__atomic_add_fetch(
			&shm->stats.rtnl_ack_oracle.no_reply_exhausted,
			1, __ATOMIC_RELAXED);
	else
		__atomic_add_fetch(
			&shm->stats.rtnl_ack_oracle.no_reply_clean,
			1, __ATOMIC_RELAXED);
}
