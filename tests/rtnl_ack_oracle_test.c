/*
 * Self-check for the rtnl ACK oracle.  rtnl_oracle_sample() has one
 * eligible message in 32 ask for an ACK and passes over a dump, which
 * ends in NLMSG_DONE instead.  rtnetlink_rcv_msg() takes only a GET with a
 * dump bit for a dump: on the other kinds the two bits are the
 * REPLACE/NONREC and EXCL/BULK modifiers, and the request is ACKed.  It
 * passes over what netlink_rcv_skb() never hands it, a message without
 * NLM_F_REQUEST or of a type below NLMSG_MIN_TYPE, which is ACKed with
 * error 0 unhandled: the oracle takes no such message for a probe, and
 * the sample slot it lands on goes to the next message it would.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>

#include "debug.h"				/* BUG */
#include "net/netlink/rtnl-ack-oracle.h"
#include "shm.h"				/* shm->stats.rtnl_ack_oracle */
#include "utils-macros.h"			/* ARRAY_SIZE */

/*
 * Twice the oracle's sample rate.  Its counter carries over from earlier
 * offers, and a passed-over dump steps it back, but any run of this many
 * offers of a request it samples steps past exactly two multiples of 32.
 */
#define OFFERS		64

static void expect_acks(unsigned short type, unsigned short flags,
			unsigned int want, const char *msg)
{
	struct nlmsghdr nlh = { .nlmsg_len = NLMSG_HDRLEN, .nlmsg_type = type };
	unsigned int i, acks = 0;

	for (i = 0; i < OFFERS; i++) {
		nlh.nlmsg_flags = flags;
		rtnl_oracle_sample(type, (unsigned char *) &nlh);
		acks += (nlh.nlmsg_flags & NLM_F_ACK) != 0;
	}
	if (acks != want) {
		printf("type %u flags %#x: %u ACKs asked in %u offers, want %u\n",
		       type, flags, acks, OFFERS, want);
		BUG(msg);
	}
}

/* Make the next message offered the oracle's probe, numbered @seq. */
static void arm(unsigned short type, __u32 seq)
{
	struct nlmsghdr nlh = { .nlmsg_len = NLMSG_HDRLEN, .nlmsg_type = type,
				.nlmsg_seq = seq };
	unsigned int i;

	for (i = 0; i < OFFERS; i++) {
		nlh.nlmsg_flags = NLM_F_REQUEST;
		rtnl_oracle_sample(type, (unsigned char *) &nlh);
		if (nlh.nlmsg_flags & NLM_F_ACK)
			return;
	}
	BUG("rtnl oracle: no offer was sampled");
}

/*
 * A message netlink_rcv_skb() does not hand to rtnetlink_rcv_msg() asks for
 * no ACK, since the kernel would ACK it with error 0 unhandled and the
 * oracle would file that under accepted.  The sample slot such a message
 * lands on is not lost: from a slot just taken, 31 requests step the counter
 * to the one before the next, a message passed over then leaves it there,
 * and the next request is the probe.
 */
static void check_unhandled(void)
{
	static const struct {
		unsigned short type;
		unsigned short flags;
		const char *what;
	} unhandled[] = {
		{ RTM_NEWLINK, 0, "a message with no flags" },
		{ RTM_GETLINK, NLM_F_ECHO, "a message with NLM_F_ECHO alone" },
		{ RTM_NEWLINK, NLM_F_DUMP | NLM_F_CREATE, "a message with dump and create bits only" },
		{ NLMSG_MIN_TYPE - 1, NLM_F_REQUEST, "a type below NLMSG_MIN_TYPE" },
		{ NLMSG_NOOP, NLM_F_REQUEST, "NLMSG_NOOP" },
	};
	struct nlmsghdr nlh = { .nlmsg_len = NLMSG_HDRLEN };
	unsigned int i, k;

	for (i = 0; i < ARRAY_SIZE(unhandled); i++) {
		expect_acks(unhandled[i].type, unhandled[i].flags, 0,
			    "rtnl oracle: a message the kernel passes over is sampled");

		arm(RTM_NEWLINK, 1);
		rtnl_oracle_drain(-1, 0);
		nlh.nlmsg_type = RTM_NEWLINK;
		for (k = 0; k < 31; k++) {
			nlh.nlmsg_flags = NLM_F_REQUEST;
			rtnl_oracle_sample(RTM_NEWLINK, (unsigned char *) &nlh);
			if (nlh.nlmsg_flags & NLM_F_ACK)
				BUG("rtnl oracle: a probe ahead of its slot");
		}
		nlh.nlmsg_type = unhandled[i].type;
		nlh.nlmsg_flags = unhandled[i].flags;
		rtnl_oracle_sample(unhandled[i].type, (unsigned char *) &nlh);
		if (nlh.nlmsg_flags != unhandled[i].flags) {
			fprintf(stderr, "%s: flags %#x became %#x\n",
				unhandled[i].what, unhandled[i].flags,
				nlh.nlmsg_flags);
			BUG("rtnl oracle: a message the kernel passes over is sampled on its slot");
		}
		nlh.nlmsg_type = RTM_NEWLINK;
		nlh.nlmsg_flags = NLM_F_REQUEST;
		rtnl_oracle_sample(RTM_NEWLINK, (unsigned char *) &nlh);
		if (!(nlh.nlmsg_flags & NLM_F_ACK))
			BUG("rtnl oracle: the slot a passed-over message landed on is lost");
		rtnl_oracle_drain(-1, 0);
	}
}

static unsigned char dgram[8192];

/* Put a message of @type whose header claims @len bytes at @off in the
 * datagram; returns where the next one goes. */
static size_t put_msg(size_t off, unsigned short type, __u32 len)
{
	struct nlmsghdr nlh = { .nlmsg_len = len, .nlmsg_type = type };

	memcpy(dgram + off, &nlh, sizeof(nlh));
	return off + NLMSG_ALIGN(len);
}

/* The NLMSG_ERROR the kernel answers request @seq with. */
static size_t put_ack(size_t off, int error, __u32 seq)
{
	struct nlmsgerr err = { .error = error, .msg = { .nlmsg_seq = seq } };

	memcpy(dgram + off + NLMSG_HDRLEN, &err, sizeof(err));
	return put_msg(off, NLMSG_ERROR, NLMSG_LENGTH(sizeof(err)));
}

static void send_dgram(int fd, size_t len)
{
	if (send(fd, dgram, len, 0) != (ssize_t) len)
		BUG("rtnl oracle: the socketpair refused a datagram");
}

#define STAT_WORDS	(sizeof(struct rtnl_ack_oracle_stats) / sizeof(unsigned long))

/* Drain @fd and hold every counter's step to @want's. */
static void expect_drain(int fd, int send_ok,
			 const struct rtnl_ack_oracle_stats *want,
			 unsigned long want_nested, const char *msg)
{
	struct rtnl_ack_oracle_stats before = shm->stats.rtnl_ack_oracle;
	unsigned long nested = shm->stats.netlink_nested_attrs_accepted;
	const unsigned long *now = (const unsigned long *) &shm->stats.rtnl_ack_oracle;
	const unsigned long *was = (const unsigned long *) &before;
	const unsigned long *w = (const unsigned long *) want;
	bool ok;
	unsigned int i;

	rtnl_oracle_drain(fd, send_ok);
	ok = shm->stats.netlink_nested_attrs_accepted - nested == want_nested;
	for (i = 0; i < STAT_WORDS; i++) {
		if (now[i] - was[i] != w[i]) {
			fprintf(stderr, "\n    rtnl_ack_oracle word %u stepped %lu, want %lu",
				i, now[i] - was[i], w[i]);
			ok = false;
		}
	}
	if (!ok)
		BUG(msg);
}

#define LINK_GROUP	((RTM_NEWLINK - RTM_BASE) / 4)
#define ROUTE_GROUP	((RTM_NEWROUTE - RTM_BASE) / 4)

/*
 * rtnl_oracle_drain() bins the ACK it finds, or why it found none.  A
 * datagram socketpair stands in for the netlink socket: it keeps each
 * send a datagram of its own and answers MSG_TRUNC with the full length.
 */
static void check_drain(void)
{
	static const struct {
		int error;
		struct rtnl_ack_oracle_stats want;
	} refusals[] = {
		{ -EINVAL, { .einval = 1 } },
		{ -ERANGE, { .erange = 1 } },
		{ -EOPNOTSUPP, { .eopnotsupp = 1 } },
		{ -EPERM, { .eperm = 1 } },
		{ -ENOENT, { .other = 1 } },
	};
	/* Past the last group the stats keep. */
	static const unsigned short ungrouped[] = {
		RTM_BASE + 4 * RTNL_ACK_ORACLE_MAX_GROUPS,
	};
	size_t len;
	unsigned int i;
	int fds[2];

	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, fds) != 0)
		BUG("rtnl oracle: socketpair failed");

	len = put_ack(0, 0, 1);
	send_dgram(fds[0], len);
	expect_drain(fds[1], 1, &(struct rtnl_ack_oracle_stats){ 0 }, 0,
		     "rtnl oracle: a drain with no probe counted something");
	if (recv(fds[1], dgram, sizeof(dgram), MSG_DONTWAIT) != (ssize_t) len)
		BUG("rtnl oracle: a drain with no probe read the socket");

	arm(RTM_NEWLINK, 2);
	expect_drain(fds[1], 0, &(struct rtnl_ack_oracle_stats){ .send_fail = 1 }, 0,
		     "rtnl oracle: a send that failed is not counted as one");
	arm(RTM_NEWLINK, 3);
	expect_drain(fds[1], 1, &(struct rtnl_ack_oracle_stats){ .no_reply_clean = 1 }, 0,
		     "rtnl oracle: an empty queue is not a clean no-reply");
	arm(RTM_NEWLINK, 4);
	expect_drain(-1, 1, &(struct rtnl_ack_oracle_stats){
			.recv_error = 1, .no_reply_clean = 1 }, 0,
		     "rtnl oracle: a recv that failed is not counted");

	arm(RTM_NEWROUTE, 5);
	send_dgram(fds[0], put_ack(0, 0, 5));
	expect_drain(fds[1], 1, &(struct rtnl_ack_oracle_stats){
			.accepted = 1, .type_accepted_per_group[ROUTE_GROUP] = 1 }, 1,
		     "rtnl oracle: an accepted request is not counted for its group");
	for (i = 0; i < ARRAY_SIZE(refusals); i++) {
		arm(RTM_NEWLINK, 6);
		send_dgram(fds[0], put_ack(0, refusals[i].error, 6));
		expect_drain(fds[1], 1, &refusals[i].want, 0,
			     "rtnl oracle: a refusal is binned under another errno");
	}
	for (i = 0; i < ARRAY_SIZE(ungrouped); i++) {
		arm(ungrouped[i], 7);
		send_dgram(fds[0], put_ack(0, 0, 7));
		expect_drain(fds[1], 1, &(struct rtnl_ack_oracle_stats){ .accepted = 1 }, 1,
			     "rtnl oracle: a type outside the RTM groups is counted in one");
	}

	/* A dump's DONE, a data message and another request's ACK, packed
	 * in one datagram ahead of the probe's. */
	len = put_msg(0, NLMSG_DONE, NLMSG_HDRLEN);
	len = put_msg(len, RTM_NEWLINK, NLMSG_HDRLEN);
	len = put_ack(len, 0, 99);
	len = put_ack(len, -EPERM, 8);
	arm(RTM_NEWLINK, 8);
	send_dgram(fds[0], len);
	expect_drain(fds[1], 1, &(struct rtnl_ack_oracle_stats){
			.stale_done = 1, .stale_other = 1, .stale_foreign_ack = 1,
			.eperm = 1 }, 0,
		     "rtnl oracle: what a datagram packs ahead of the ACK is miscounted");

	/* A datagram too short for a header, then one whose header claims
	 * more than it holds, then the ACK. */
	arm(RTM_NEWLINK, 9);
	send_dgram(fds[0], NLMSG_HDRLEN - 1);
	put_msg(0, RTM_NEWLINK, 4096);
	send_dgram(fds[0], NLMSG_HDRLEN);
	send_dgram(fds[0], put_ack(0, 0, 9));
	expect_drain(fds[1], 1, &(struct rtnl_ack_oracle_stats){
			.stale_undersized = 1, .stale_unparsed = 1, .accepted = 1,
			.type_accepted_per_group[LINK_GROUP] = 1 }, 1,
		     "rtnl oracle: a datagram it cannot parse is miscounted");

	/* A datagram past the receive buffer, the ACK first in it. */
	arm(RTM_NEWLINK, 10);
	len = put_ack(0, 0, 10);
	send_dgram(fds[0], put_msg(len, RTM_NEWLINK, 5000 - len));
	expect_drain(fds[1], 1, &(struct rtnl_ack_oracle_stats){
			.stale_truncated = 1, .accepted = 1,
			.type_accepted_per_group[LINK_GROUP] = 1 }, 1,
		     "rtnl oracle: a clipped datagram is miscounted");

	/* An ACK cut short is a framing failure, not a missing reply. */
	arm(RTM_NEWLINK, 11);
	send_dgram(fds[0], put_msg(0, NLMSG_ERROR, NLMSG_HDRLEN + 4));
	expect_drain(fds[1], 1, &(struct rtnl_ack_oracle_stats){ .bad_framing = 1 }, 0,
		     "rtnl oracle: a cut-short ACK is not a framing failure");

	/* The drain reads up to RTNL_ACK_ORACLE_DRAIN_MAX (8) datagrams: a
	 * queue that empties after seven is a clean no-reply, and after
	 * eight it gives up and leaves an ACK queued behind them. */
	arm(RTM_NEWLINK, 12);
	for (i = 0; i < 7; i++)
		send_dgram(fds[0], put_msg(0, RTM_NEWLINK, NLMSG_HDRLEN));
	expect_drain(fds[1], 1, &(struct rtnl_ack_oracle_stats){
			.stale_other = 7, .no_reply_clean = 1 }, 0,
		     "rtnl oracle: a queue that empties inside the budget is miscounted");
	arm(RTM_NEWLINK, 13);
	for (i = 0; i < 8; i++)
		send_dgram(fds[0], put_msg(0, RTM_NEWLINK, NLMSG_HDRLEN));
	len = put_ack(0, 0, 13);
	send_dgram(fds[0], len);
	expect_drain(fds[1], 1, &(struct rtnl_ack_oracle_stats){
			.stale_other = 8, .no_reply_exhausted = 1 }, 0,
		     "rtnl oracle: a drain past its budget is miscounted");
	if (recv(fds[1], dgram, sizeof(dgram), MSG_DONTWAIT) != (ssize_t) len)
		BUG("rtnl oracle: a drain read past its budget");

	close(fds[0]);
	close(fds[1]);
}

void rtnl_ack_oracle_self_check(void);
void rtnl_ack_oracle_self_check(void)
{
	unsigned long skipped = shm->stats.rtnl_ack_oracle.dump_skipped;

	expect_acks(RTM_GETLINK, NLM_F_REQUEST, 2,
		    "rtnl oracle: a GET for its doit is not sampled");
	expect_acks(RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, 0,
		    "rtnl oracle: a dump is sampled");
	expect_acks(RTM_GETROUTE, NLM_F_REQUEST | NLM_F_MATCH, 0,
		    "rtnl oracle: a GET with one dump bit is sampled");
	if (shm->stats.rtnl_ack_oracle.dump_skipped == skipped)
		BUG("rtnl oracle: a dump passed over is not counted");

	skipped = shm->stats.rtnl_ack_oracle.dump_skipped;
	expect_acks(RTM_NEWLINK, NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE, 2,
		    "rtnl oracle: a NEW with NLM_F_REPLACE is taken for a dump");
	expect_acks(RTM_DELROUTE, NLM_F_REQUEST | NLM_F_NONREC | NLM_F_BULK, 2,
		    "rtnl oracle: a DELETE with NLM_F_BULK is taken for a dump");
	expect_acks(RTM_SETLINK, NLM_F_REQUEST | NLM_F_EXCL, 2,
		    "rtnl oracle: a SET with NLM_F_EXCL is taken for a dump");
	/* Past RTM_MAX, rtnetlink_rcv_msg() answers -EOPNOTSUPP to anything. */
	expect_acks(RTM_MAX + 3, NLM_F_REQUEST | NLM_F_DUMP, 2,
		    "rtnl oracle: a type past RTM_MAX is taken for a dump");
	if (shm->stats.rtnl_ack_oracle.dump_skipped != skipped)
		BUG("rtnl oracle: a request that is not a dump is counted as one");

	/* Leave no probe for a later send to drain. */
	rtnl_oracle_drain(-1, 0);

	check_unhandled();
	check_drain();
}
