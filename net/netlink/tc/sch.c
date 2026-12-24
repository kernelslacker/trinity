/*
 * tc qdisc payloads: the TCA_KIND and TCA_OPTIONS of a qdisc add, typed to
 * the init() and change() of the kind it names.
 */
#include <sys/socket.h>
#include <stddef.h>
#include <string.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/pkt_sched.h>
#include "../msg-internal.h"
#include "../msg-rtnl-common.h"
#include "random.h"
#include "rnd.h"
#include "utils-macros.h"		/* ARRAY_SIZE */

/* __fifo_init(), pfifo's and bfifo's: a flat struct tc_fifo_qopt, whose
 * limit counts packets for the one and bytes for the other. */
static bool fifo_options(unsigned char *msg, size_t *off, size_t cap)
{
	struct tc_fifo_qopt q = {
		.limit = RAND_BOOL() ? RAND_RANGE(1U, 1024U) :
				       RAND_RANGE(1500U, 1U << 20),
	};

	return put_nlattr(msg, off, cap, TCA_OPTIONS, &q, sizeof(q));
}

/* prio_tune(): a flat struct tc_prio_qopt of 2 to TCQ_PRIO_BANDS bands,
 * each priority mapped to one of them. */
static bool prio_options(unsigned char *msg, size_t *off, size_t cap)
{
	struct tc_prio_qopt q;
	unsigned int i;

	memset(&q, 0, sizeof(q));
	q.bands = RAND_RANGE(TCQ_MIN_PRIO_BANDS, TCQ_PRIO_BANDS);
	for (i = 0; i <= TC_PRIO_MAX; i++)
		q.priomap[i] = rnd_modulo_u32(q.bands);
	return put_nlattr(msg, off, cap, TCA_OPTIONS, &q, sizeof(q));
}

/*
 * sfq_change(): a flat struct tc_sfq_qopt, or a tc_sfq_qopt_v1 half the
 * time, whose depth and headdrop it reads too.  It refuses a divisor that
 * is not a power of two up to 65536, a quantum past 1 << 20, a negative
 * perturb period and a limit of 1; 0 keeps each default.  The v1's RED
 * thresholds stay 0, which red_check_params() takes as RED off.
 */
static bool sfq_options(unsigned char *msg, size_t *off, size_t cap)
{
	struct tc_sfq_qopt_v1 q;

	memset(&q, 0, sizeof(q));
	q.v0.quantum = RAND_BOOL() ? 0 : RAND_RANGE(256U, 1U << 16);
	q.v0.perturb_period = RAND_BOOL() ? 0 : RAND_RANGE(1, 60);
	q.v0.limit = RAND_BOOL() ? 0 : RAND_RANGE(2U, 127U);
	q.v0.divisor = RAND_BOOL() ? 0 : 1U << RAND_RANGE(4U, 16U);
	q.v0.flows = RAND_BOOL() ? 0 : RAND_RANGE(1U, 128U);
	if (RAND_BOOL())
		return put_nlattr(msg, off, cap, TCA_OPTIONS, &q.v0,
				  sizeof(q.v0));
	q.depth = RAND_RANGE(2U, 127U);
	q.headdrop = RAND_BOOL();
	return put_nlattr(msg, off, cap, TCA_OPTIONS, &q, sizeof(q));
}

/*
 * tbf_change() (tbf_policy): a nest whose TCA_TBF_PARMS it cannot do
 * without.  A rate whose link layer is TC_LINKLAYER_UNAWARE wants a rate
 * table beside it, so the rates name ethernet; the burst comes from the
 * buffer, a count of 64ns ticks, or TCA_TBF_BURST half the time, and must
 * not come to 0 bytes, which the buffer's floor keeps at the lowest rate.
 * A peak rate, in a quarter of them, must be past the rate and take an MTU
 * in ticks, and the limit sizes the bfifo tbf queues into.
 */
static bool tbf_options(unsigned char *msg, size_t *off, size_t cap)
{
	unsigned char nest[NLA_ALIGN(NLA_HDRLEN + sizeof(struct tc_tbf_qopt)) +
			   NLA_ALIGN(NLA_HDRLEN + sizeof(__u32))];
	struct tc_tbf_qopt q;
	__u32 burst = RAND_RANGE(1500U, 1U << 20);
	size_t nlen = 0;

	memset(&q, 0, sizeof(q));
	q.rate.linklayer = TC_LINKLAYER_ETHERNET;
	q.rate.rate = RAND_RANGE(1000U, 125000000U);
	q.buffer = RAND_RANGE(1U << 16, 1U << 24);
	q.limit = RAND_RANGE(1U, 1U << 20);
	if (ONE_IN(4)) {
		q.peakrate.linklayer = TC_LINKLAYER_ETHERNET;
		q.peakrate.rate = q.rate.rate + RAND_RANGE(1U, q.rate.rate);
		q.mtu = RAND_RANGE(1U << 16, 1U << 20);
	}
	put_nlattr(nest, &nlen, sizeof(nest), TCA_TBF_PARMS, &q, sizeof(q));
	if (RAND_BOOL())
		put_nlattr(nest, &nlen, sizeof(nest), TCA_TBF_BURST, &burst,
			   sizeof(burst));
	return put_nlattr(msg, off, cap, TCA_OPTIONS | NLA_F_NESTED, nest,
			  nlen);
}

/*
 * htb_init() (htb_policy): a nest whose TCA_HTB_INIT it cannot do without,
 * a struct tc_htb_glob of TC_HTB_PROTOVER, and TCA_HTB_DIRECT_QLEN half the
 * time.  The default class is a minor of the qdisc's major, 0 for none.
 */
static bool htb_options(unsigned char *msg, size_t *off, size_t cap)
{
	unsigned char nest[NLA_ALIGN(NLA_HDRLEN + sizeof(struct tc_htb_glob)) +
			   NLA_ALIGN(NLA_HDRLEN + sizeof(__u32))];
	struct tc_htb_glob g;
	__u32 qlen = RAND_RANGE(1U, 1000U);
	size_t nlen = 0;

	memset(&g, 0, sizeof(g));
	g.version = TC_HTB_PROTOVER;
	g.rate2quantum = RAND_RANGE(1U, 20U);
	g.defcls = rnd_modulo_u32(5);
	put_nlattr(nest, &nlen, sizeof(nest), TCA_HTB_INIT, &g, sizeof(g));
	if (RAND_BOOL())
		put_nlattr(nest, &nlen, sizeof(nest), TCA_HTB_DIRECT_QLEN,
			   &qlen, sizeof(qlen));
	return put_nlattr(msg, off, cap, TCA_OPTIONS | NLA_F_NESTED, nest,
			  nlen);
}

/*
 * ingress_init() and clsact_init() refuse a parent but TC_H_INGRESS (which
 * TC_H_CLSACT is) and read no options; a shared block comes from
 * TCA_INGRESS_BLOCK and, for clsact alone, TCA_EGRESS_BLOCK, each half the
 * time, of the 1 to 63 a filter names, since qdisc_block_indexes_set()
 * answers a block for a direction the kind lacks -EOPNOTSUPP.
 */
static bool ingress_blocks(unsigned char *msg, size_t *off, size_t cap,
			   bool egress)
{
	__u32 ingress = 1 + rnd_modulo_u32(63), out = 1 + rnd_modulo_u32(63);

	if (RAND_BOOL() &&
	    !put_nlattr(msg, off, cap, TCA_INGRESS_BLOCK, &ingress,
			sizeof(ingress)))
		return false;
	if (egress && RAND_BOOL() &&
	    !put_nlattr(msg, off, cap, TCA_EGRESS_BLOCK, &out, sizeof(out)))
		return false;
	return true;
}

/*
 * Every qdisc parses its own TCA_OPTIONS, a nest of its own namespace or a
 * flat struct, which the attribute draws, of outer TCA_* types, never give
 * it, so seven qdisc adds in eight go out as one of these kinds, drawn
 * evenly: its TCA_KIND, then the options its init() parses.  A kind with
 * no options is ingress or clsact, whose parent is TC_H_INGRESS; any other
 * kind under that parent, or a clsact minor, which share its major, goes
 * under TC_H_ROOT instead, as qdisc_create() refuses the one and
 * tc_modify_qdisc() the other.  Returns the new length of the message,
 * whose first len bytes hold its header in a buffer of cap bytes; len
 * leaves it to the random draws.
 */
size_t append_qdisc_shape(struct nlmsghdr *nlh, size_t len, size_t cap)
{
	static const struct {
		const char *kind;
		bool (*options)(unsigned char *msg, size_t *off, size_t cap);
	} qdiscs[] = {
		{ "pfifo", fifo_options },
		{ "bfifo", fifo_options },
		{ "prio", prio_options },
		{ "sfq", sfq_options },
		{ "tbf", tbf_options },
		{ "htb", htb_options },
		{ "ingress", NULL },
		{ "clsact", NULL },
	};
	unsigned char *msg = (unsigned char *) nlh;
	size_t off = NLMSG_ALIGN(len);
	struct tcmsg tcm;
	unsigned int i;
	bool ok;

	if (len < NLMSG_LENGTH(sizeof(tcm)) || ONE_IN(8))
		return len;
	i = rnd_modulo_u32(ARRAY_SIZE(qdiscs));
	if (!put_nlattr(msg, &off, cap, TCA_KIND, qdiscs[i].kind,
			strlen(qdiscs[i].kind) + 1))
		return len;

	memcpy(&tcm, NLMSG_DATA(nlh), sizeof(tcm));
	if (qdiscs[i].options == NULL) {
		tcm.tcm_parent = TC_H_INGRESS;
		ok = ingress_blocks(msg, &off, cap,
				    !strcmp(qdiscs[i].kind, "clsact"));
	} else {
		if (TC_H_MAJ(tcm.tcm_parent) == TC_H_MAJ(TC_H_INGRESS))
			tcm.tcm_parent = TC_H_ROOT;
		ok = qdiscs[i].options(msg, &off, cap);
	}
	if (!ok)
		return len;
	memcpy(NLMSG_DATA(nlh), &tcm, sizeof(tcm));
	return off;
}
