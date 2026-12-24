#pragma once

#include <stdbool.h>
#include <stddef.h>

struct socket_triplet;

/*
 * Per-attribute kind metadata used by the netlink message generator's
 * spec-driven attribute path.  Lives in its own header so per-genetlink
 * family grammar tables (net/netlink/genl/<family>.c) can populate
 * nla_attr_spec arrays without depending on net/netlink/msg.c
 * internals.  The fields mirror what the kernel-side nla_policy struct
 * cares about so the generator can size each attribute the way the
 * family's nla_validate gate expects.
 */
enum nla_kind {
	NLA_KIND_U8,
	NLA_KIND_U16,
	NLA_KIND_U32,
	NLA_KIND_U64,
	NLA_KIND_BINARY,
	NLA_KIND_STRING,
	/* A nest whose parser takes a few children at most has that cap in
	 * max_len, and one draw in eight goes one or two past it; a capped
	 * nest's marked children are not put first. */
	NLA_KIND_NESTED,
	NLA_KIND_FLAG,
	/* Binary blob whose length the kernel constrains to exactly one
	 * of two values (typically AES-128 vs AES-256 key bytes).  Picks
	 * uniformly between min_len and max_len per emission rather than
	 * sweeping the [min_len, max_len] range NLA_KIND_BINARY uses: any
	 * intermediate length is a guaranteed kernel reject, so spending
	 * fuzz budget there is wasted work that only flips -EINVAL on
	 * the validate side. */
	NLA_KIND_BINARY_FIXED2,
	/* Sized the same way as NLA_KIND_STRING, but filled by the
	 * cpu-list / bitmap-list generator (rand/text-payloads.c) so the
	 * kernel-side cpulist_parse() / bitmap_parselist() path actually
	 * sees plausibly-shaped input.  Use for attrs the kernel feeds
	 * to those parsers — e.g. taskstats REGISTER_CPUMASK. */
	NLA_KIND_STRING_CPULIST,
	/* A scalar the kernel bounds, in network byte order, which is how the
	 * netfilter NLA_BE16 / NLA_BE32 policies read it.  max_len holds the
	 * bound rather than a length.  The _MASK kinds mirror NLA_POLICY_MASK
	 * and fill a random subset of the max_len bits; NLA_KIND_BE32_RANGE
	 * fills a number in [min_len, max_len], both ends inclusive, which with
	 * a min_len of 0 is an NLA_POLICY_MAX, and which a handler may put on
	 * a word whose policy is a plain NLA_U32.  One draw in eight is random
	 * bytes, so the reject arm still sees traffic. */
	NLA_KIND_BE16_MASK,
	NLA_KIND_BE32_MASK,
	NLA_KIND_BE32_RANGE,
	/* The same for a u64 the kernel reads in network byte order, as
	 * nf_tables reads a handle with nla_get_be64(): fills a number in
	 * [min_len, max_len], both ends inclusive, stored big-endian in
	 * eight bytes.  The bound is a 32-bit number, since a handle drawn
	 * at random matches none and the kernel numbers objects itself
	 * from 1, so only small handles name one.  One draw in eight is
	 * random bytes. */
	NLA_KIND_BE64_RANGE,
	/* The same for a u32 the genl policies read in host byte order.
	 * NLA_KIND_U32_MASK mirrors NLA_POLICY_MASK(NLA_U32, max_len);
	 * NLA_KIND_U32_RANGE mirrors NLA_POLICY_RANGE(NLA_U32, min_len,
	 * max_len) and fills a number in [min_len, max_len], both ends
	 * inclusive, so NLA_POLICY_MAX is a min_len of 0 and NLA_POLICY_MIN
	 * a max_len of UINT32_MAX.  One draw in eight is random bytes. */
	NLA_KIND_U32_MASK,
	NLA_KIND_U32_RANGE,
	/* NLA_KIND_U32_RANGE for a u16, which is two bytes in host order:
	 * a number in [min_len, max_len], both ends inclusive, so a min_len
	 * and a max_len that are one number pin it.  One draw in eight is
	 * random bytes. */
	NLA_KIND_U16_RANGE,
	/* The same for a u8, which is one byte: NLA_KIND_U8_RANGE mirrors
	 * NLA_POLICY_RANGE(NLA_U8, min_len, max_len), so NLA_POLICY_MAX
	 * is a min_len of 0 and NLA_POLICY_MIN a max_len of UINT8_MAX.
	 * One draw in eight is random bytes. */
	NLA_KIND_U8_RANGE,
	/* The same for an NLA_UINT, which the kernel reads as 4 or 8 bytes
	 * in host order: NLA_KIND_UINT_RANGE mirrors NLA_POLICY_RANGE or
	 * NLA_POLICY_FULL_RANGE(NLA_UINT, min_len, max_len), with the
	 * bound a u32's, and NLA_KIND_UINT_MASK mirrors
	 * NLA_POLICY_MASK(NLA_UINT, max_len), filling a random subset of
	 * its bits at either width.  One draw in eight is random bytes. */
	NLA_KIND_UINT_RANGE,
	NLA_KIND_UINT_MASK,
	/* A scalar the handler, not the policy, narrows to a few values,
	 * which the spec lists in oneof.  Stored as the policy's width reads
	 * it: a byte, big-endian, or a host-order u16 or u32.  One draw in
	 * eight is random bytes, so the handler's reject arm still sees
	 * traffic. */
	NLA_KIND_U8_ONEOF,
	NLA_KIND_BE16_ONEOF,
	NLA_KIND_BE32_ONEOF,
	NLA_KIND_U16_ONEOF,
	NLA_KIND_U32_ONEOF,
	/* A NUL-terminated string that is the spec's word, so that attributes
	 * which name one another (an nftables table and what is in it) agree.
	 * One draw in eight is random lowercase letters of the word's length,
	 * for the lookups that miss. */
	NLA_KIND_STRING_WORD,
	/* A NUL-terminated string that is one of the spec's words, for an
	 * attribute the handler looks up in a registry of names, such as the
	 * chain types or the xt extensions: a name that is not in it can cost
	 * the kernel a request_module().  One draw in eight is random
	 * lowercase letters as long as one of the words, for the lookups that
	 * miss. */
	NLA_KIND_STRING_ONEOF,
	/* A struct sockaddr_in or sockaddr_in6, at its family's length, for
	 * an attribute the kernel reads as a socket address: on the loopback
	 * address, which every netns has, seven times in eight, with a port
	 * above the privileged ones.  One draw in eight is random bytes, as
	 * is a payload a full buffer cut short. */
	NLA_KIND_SOCKADDR,
	/* An in6_addr the kernel binds or connects a socket to: :: or ::1,
	 * as the IPv4 any and loopback addresses are, seven times in eight.
	 * One draw in eight is as long as an NLA_KIND_BINARY's, min_len to
	 * max_len, and random bytes unless it is an address's 16, so a
	 * policy that caps the length without flooring it sees short ones. */
	NLA_KIND_IN6_LOCAL,
	/* A nest the kernel validates as NLA_POLICY_NESTED_ARRAY: its
	 * children are elements, each an NLA_F_NESTED attribute holding an
	 * attribute stream of its own, drawn from the spec's nest table.
	 * The elements' own types are not checked; they are numbered from
	 * 0.  A handler that counts the elements against a cap has it in
	 * max_len, and one draw in eight goes one or two past it. */
	NLA_KIND_NESTED_ARRAY,
	/* A u32 naming a socket, for an attribute the kernel hands to
	 * sockfd_lookup() and then checks the socket of: the fd of a pooled
	 * socket of one of the spec's socks (get_rand_socket_fd_of_triplet()),
	 * the child's own before the parent's, seven draws in eight.  The
	 * eighth, and a draw no pool holds such a socket for, is random
	 * bytes. */
	NLA_KIND_SOCKET_FD,
	/* A payload the spec's build callback writes, as long as it chooses
	 * and at most the room it is given, for an attribute the kernel reads
	 * as a struct or an array of structs whose length and fields have to
	 * agree.  One draw in eight is random bytes as long as a BINARY's,
	 * min_len to max_len, for the parser's reject arms.  An attribute with
	 * no room for what the callback builds is left out. */
	NLA_KIND_BUILT,
	/* A u32 naming a dmabuf, for an attribute the kernel hands to
	 * dma_buf_get(): the fd of a pooled dmabuf (get_rand_dmabuf_fd()),
	 * seven draws in eight.  The eighth, and a draw from an empty pool,
	 * is random bytes. */
	NLA_KIND_DMABUF_FD,
};

struct nla_attr_spec {
	unsigned short type;
	unsigned short kind;
	unsigned int max_len;	/* upper bound on payload; 0 for fixed kinds;
				 * the mask or maximum for the bounded
				 * scalar kinds, which a mask or maximum may
				 * fill all 32 bits of; the most elements of
				 * an NLA_KIND_NESTED_ARRAY or children of an
				 * NLA_KIND_NESTED, 0 for 1-3 */
	unsigned int min_len;	/* lower bound; for NLA_KIND_BINARY_FIXED2 the
				 * payload is exactly one of {min_len,
				 * max_len}; for NLA_KIND_U32_RANGE,
				 * NLA_KIND_BE32_RANGE, NLA_KIND_BE64_RANGE,
				 * NLA_KIND_U16_RANGE,
				 * NLA_KIND_U8_RANGE and NLA_KIND_UINT_RANGE
				 * the smallest number.  Zero on other
				 * kinds. */

	/* NLA_KIND_NESTED, NLA_KIND_NESTED_ARRAY: the table the nest's
	 * children are drawn from, n_nest long, typed as the nest's own
	 * kernel policy types them.  NULL draws them from the table the
	 * nest is in, whose ids belong to the outer policy.  A child that
	 * does not fit a nest with a table is dropped, where the last child
	 * of one without is cut short to fill the window. */
	const struct nla_attr_spec *nest;
	unsigned int n_nest;

	/* The *_ONEOF kinds: the n_oneof values the attribute is drawn
	 * from, in host order. */
	const unsigned int *oneof;
	unsigned int n_oneof;

	/* NLA_KIND_STRING_WORD: the string the attribute carries.
	 * NLA_KIND_STRING_ONEOF: the n_words strings it is drawn from. */
	const char *word;
	const char *const *words;
	unsigned int n_words;

	/* NLA_KIND_SOCKET_FD: the n_socks shapes of socket the handler takes,
	 * each a family, a type and the protocol the kernel gives it. */
	const struct socket_triplet *socks;
	unsigned int n_socks;

	/* NLA_KIND_BUILT: writes the payload into p, avail bytes at most, and
	 * returns its length, or 0 when it does not fit. */
	size_t (*build)(unsigned char *p, size_t avail,
			const struct nla_attr_spec *spec);

	/* Set when the attribute's handler returns early, or skips the nest
	 * that holds it, unless it is there: a GENL_REQ_ATTR_CHECK() or an
	 * "if (!attrs[X]) return -EINVAL".  The emitter puts such an
	 * attribute in each request, and in each element of a nest with a
	 * table of its own, but one time in eight, so the handler's
	 * missing-attribute arm still sees traffic.  Only a table of several
	 * attributes needs it: the random draws leave a given one out of
	 * most requests there, where a table of one is drawn from every
	 * time. */
	bool required;

	/* Set when the handler refuses the attribute given twice, as dpll's
	 * id lookups and openvswitch's flow key parser do: the emitter puts
	 * it in a request, or in a nest with a table of its own, once at
	 * most.  One marked required as well is left out one time in eight,
	 * since the random draws do not bring it back.  It is read in a
	 * table of 64 attributes at most. */
	bool once;
};
