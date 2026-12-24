/*
 * Per-protocol body-struct builders (genl, nfnl, xfrm, audit, sock_diag):
 * size and fill the fixed header each NETLINK_* family expects after the
 * nlmsghdr, so the message passes the family's length and family-byte
 * checks and reaches its attribute parser.
 */
#include <sys/socket.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <linux/netlink.h>
#include <linux/genetlink.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/xfrm.h>
#include <linux/audit.h>
#include <linux/sock_diag.h>
#include <linux/inet_diag.h>
#include <linux/unix_diag.h>
#include <linux/netlink_diag.h>
#include <linux/packet_diag.h>
#include <linux/vm_sockets_diag.h>
#include <linux/tipc_sockets_diag.h>
#include <linux/xdp_diag.h>
#include <linux/smc_diag.h>
#include "kernel/socket.h"
#include "kernel/xfrm.h"
#include "msg-internal.h"
#include "netlink-genl-families.h"
#include "netlink-nfnl-subsystems.h"
#include "random.h"
#include "rnd.h"
#include "utils.h"

/*
 * Generate body for NETLINK_GENERIC messages.
 * All genl messages have a genlmsghdr (4 bytes) immediately after nlmsghdr.
 * Some families (openvswitch's six, for example) declare a non-zero
 * family->hdrsize that the kernel skips past before walking attributes —
 * for those we append fam->hdrsize random bytes after the genlmsghdr so
 * the per-cmd attribute parser sees TLVs at the offset it expects.
 * The controller (GENL_ID_CTRL) has handlers for CTRL_CMD_GETFAMILY and
 * CTRL_CMD_GETPOLICY alone, so one cmd in eight is any CTRL_CMD_* and the
 * rest are one of those two.  Its ops are fixed (genl_ctrl_ops[] in
 * net/netlink/genetlink.c), so GETPOLICY, which has a dumpit only, is
 * given its caps here; GETFAMILY has both handlers.
 * For other families, we use random cmd values since we don't know
 * which families are loaded at runtime.
 * *cmd_caps gets the GENL_CMD_CAP_DO / GENL_CMD_CAP_DUMP bits the
 * controller reported for the picked cmd, 0 when they are not known, so
 * the caller can send the request kind that has a handler.
 * Only a chaos message may carry a nonzero reserved word.
 */
size_t gen_genl_body(unsigned char *body, unsigned short nlmsg_type,
		     size_t buflen, bool chaos, unsigned char *cmd_caps)
{
	const struct genl_family_grammar *fam = NULL;
	struct genlmsghdr genl;
	size_t len;

	*cmd_caps = 0;
	if (sizeof(genl) > buflen)
		return 0;

	if (nlmsg_type == GENL_ID_CTRL) {
		if (ONE_IN(8))
			genl.cmd = RAND_RANGE(CTRL_CMD_UNSPEC, CTRL_CMD_MAX);
		else
			genl.cmd = RAND_BOOL() ? CTRL_CMD_GETFAMILY : CTRL_CMD_GETPOLICY;
		if (genl.cmd == CTRL_CMD_GETPOLICY)
			*cmd_caps = GENL_CMD_CAP_DUMP;
		genl.version = RAND_BOOL() ? 1 : rnd_modulo_u32(4);
	} else if ((fam = genl_lookup_by_id(nlmsg_type)) != NULL) {
		/* Resolved family: pick a known cmd from its grammar so the
		 * family's command dispatcher accepts it.  Use the family's
		 * preferred version when set so the version gate also
		 * passes; the kernel-side check is usually >= so a small
		 * version is fine. */
		genl.cmd = genl_pick_cmd(fam);
		genl.version = fam->default_version ? fam->default_version : 1;
		*cmd_caps = fam->cmd_caps[genl.cmd];
		genl_family_bump_calls(fam);
	} else {
		/* Unknown family: random command, biased toward low values */
		if (RAND_BOOL())
			genl.cmd = rnd_modulo_u32(16);
		else
			genl.cmd = rnd_modulo_u32(256);
		genl.version = RAND_BOOL() ? 1 : rnd_modulo_u32(4);
	}
	/* reserved: a chaos message fuzzes it sometimes to test validation;
	 * the genl core refuses a nonzero one before it looks at the op, for
	 * every cmd at or past the family's resv_start_op, so the rest keep
	 * it 0. */
	genl.reserved = (chaos && ONE_IN(4)) ? rand16() : 0;

	memcpy(body, &genl, sizeof(genl));
	len = sizeof(genl);

	if (fam && fam->hdrsize) {
		if (len + fam->hdrsize > buflen)
			return len;
		generate_rand_bytes(body + len, fam->hdrsize);
		return len + fam->hdrsize;
	}
	return len;
}

/*
 * Generate body for NETLINK_NETFILTER messages.
 * nfnetlink messages have a nfgenmsg (4 bytes) after nlmsghdr.
 * The nlmsg_type encodes subsystem << 8 | message.  A family of 0 or more,
 * the one a batch sends all its commands in or one of a lone message's
 * subsystem's, is kept seven times in eight; the rest draw their own.  After building the body, bump the per-subsys
 * dispatch counter so the live subsystem mix is visible in the periodic
 * stats dump and end-of-run summary; bump degrades to a no-op when
 * nlmsg_type's high byte doesn't match any registered subsys.
 */
size_t gen_nfnl_body(unsigned char *body, unsigned short nlmsg_type,
		     size_t buflen, int family)
{
	struct nfgenmsg nfg;
	static const unsigned char nf_families[] = {
		AF_INET, AF_INET6, AF_BRIDGE, AF_UNSPEC,
	};

	if (sizeof(nfg) > buflen)
		return 0;

	if (family >= 0 && !ONE_IN(8))
		nfg.nfgen_family = family;
	else if (ONE_IN(8))
		nfg.nfgen_family = rnd_modulo_u32(256);
	else
		nfg.nfgen_family = RAND_ARRAY(nf_families);
	nfg.version = RAND_BOOL() ? NFNETLINK_V0 : rnd_modulo_u32(4);
	nfg.res_id = ONE_IN(4) ? rand16() : 0;

	memcpy(body, &nfg, sizeof(nfg));
	nfnl_subsys_bump_calls(nfnl_lookup_by_subsys(nlmsg_type >> 8));
	return sizeof(nfg);
}

static void xfrm_pin_family(unsigned char *body, size_t body_len,
			    unsigned short nlmsg_type)
{
	unsigned char family = RAND_BOOL() ? AF_INET : AF_INET6;
	unsigned int i;

	for (i = 0; i < xfrm_family_offsets_n; i++) {
		if (xfrm_family_offsets[i].msg_type != nlmsg_type)
			continue;
		if (xfrm_family_offsets[i].family_offset + 1 < body_len) {
			body[xfrm_family_offsets[i].family_offset] = family;
			body[xfrm_family_offsets[i].family_offset + 1] = 0;
		}
		if (xfrm_family_offsets[i].sel_family_offset != ~0u &&
		    xfrm_family_offsets[i].sel_family_offset + 1 < body_len) {
			body[xfrm_family_offsets[i].sel_family_offset] = family;
			body[xfrm_family_offsets[i].sel_family_offset + 1] = 0;
		}
		return;
	}
}

/*
 * Generate body for NETLINK_XFRM messages.
 * Body struct varies by message type. The big structs (xfrm_usersa_info
 * at 224 bytes, xfrm_userpolicy_info at 168 bytes) are filled with
 * random data of the correct size. Getting the size right is what
 * matters — it gets us past the initial copy_from_user length check
 * into the deeper validation code where the interesting bugs live.
 * The length returned takes the body to four-byte alignment, where
 * nlmsg_parse_deprecated() starts on the attributes: an
 * xfrm_usersa_flush is one byte and an xfrm_userpolicy_default three.
 * Half the GETSAs are dumps, which xfrm_dump_sa() parses from straight
 * after the nlmsghdr, so they carry no body and *caps asks the flags for
 * the dump bits; the other half ask for none, for the single-SA lookup.
 */
size_t gen_xfrm_body(unsigned char *body, unsigned short nlmsg_type,
		     size_t buflen, unsigned char *caps)
{
	size_t body_len, padded;

	*caps = 0;
	if (nlmsg_type == XFRM_MSG_GETSA) {
		*caps = RAND_BOOL() ? GENL_CMD_CAP_DUMP : GENL_CMD_CAP_DO;
		if (*caps == GENL_CMD_CAP_DUMP)
			return 0;
	}

	switch (nlmsg_type) {
	case XFRM_MSG_NEWSA:
	case XFRM_MSG_UPDSA:
		body_len = sizeof(struct xfrm_usersa_info);
		break;
	case XFRM_MSG_DELSA:
	case XFRM_MSG_GETSA:
		body_len = sizeof(struct xfrm_usersa_id);
		break;
	case XFRM_MSG_NEWPOLICY:
	case XFRM_MSG_UPDPOLICY:
		body_len = sizeof(struct xfrm_userpolicy_info);
		break;
	case XFRM_MSG_DELPOLICY:
	case XFRM_MSG_GETPOLICY:
		body_len = sizeof(struct xfrm_userpolicy_id);
		break;
	case XFRM_MSG_ALLOCSPI:
		body_len = sizeof(struct xfrm_userspi_info);
		break;
	case XFRM_MSG_ACQUIRE:
		body_len = sizeof(struct xfrm_user_acquire);
		break;
	case XFRM_MSG_EXPIRE:
		body_len = sizeof(struct xfrm_user_expire);
		break;
	case XFRM_MSG_POLEXPIRE:
		body_len = sizeof(struct xfrm_user_polexpire);
		break;
	case XFRM_MSG_FLUSHSA:
		body_len = sizeof(struct xfrm_usersa_flush);
		break;
	case XFRM_MSG_FLUSHPOLICY:
		body_len = 0; /* no body */
		break;
	case XFRM_MSG_NEWAE:
	case XFRM_MSG_GETAE:
		body_len = sizeof(struct xfrm_aevent_id);
		break;
	case XFRM_MSG_MIGRATE:
		/* xfrm_do_migrate() reads the policy it moves; the
		 * xfrm_user_migrate entries are XFRMA_MIGRATE attributes. */
		body_len = sizeof(struct xfrm_userpolicy_id);
		break;
	case XFRM_MSG_MIGRATE_STATE:
		body_len = sizeof(struct trinity_xfrm_user_migrate_state);
		break;
	case XFRM_MSG_GETSADINFO:
	case XFRM_MSG_GETSPDINFO:
	case XFRM_MSG_NEWSADINFO:
	case XFRM_MSG_NEWSPDINFO:
		body_len = sizeof(__u32);
		break;
	case XFRM_MSG_SETDEFAULT:
	case XFRM_MSG_GETDEFAULT:
		body_len = sizeof(struct xfrm_userpolicy_default);
		break;
	case XFRM_MSG_MAPPING:
		body_len = sizeof(struct xfrm_user_mapping);
		break;
	case XFRM_MSG_REPORT:
		body_len = sizeof(struct xfrm_user_report);
		break;
	default:
		/* Unknown xfrm type: random body */
		body_len = RAND_RANGE(4, 32);
		break;
	}

	padded = NLMSG_ALIGN(body_len);
	if (padded > buflen)
		return 0;
	if (body_len > 0) {
		generate_rand_bytes(body, body_len);
		xfrm_pin_family(body, body_len, nlmsg_type);
	}
	/* xfrm_do_migrate_state() refuses an SPI of 0, a nonzero reserved
	 * word and an unknown flag before it looks the SA up by the id's
	 * family, so seven headers in eight keep to those, with the new
	 * family and the new selector's the id's. */
	if (nlmsg_type == XFRM_MSG_MIGRATE_STATE && !ONE_IN(8)) {
		struct trinity_xfrm_user_migrate_state um;

		memcpy(&um, body, sizeof(um));
		if (um.id.spi == 0)
			um.id.spi = 1;
		um.reserved = 0;
		um.flags &= TRINITY_XFRM_MIGRATE_STATE_FLAGS;
		um.id.family = RAND_BOOL() ? AF_INET : AF_INET6;
		um.new_family = um.id.family;
		um.new_sel.family = um.id.family;
		memcpy(body, &um, sizeof(um));
	}
	memset(body + body_len, 0, padded - body_len);
	return padded;
}

/*
 * Generate body for NETLINK_AUDIT messages.
 * Audit is special: it doesn't use nlattr TLVs. Message payloads are
 * either binary structs (audit_status, audit_rule_data) or raw text.
 * The caller should skip nlattr generation for audit messages.
 */
size_t gen_audit_body(unsigned char *body, unsigned short nlmsg_type,
		      size_t buflen)
{
	size_t body_len;

	switch (nlmsg_type) {
	case AUDIT_GET:
		/* GET takes no body (kernel ignores payload) */
		return 0;
	case AUDIT_SET:
		body_len = sizeof(struct audit_status);
		break;
	case AUDIT_ADD_RULE:
	case AUDIT_DEL_RULE:
	case AUDIT_LIST_RULES: {
		/*
		 * audit_rule_data is 1040 bytes base + variable buf[].
		 * Generate the fixed part with fuzzed fields and a small
		 * random buffer extension.
		 */
		size_t extra = rnd_modulo_u32(64);
		body_len = sizeof(struct audit_rule_data) + extra;
		if (body_len > buflen)
			body_len = buflen;
		generate_rand_bytes(body, body_len);
		return body_len;
	}
	case AUDIT_USER:
	case AUDIT_LOGIN:
		/* Raw text payload */
		body_len = RAND_RANGE(4, 128);
		if (body_len > buflen)
			body_len = buflen;
		generate_rand_bytes(body, body_len);
		return body_len;
	case AUDIT_TTY_GET:
	case AUDIT_TTY_SET:
	case AUDIT_GET_FEATURE:
	case AUDIT_SET_FEATURE:
		body_len = sizeof(struct audit_status);
		break;
	case AUDIT_SIGNAL_INFO:
		return 0; /* no body for get requests */
	case AUDIT_TRIM:
		return 0; /* no body */
	case AUDIT_MAKE_EQUIV:
		/* Two paths separated by NUL */
		body_len = RAND_RANGE(4, 64);
		if (body_len > buflen)
			body_len = buflen;
		generate_rand_bytes(body, body_len);
		return body_len;
	default:
		body_len = RAND_RANGE(4, 64);
		if (body_len > buflen)
			body_len = buflen;
		generate_rand_bytes(body, body_len);
		return body_len;
	}

	if (body_len > buflen)
		body_len = buflen;
	generate_rand_bytes(body, body_len);
	return body_len;
}

/*
 * An inet_diag_req_v2 for a protocol inet_diag has a handler for: the
 * request inet_diag_handler_cmd() wants whole.  MPTCP's 262 does not fit the
 * header's byte, so one request in five names it in an
 * INET_DIAG_REQ_PROTOCOL straight after the header, which
 * inet_diag_get_protocol() takes over the byte.  A dump keeps only the
 * sockets whose state and ports the request matches, so seven in eight ask
 * for every state with both ports 0; the rest of the id stays random for the
 * single-socket lookups.  raw_diag reads the pad byte as the protocol of the
 * raw socket it looks up, which is random; the others leave it 0.  Only TCP,
 * UDP and RAW have a destroy, which inet_diag_cmd_exact() calls for
 * SOCK_DESTROY and answers -EOPNOTSUPP without, so a destroy names one of
 * the three.  Returns the length written, or 0 when it does not fit.
 */
static size_t gen_inet_diag_req(unsigned char *body, size_t buflen,
				bool destroy)
{
	static const unsigned char protocols[] = {
		IPPROTO_TCP, IPPROTO_UDP, IPPROTO_RAW, IPPROTO_SCTP,
	};
	struct inet_diag_req_v2 req;
	bool mptcp = !destroy && ONE_IN(5);
	size_t len = sizeof(req);

	if (mptcp)
		len += NLA_HDRLEN + sizeof(uint32_t);
	if (len > buflen)
		return 0;

	generate_rand_bytes((unsigned char *) &req, sizeof(req));
	req.sdiag_family = RAND_BOOL() ? AF_INET : AF_INET6;
	if (mptcp)
		req.sdiag_protocol = IPPROTO_TCP;
	else
		req.sdiag_protocol = protocols[rnd_modulo_u32(destroy ? 3 :
						ARRAY_SIZE(protocols))];
	if (req.sdiag_protocol != IPPROTO_RAW)
		req.pad = 0;
	if (!ONE_IN(8)) {
		req.idiag_states = ~0U;
		req.id.idiag_sport = 0;
		req.id.idiag_dport = 0;
	}
	memcpy(body, &req, sizeof(req));

	if (mptcp) {
		struct nlattr nla = {
			.nla_len = NLA_HDRLEN + sizeof(uint32_t),
			.nla_type = INET_DIAG_REQ_PROTOCOL,
		};
		uint32_t protocol = IPPROTO_MPTCP;

		memcpy(body + sizeof(req), &nla, sizeof(nla));
		memcpy(body + sizeof(req) + NLA_HDRLEN, &protocol,
		       sizeof(protocol));
	}
	return len;
}

/*
 * A SOCK_DIAG_BY_FAMILY request.  __sock_diag_cmd() hands it to the handler
 * its sdiag_family names, after a request_module() for one not loaded, and
 * answers -ENOENT for a family with none; each handler_dump() then wants its
 * own struct whole.  So fifteen requests in sixteen name a family with a
 * handler, inet half of them as the richest parse, and carry its request.
 * inet and unix look one socket up when a request has neither dump bit;
 * netlink, packet, vsock, tipc and xdp answer such a request -EOPNOTSUPP and
 * smc does nothing, so *caps asks the flags for the dump bits there.  The
 * sixteenth is a bare sock_diag_req with a random family and protocol, for
 * the -ENOENT arm and the handlers' length checks.
 */
static size_t gen_sockdiag_by_family(unsigned char *body, size_t buflen,
				     unsigned char *caps)
{
	static const unsigned char families[] = {
		AF_UNIX, AF_NETLINK, AF_PACKET, AF_VSOCK, AF_TIPC, AF_XDP,
		AF_SMC,
	};
	unsigned char family;
	size_t len;

	if (ONE_IN(16)) {
		struct sock_diag_req req = {
			.sdiag_family = RAND_BYTE(),
			.sdiag_protocol = RAND_BYTE(),
		};

		if (sizeof(req) > buflen)
			return 0;
		memcpy(body, &req, sizeof(req));
		return sizeof(req);
	}
	if (RAND_BOOL())
		return gen_inet_diag_req(body, buflen, false);

	family = RAND_ARRAY(families);
	switch (family) {
	case AF_UNIX:	len = sizeof(struct unix_diag_req); break;
	case AF_NETLINK: len = sizeof(struct netlink_diag_req); break;
	case AF_PACKET:	len = sizeof(struct packet_diag_req); break;
	case AF_VSOCK:	len = sizeof(struct vsock_diag_req); break;
	case AF_TIPC:	len = sizeof(struct tipc_sock_diag_req); break;
	case AF_XDP:	len = sizeof(struct xdp_diag_req); break;
	default:	len = sizeof(struct smc_diag_req); break;
	}
	if (len > buflen)
		return 0;

	/* Every one of these opens with the family byte; the shows, inodes
	 * and cookies after it stay random. */
	generate_rand_bytes(body, len);
	body[0] = family;
	if (family != AF_UNIX)
		*caps = GENL_CMD_CAP_DUMP;

	switch (family) {
	case AF_UNIX: {
		struct unix_diag_req *req = (struct unix_diag_req *) body;

		if (!ONE_IN(8))
			req->udiag_states = ~0U;
		break;
	}
	case AF_NETLINK: {
		/* netlink_diag_dump() walks one protocol's table, or every
		 * table for NDIAG_PROTO_ALL, and finds none past MAX_LINKS. */
		struct netlink_diag_req *req = (struct netlink_diag_req *) body;

		req->sdiag_protocol = RAND_BOOL() ? NDIAG_PROTO_ALL :
						    rnd_modulo_u32(MAX_LINKS);
		break;
	}
	case AF_PACKET: {
		/* packet_diag_handler_dump() refuses any protocol but 0. */
		struct packet_diag_req *req = (struct packet_diag_req *) body;

		req->sdiag_protocol = 0;
		break;
	}
	case AF_VSOCK: {
		struct vsock_diag_req *req = (struct vsock_diag_req *) body;

		if (!ONE_IN(8))
			req->vdiag_states = ~0U;
		break;
	}
	case AF_TIPC: {
		struct tipc_sock_diag_req *req = (struct tipc_sock_diag_req *) body;

		if (!ONE_IN(8))
			req->tidiag_states = ~0U;
		break;
	}
	}
	return len;
}

/*
 * Generate body for NETLINK_SOCK_DIAG messages.
 * - SOCK_DIAG_BY_FAMILY (20): the request of the family's own handler, as
 *   gen_sockdiag_by_family() builds it.
 * - SOCK_DESTROY (21): an inet_diag_req_v2 for a protocol with a destroy.
 * - TCPDIAG_GETSOCK (18): the legacy struct inet_diag_req.
 * - The other legacy types, which sock_diag_rcv_msg() answers -EINVAL:
 *   inet_diag_req_v2.
 * *caps gets GENL_CMD_CAP_DUMP for a request whose handler has nothing but
 * a dump, so the flags carry the dump bits, and stays 0 otherwise.
 */
size_t gen_sockdiag_body(unsigned char *body, unsigned short nlmsg_type,
			 size_t buflen, unsigned char *caps)
{
	*caps = 0;
	switch (nlmsg_type) {
	case SOCK_DIAG_BY_FAMILY:
		return gen_sockdiag_by_family(body, buflen, caps);
	case SOCK_DESTROY:
		return gen_inet_diag_req(body, buflen, true);
	case TCPDIAG_GETSOCK: {
		/* inet_diag_rcv_msg_compat() wants the 60-byte struct whole
		 * and serves TCP from it; its single-socket lookup reads the
		 * family, and a dump matches as gen_inet_diag_req()'s does. */
		struct inet_diag_req req;

		if (sizeof(req) > buflen)
			return 0;
		generate_rand_bytes((unsigned char *) &req, sizeof(req));
		req.idiag_family = RAND_BOOL() ? AF_INET : AF_INET6;
		if (!ONE_IN(8)) {
			req.idiag_states = ~0U;
			req.id.idiag_sport = 0;
			req.id.idiag_dport = 0;
		}
		memcpy(body, &req, sizeof(req));
		return sizeof(req);
	}
	default: {
		/*
		 * The other legacy numbers, which sock_diag_rcv_msg()
		 * answers -EINVAL without reading a byte, and the random
		 * types: an inet_diag_req_v2 (56 bytes) of random data.
		 */
		struct inet_diag_req_v2 req;

		if (sizeof(req) > buflen)
			return 0;
		generate_rand_bytes((unsigned char *)&req, sizeof(req));
		req.sdiag_family = rand_family();
		req.sdiag_protocol = rnd_modulo_u32(256);
		memcpy(body, &req, sizeof(req));
		return sizeof(req);
	}
	}
}
