/*
 * Self-check for the netlink message builder over the protocols with no
 * dedicated suite: the AUDIT and SOCK_DIAG body arms, and every protocol
 * that falls through to build_one_nlmsg()'s random-bytes arm.  Each
 * request builds bounded output -- a header at least, the 8 KiB cap at
 * most -- and frees cleanly.
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <linux/netlink.h>

#include "debug.h"		/* BUG */
#include "socketinfo.h"		/* struct socket_triplet */
#include "utils-macros.h"	/* ARRAY_SIZE */

void netlink_gen_msg(struct socket_triplet *triplet, void **buf, size_t *len);

#define ROUNDS		200
#define MAX_LEN		8192

static void fallback_builds_bounded(void)
{
	static const int protos[] = {
		NETLINK_AUDIT, NETLINK_SOCK_DIAG,
		NETLINK_USERSOCK, NETLINK_FIREWALL, NETLINK_SELINUX,
		NETLINK_ISCSI, NETLINK_FIB_LOOKUP, NETLINK_CONNECTOR,
		NETLINK_NFLOG, NETLINK_IP6_FW, NETLINK_DNRTMSG,
		NETLINK_KOBJECT_UEVENT, NETLINK_SCSITRANSPORT,
		NETLINK_ECRYPTFS, NETLINK_CRYPTO, NETLINK_SMC,
	};
	unsigned int i, round;

	for (i = 0; i < ARRAY_SIZE(protos); i++) {
		struct socket_triplet triplet = {
			.family = PF_NETLINK,
			.type = SOCK_DGRAM,
			.protocol = protos[i],
		};

		for (round = 0; round < ROUNDS; round++) {
			void *buf = NULL;
			size_t len = 0;

			netlink_gen_msg(&triplet, &buf, &len);
			if (buf == NULL || len < NLMSG_HDRLEN || len > MAX_LEN) {
				fprintf(stderr, "proto %d: len %zu\n",
					protos[i], len);
				BUG("netlink fallback: a request built unbounded output");
			}
			free(buf);
		}
	}
}

void netlink_fallback_self_check(void);
void netlink_fallback_self_check(void)
{
	fallback_builds_bounded();
}
