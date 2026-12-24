/*
 * Self-check for the TCP option payloads whose address or value the kernel
 * checks before it looks at anything else: the MD5 keys name a peer in
 * tcpm_addr, which tcp_v4_parse_md5_keys() and tcp_v6_parse_md5_keys()
 * (net/ipv4/tcp_ipv4.c, net/ipv6/tcp_ipv6.c) answer -EINVAL to unless it is
 * of the socket's family with a prefix of at most its 32 or 128 bits.
 */

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <linux/tcp.h>

#include "debug.h"		/* BUG */
#include "net.h"		/* struct sockopt, tcp_setsockopt */
#include "rnd.h"		/* rnd_state */

#include "kernel/socket.h"

#define TCP_ROUNDS	60000
#define TCP_OPTVAL_LEN	4096

static void md5_names_a_peer_of_the_family(unsigned char *optval, int family)
{
	struct socket_triplet triplet = { .family = family };
	unsigned int i, seen = 0, ext_prefixed = 0, max_prefix = 0;

	for (i = 0; i < TCP_ROUNDS; i++) {
		struct sockopt so = { .optval = (unsigned long) optval };
		struct tcp_md5sig *md5 = (struct tcp_md5sig *) optval;
		const struct sockaddr_in *sin = (const struct sockaddr_in *) &md5->tcpm_addr;
		const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *) &md5->tcpm_addr;
		unsigned int limit = family == PF_INET6 ? 128 : 32;

		memset(optval, 0xa5, TCP_OPTVAL_LEN);
		tcp_setsockopt(&so, &triplet);
		if (so.optname != TCP_MD5SIG && so.optname != TCP_MD5SIG_EXT)
			continue;

		seen++;
		if (family == PF_INET6) {
			if (sin6->sin6_family != AF_INET6 ||
			    !IN6_IS_ADDR_LOOPBACK(&sin6->sin6_addr))
				BUG("tcp: an MD5 key not for ::1 on an IPv6 socket");
		} else {
			if (sin->sin_family != AF_INET ||
			    sin->sin_addr.s_addr != htonl(INADDR_LOOPBACK))
				BUG("tcp: an MD5 key not for 127.0.0.1 on an IPv4 socket");
		}
		if (so.optname == TCP_MD5SIG_EXT &&
		    (md5->tcpm_flags & TCP_MD5SIG_FLAG_PREFIX)) {
			ext_prefixed++;
			if (md5->tcpm_prefixlen > limit)
				BUG("tcp: an MD5 key with a prefix past the family's address");
			if (md5->tcpm_prefixlen > max_prefix)
				max_prefix = md5->tcpm_prefixlen;
		}
	}

	if (seen == 0 || ext_prefixed == 0)
		BUG("tcp: no MD5 key drawn, or none with a prefix");
	/* The prefixes cover the family's own width, not the shorter one's. */
	if (family == PF_INET6 && max_prefix <= 32)
		BUG("tcp: the MD5 prefixes of an IPv6 socket stop at 32 bits");
}

void tcp_sockopt_self_check(void);
void tcp_sockopt_self_check(void)
{
	uint64_t rng = rnd_state;
	unsigned char *optval;

	optval = calloc(1, TCP_OPTVAL_LEN);
	if (optval == NULL)
		BUG("tcp: no buffer for the option payload");

	md5_names_a_peer_of_the_family(optval, PF_INET);
	md5_names_a_peer_of_the_family(optval, PF_INET6);

	free(optval);
	rnd_state = rng;
}
