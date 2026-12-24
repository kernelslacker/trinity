#pragma once

#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>

#include "compiler.h"
#include "fd.h"
#include "syscall.h"
#include "socketinfo.h"

extern unsigned int nr_sockets;

/* protocol decoding */
extern unsigned int specific_domain;

#define PF_NOHINT (-1)

struct sock_option {
	const unsigned int name;
	const unsigned int len;
};

struct sockopt {
	unsigned int level;
	unsigned long optname;
	unsigned long optval;
	unsigned long optlen;
};

struct netproto {
	const char *name;
	struct socket_triplet *valid_triplets;
	struct socket_triplet *valid_privileged_triplets;
	void (*socket_setup)(int fd);
	void (*setsockopt)(struct sockopt *so, struct socket_triplet *triplet);
	void (*gen_sockaddr)(struct socket_triplet *triplet, struct sockaddr **addr, socklen_t *addrlen);
	void (*gen_msg)(struct socket_triplet *triplet, void **buf, size_t *len);
	/*
	 * post_send: optional hook called from post_sendmsg() after the real
	 * sendmsg() syscall returns, when the gen_msg path was taken.
	 * Receives the fuzz socket fd and the raw syscall retval so
	 * per-protocol observers (e.g. the rtnl ACK oracle) can distinguish
	 * a failed send from a kernel-side reject and drain accordingly.
	 * retval is -1L on sendmsg failure, or the byte count on success.
	 */
	void (*post_send)(int fd, long retval);
	unsigned int nr_triplets;
	unsigned int nr_privileged_triplets;
};

struct protoptr {
	const struct netproto *proto;
};
extern const struct protoptr net_protocols[TRINITY_PF_MAX];

struct socketinfo * get_rand_socketinfo(void) __must_check;
struct socketinfo *lane_netlink_socketinfo(struct socketinfo *si);

/*
 * For a child that has entered the userns-admin lane: the families the
 * parent's pool build latched into no_domains[] with every socket() of
 * them failing EPERM, as PF_PACKET, PF_KEY and PF_XDP do for a run that
 * is not root, may open in the netns the lane child owns, where it holds
 * their capability.  Try the family's valid_triplets from @protocols
 * (net_protocols, or a test's table) there, and clear the child's own
 * no_domains[] entry for each family one of them opens.  A family whose
 * create tests capable() in the initial namespace, as pn_socket_create()
 * does, fails again and stays latched, as does one that failed for any
 * other reason or that --no_domain excluded.
 */
void reprobe_eperm_pf_families(const struct protoptr *protocols);
int fd_from_socketinfo(struct socketinfo *si);

/*
 * A pooled socket of one of the n_triplets shapes, from the child's pool
 * or failing that the global one, or -1 when neither holds one: for a
 * taker that checks the family, type and protocol of the socket an fd
 * names, as l2tp's managed tunnels do.
 */
int get_rand_socket_fd_of_triplet(const struct socket_triplet *triplets,
				  unsigned int n_triplets);

/* The protocol the kernel records for a socket of the triplet's shape. */
unsigned int triplet_protocol(const struct socket_triplet *triplet);

/*
 * l2tp tunnel and session ids are drawn from 1 to L2TP_ID_MAX, so that a
 * request names a tunnel or session an earlier create made.
 */
#define L2TP_ID_MAX	8

void generate_sockaddr(struct sockaddr **addr, socklen_t *addrlen, int pf);

unsigned int sockoptlen(unsigned int len);
void do_setsockopt(struct sockopt *so, struct socket_triplet *triplet);
void release_sockopt_optval(struct sockopt *so);

void rand_proto_type(struct socket_triplet *st);
int sanitise_socket_triplet(struct socket_triplet *st);
void gen_socket_args(struct socket_triplet *st);

/* ipv4 */
in_addr_t random_ipv4_address(void);

/* sctp */
unsigned long long sctp_assoc_id(void);

extern const struct netproto proto_ipv4;
extern const struct netproto proto_inet6;
extern const struct netproto proto_pppol2tp;
extern const struct netproto proto_unix;
extern const struct netproto proto_alg;
extern const struct netproto proto_nfc;
extern const struct netproto proto_atmpvc;
extern const struct netproto proto_x25;
extern const struct netproto proto_netlink;
extern const struct netproto proto_packet;
extern const struct netproto proto_can;
extern const struct netproto proto_tipc;
extern const struct netproto proto_phonet;
extern const struct netproto proto_rds;
extern const struct netproto proto_bluetooth;
extern const struct netproto proto_iucv;
extern const struct netproto proto_rxrpc;
extern const struct netproto proto_kcm;
extern const struct netproto proto_qipcrtr;
extern const struct netproto proto_smc;
extern const struct netproto proto_vsock;
extern const struct netproto proto_xdp;
extern const struct netproto proto_mctp;
extern const struct netproto proto_key;
extern const struct netproto proto_ieee802154;

/* bpf */
struct sock_fprog;
void bpf_gen_filter(unsigned long **addr, unsigned long *addrlen);
/* @notify: the filter gets no listener, so a match may return USER_NOTIF. */
void bpf_gen_seccomp(unsigned long **addr, unsigned long *addrlen, bool notify);
/* Set once a filter of the child's own has installed (net/bpf/bpf.c). */
extern bool seccomp_own_filter;
void bpf_free_filter(struct sock_fprog *bpf);

/* ip setsockopt functions */
void tcp_setsockopt(struct sockopt *so, struct socket_triplet *triplet);
void udp_setsockopt(struct sockopt *so, struct socket_triplet *triplet);
void udplite_setsockopt(struct sockopt *so, struct socket_triplet *triplet);
void icmpv6_setsockopt(struct sockopt *so, struct socket_triplet *triplet);
void sctp_setsockopt(struct sockopt *so, struct socket_triplet *triplet);
void raw_setsockopt(struct sockopt *so, struct socket_triplet *triplet);
void mptcp_setsockopt(struct sockopt *so, struct socket_triplet *triplet);
