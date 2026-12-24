#pragma once

#include <stddef.h>

struct socket_triplet;

/*
 * The AF_NETLINK message generator (net/netlink/msg-core.c) and the gen_msg
 * hook of proto_netlink: a request for @triplet's protocol, *len bytes at
 * *buf, which the caller owns.
 */
void netlink_gen_msg(struct socket_triplet *triplet, void **buf, size_t *len);
