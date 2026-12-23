#pragma once

/*
 * Wrapper around <linux/net_tstamp.h> that ships an #ifndef-guarded fallback
 * for the mask of the SO_TIMESTAMPING flags that record a packet timestamp,
 * which an SCM_TIMESTAMPING control message may carry and nothing else
 * (__sock_cmsg_send() answers -EINVAL to any other bit).  Value is the stable
 * kernel UAPI one: SOF_TIMESTAMPING_TX_HARDWARE, _TX_SOFTWARE, _TX_SCHED,
 * _TX_ACK and _TX_COMPLETION.
 */
#include <linux/net_tstamp.h>

#ifndef SOF_TIMESTAMPING_TX_RECORD_MASK
#define SOF_TIMESTAMPING_TX_RECORD_MASK	0x00040303
#endif
