#pragma once

/* Shared by the childops/race/ customers alone: their descriptors
 * and the fault guard two of them need.  No shm, no childdata. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "grandchild.h"

extern const struct race_customer_ops race_mm_ops;
extern const struct race_customer_ops race_userfaultfd_ops;
extern const struct race_customer_ops race_seccomp_ops;
extern const struct race_customer_ops race_epoll_ops;
extern const struct race_customer_ops race_futex_ops;
extern const struct race_customer_ops race_lifecycle_ops;

struct race_range {
	uintptr_t lo;
	uintptr_t hi;
};

/*
 * Take SIGSEGV and SIGBUS for @ranges (copied; each lo < hi, at most
 * four).  A kernel fault inside one, on a thread inside race_touch(),
 * jumps back there; a spoofed signal is dropped and a real fault
 * anywhere else goes back to SIG_DFL and re-faults, so the child
 * counts it rather than the customer swallowing a bug of its own.
 * False, with errno set, when a range is invalid or sigaction fails.
 */
bool race_fault_guard_install(const struct race_range *ranges,
			      unsigned int n);

/* One byte loaded or stored; true when it faulted. */
bool race_touch(volatile unsigned char *addr, bool write);

/* A memfd of @len zeroed bytes, or -1. */
int race_memfd(const char *name, size_t len);

/* Is @err the host refusing an object (memory, fds, a namespace, a
 * missing syscall) rather than the customer asking wrong?  Prologues
 * class the first as setup failure and keep the second as their own. */
bool race_host_refusal(int err);

/* A prologue that came up short, @err the errno that stopped it or 0.
 * Once the hard deadline has gone, or is a millisecond from it, it is a
 * setup failure for ETIMEDOUT: the loops that stop on it leave their
 * counters short, and a host out of time has not shown the customer
 * broken.  Before it, a host refusal is a setup failure for @err and
 * anything else the customer's own bad prologue. */
enum race_body_result race_prologue_failed(struct race_ctx *ctx, int err);
