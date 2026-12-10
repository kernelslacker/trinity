#pragma once
#include <linux/mempolicy.h>

/* linux/mempolicy.h — MPOL_DEFAULT..MPOL_LOCAL, MPOL_PREFERRED_MANY, and
 * MPOL_WEIGHTED_INTERLEAVE are enum members of the mempolicy mode enum, not
 * preprocessor macros, so #ifndef cannot tell whether the host header has
 * one: configure compile-tests each and emits HAVE_<SYMBOL>, and the
 * fallback values, used only where the header lacks the member, must match
 * the upstream enum literal-for-literal.  Older
 * kernel-headers packages stop the enum at MPOL_LOCAL = 4;
 * MPOL_PREFERRED_MANY (5) landed in 5.15, MPOL_WEIGHTED_INTERLEAVE (6) in 6.9.
 * The MPOL_F_* and MPOL_MF_* flags below are ordinary preprocessor macros in
 * <linux/mempolicy.h>, so their #ifndef guards behave normally.  This header
 * pulls <linux/mempolicy.h> first so the canonical enum body is parsed before
 * the fallback macros become live, regardless of the consumer's include order. */
#ifndef HAVE_MPOL_DEFAULT
#define MPOL_DEFAULT		0
#endif
#ifndef HAVE_MPOL_PREFERRED
#define MPOL_PREFERRED		1
#endif
#ifndef HAVE_MPOL_BIND
#define MPOL_BIND		2
#endif
#ifndef HAVE_MPOL_INTERLEAVE
#define MPOL_INTERLEAVE		3
#endif
#ifndef HAVE_MPOL_LOCAL
#define MPOL_LOCAL		4
#endif
#ifndef HAVE_MPOL_PREFERRED_MANY
#define MPOL_PREFERRED_MANY		5
#endif
#ifndef HAVE_MPOL_WEIGHTED_INTERLEAVE
#define MPOL_WEIGHTED_INTERLEAVE	6
#endif
#ifndef MPOL_F_NUMA_BALANCING
#define MPOL_F_NUMA_BALANCING	(1 << 13)	/* 5.12+ */
#endif
#ifndef MPOL_F_RELATIVE_NODES
#define MPOL_F_RELATIVE_NODES	(1 << 14)
#endif
#ifndef MPOL_F_STATIC_NODES
#define MPOL_F_STATIC_NODES	(1 << 15)
#endif
#ifndef MPOL_MF_LAZY
#define MPOL_MF_LAZY		(1 << 3)	/* lazy migrate-on-fault */
#endif
