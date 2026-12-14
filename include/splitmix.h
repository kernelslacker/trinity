#pragma once

#include <stdint.h>

/*
 * splitmix64 on an explicit state.  Public-domain mixer by Sebastiano
 * Vigna (see https://prng.di.unimi.it/splitmix64.c).  Alone in a
 * header so the race grandchild threads, each carrying its own state,
 * need not see rnd.h and the unguarded process global behind it;
 * rnd.h builds the per-process stream on these.
 */

/* The finalizer alone, for turning a seed plus a small distinguisher
 * into an unrelated stream state: seeds a multiple of the increment
 * apart are the same stream shifted, so per-role states must go
 * through this before use. */
static inline uint64_t splitmix64_mix(uint64_t z)
{
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
	z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
	return z ^ (z >> 31);
}

static inline uint64_t splitmix64_next(uint64_t *state)
{
	return splitmix64_mix(*state += 0x9e3779b97f4a7c15ULL);
}

/* Lemire's debiased bounded draw: a uniform value in [0, n), 0 for
 * n==0 rather than a trap.  __uint128_t is supported by both gcc and
 * clang on the targets trinity is built for. */
static inline uint64_t splitmix64_below(uint64_t *state, uint64_t n)
{
	__uint128_t m;
	uint64_t l, t;

	if (n == 0)
		return 0;
	m = (__uint128_t) splitmix64_next(state) * (__uint128_t) n;
	l = (uint64_t) m;
	if (l < n) {
		t = ((uint64_t) -n) % n;
		while (l < t) {
			m = (__uint128_t) splitmix64_next(state) * (__uint128_t) n;
			l = (uint64_t) m;
		}
	}
	return (uint64_t) (m >> 64);
}
