#pragma once

#include <stdint.h>
#include <time.h>

/*
 * CLOCK_MONOTONIC nanoseconds since an arbitrary boot-relative epoch.
 * The only correct source for any elapsed-time / lifetime / cadence
 * computation in the codebase: time()/CLOCK_REALTIME can step backwards
 * on an NTP adjustment, and a negative duration then aliases as either
 * a false "fast-die" reap (EXIT_SHM_CORRUPTION panic) or an unbounded
 * snapshot-cadence burst.  Keep time()/localtime_r() strictly for the
 * human-facing wall-clock timestamps in log headers and filenames.
 * Alone in a header so the race customers, which may see no bookkeeping
 * header, can still read the clock.
 */
static inline uint64_t mono_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
