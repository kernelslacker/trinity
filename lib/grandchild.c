#include <sched.h>
#include <stdbool.h>

#include "grandchild.h"

static cpu_set_t captured_affinity;
static bool captured_affinity_valid;

void grandchild_capture_affinity(void)
{
	cpu_set_t set;

	if (sched_getaffinity(0, sizeof(set), &set) != 0 ||
	    CPU_COUNT(&set) == 0) {
		captured_affinity_valid = false;
		return;
	}
	captured_affinity = set;
	captured_affinity_valid = true;
}

bool grandchild_captured_affinity(cpu_set_t *out)
{
	if (!captured_affinity_valid)
		return false;
	*out = captured_affinity;
	return CPU_COUNT(out) != 0;
}
