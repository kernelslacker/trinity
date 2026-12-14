#pragma once

#include <sched.h>
#include <stdbool.h>

/* The mask this child inherited, captured before bind_child_to_cpu()
 * could pin it to one CPU.  Private memory: childdata is shared and
 * scribbleable, and no sibling needs it. */
void grandchild_capture_affinity(void);
bool grandchild_captured_affinity(cpu_set_t *out);
