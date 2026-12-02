#pragma once

/* prctl's per-option arms (syscalls/process/prctl-arms.c), handed the
 * option sanitise_prctl() drew. */

#include <linux/filter.h>

#include "syscall.h"	/* struct syscallrecord */

struct sock_fprog *sanitise_prctl_option(struct syscallrecord *rec,
					 int option);
