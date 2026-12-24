#pragma once

#include <linux/neighbour.h>

/* The NDA_FLAGS_EXT flag older system headers lack. */
#ifndef NTF_EXT_EXT_VALIDATED
#define NTF_EXT_EXT_VALIDATED	(1 << 2)
#endif
