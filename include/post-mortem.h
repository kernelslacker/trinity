#pragma once

#include <stddef.h>

#include "compiler.h"	/* __cold */

void tainted_postmortem(void) __cold;

/*
 * Make the directory a post-mortem's artifacts go in and return a
 * descriptor for it, with its name in dirname.  The name is the clock to
 * the second and the seed, so a rerun with the seed, a directory left by
 * an earlier dump and another host's dump in a shared collection point all
 * collide.  mkdir() refuses an existing name, a symlink planted in its
 * place included, and the dump takes the name with ".1", ".2" and so on
 * after it, so the directory is always one this call made.  Returns -1,
 * errno set, when none could be made.
 */
int post_mortem_create_dir(char *dirname, size_t len, unsigned int seed);
