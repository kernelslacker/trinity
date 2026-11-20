#pragma once

#include <stdbool.h>

#include "kernel/socket.h"
#ifdef USE_IF_ALG

/*
 * Runtime algorithm dictionary for AF_ALG fuzzing.
 *
 * Built once in the parent at startup by parsing /proc/crypto and merging
 * the result with the static fallback arrays in net/proto/alg.c, with
 * /proc/sys/crypto/af_alg_restrict read alongside.  The dictionary is
 * read-only post-init and inherited by every child via COW, so no locking
 * or shm placement is required.
 *
 * The 7 buckets correspond to the salg_type strings used in
 * alg_gen_sockaddr(): aead/hash/rng/skcipher/akcipher/kpp/sig.
 */
enum alg_dict_type {
	ALG_DICT_AEAD = 0,
	ALG_DICT_HASH,
	ALG_DICT_RNG,
	ALG_DICT_SKCIPHER,
	ALG_DICT_AKCIPHER,
	ALG_DICT_KPP,
	ALG_DICT_SIG,
	ALG_DICT_NR_TYPES,
};

void init_alg_template_dict(void);

/*
 * Returns a pointer to the names array for the given type and the
 * count of entries.  Names array may contain duplicates (used for
 * weighting interesting templates).  Returns NULL/0 if the dict is
 * empty for that type.
 */
const char **alg_dict_names(enum alg_dict_type type, unsigned int *count);

/*
 * Static-fallback accessor exported by net/proto/alg.c and consumed by
 * net/proto/alg-dict.c during the merge step.  Also used as a last-
 * resort fallback inside net/proto/alg.c if the dict bucket is empty.
 */
void alg_static_fallback_get(enum alg_dict_type type,
			     const char *const **arr, unsigned int *count);

/*
 * Whether af_alg_restrict leaves the caller any name of @type to bind:
 * at 1, rng's allowlist is empty, and aead's holds only a name a caller
 * with the capabilities may bind.
 */
bool alg_type_bindable(enum alg_dict_type type);

struct sockaddr_alg;

/*
 * Fill salg_type and salg_name on the supplied sockaddr_alg by drawing
 * a random algorithm name from the dict bucket for `type`, falling back
 * to the static fallback array if the dict bucket is empty.  Never emits
 * a NULL salg_name; if both the dict and the fallback are empty the
 * salg_name field is left untouched.  At af_alg_restrict=1 most draws
 * take a name from the allowlist bind() holds the caller to.
 */
void pick_alg(enum alg_dict_type type, const char *type_str,
	      struct sockaddr_alg *alg);

#endif
