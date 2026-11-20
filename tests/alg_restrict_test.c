/*
 * Self-check for the AF_ALG dictionary under af_alg_restrict
 * (crypto/af_alg.c): at 1, the default since v7.3, bind() refuses with
 * -ENOENT, before the lookup, any name off its type's allowlist, and the
 * privileged names on it to a caller without CAP_NET_ADMIN in init_user_ns
 * or CAP_SYS_ADMIN, so most names drawn, and most a socket setup binds,
 * must be ones the caller may bind, a few others keeping the refusal.  At
 * 0, or on a kernel without the knob, the draws spread over the whole
 * dictionary.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <linux/if_alg.h>

#include "debug.h"		/* BUG */
#include "net.h"		/* proto_alg */
#include "pids.h"		/* cached_pid, mainpid */
#include "proto-alg-dict.h"
#include "uid.h"		/* orig_uid */
#include "utils-macros.h"	/* ARRAY_SIZE */

#define ALG_ROUNDS	4000

#define RESTRICT_PATH	"/proc/sys/crypto/af_alg_restrict"

/* What the sysctl reads as through the fopen() wrapper; NULL for a
 * kernel without it. */
static const char *restrict_value;

FILE *__real_fopen(const char *path, const char *mode);
FILE *__wrap_fopen(const char *path, const char *mode);
FILE *__wrap_fopen(const char *path, const char *mode)
{
	if (strcmp(path, RESTRICT_PATH) != 0)
		return __real_fopen(path, mode);
	if (restrict_value == NULL) {
		errno = ENOENT;
		return NULL;
	}
	return fmemopen((void *) restrict_value, strlen(restrict_value), "r");
}

/* While set, bind() records the address it is handed and fails as a
 * refusal would, with no socket behind it. */
static bool capture_bind;
static struct sockaddr_alg bound;

int __real_bind(int fd, const struct sockaddr *addr, socklen_t len);
int __wrap_bind(int fd, const struct sockaddr *addr, socklen_t len);
int __wrap_bind(int fd, const struct sockaddr *addr, socklen_t len)
{
	if (!capture_bind)
		return __real_bind(fd, addr, len);
	memset(&bound, 0, sizeof(bound));
	memcpy(&bound, addr, len < sizeof(bound) ? len : sizeof(bound));
	errno = ENOENT;
	return -1;
}

struct allow {
	const char *name;
	bool unprivileged;
};

/* hash_allowlist[], skcipher_allowlist[] and aead_allowlist[] of
 * crypto/algif_hash.c, algif_skcipher.c and algif_aead.c. */
static const struct allow hash_allow[] = {
	{ "cmac(aes)" }, { "hmac(md5)" }, { "hmac(sha1)" },
	{ "hmac(sha224)" }, { "hmac(sha256)" }, { "hmac(sha384)" },
	{ "hmac(sha512)", true }, { "md4" }, { "md5" }, { "sha1", true },
	{ "sha224" }, { "sha256" }, { "sha384" }, { "sha512" },
	{ NULL },
};

static const struct allow skcipher_allow[] = {
	{ "adiantum(xchacha12,aes)", true }, { "adiantum(xchacha20,aes)", true },
	{ "cbc(aes)" }, { "cbc(des)" }, { "cbc(des3_ede)" }, { "cbc(paes)" },
	{ "ctr(aes)" }, { "ecb(aes)" }, { "ecb(des)" }, { "hctr2(aes)", true },
	{ "xts(aes)", true }, { "xts(camellia)", true },
	{ "xts(serpent)", true }, { "xts(twofish)", true },
	{ NULL },
};

static const struct allow aead_allow[] = {
	{ "ccm(aes)" },
	{ NULL },
};

/* af_alg_check_restriction() at 1: whether bind() takes @sa from a caller
 * with or without the capabilities. */
static bool bind_allowed(const struct sockaddr_alg *sa, bool privileged)
{
	static const struct {
		const char *type;
		const struct allow *list;
	} lists[] = {
		{ "hash", hash_allow },
		{ "skcipher", skcipher_allow },
		{ "aead", aead_allow },
	};
	const struct allow *ent;
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(lists); i++) {
		if (strcmp((const char *) sa->salg_type, lists[i].type) != 0)
			continue;
		for (ent = lists[i].list; ent->name != NULL; ent++)
			if (strcmp((const char *) sa->salg_name, ent->name) == 0)
				return ent->unprivileged || privileged;
		break;
	}
	return false;
}

/* Draw ALG_ROUNDS names of @type and count the ones bind() would take
 * from the caller at af_alg_restrict=1. */
static unsigned int count_allowed(enum alg_dict_type type, const char *type_str,
				  bool privileged)
{
	unsigned int i, n = 0;

	for (i = 0; i < ALG_ROUNDS; i++) {
		struct sockaddr_alg sa;

		memset(&sa, 0, sizeof(sa));
		pick_alg(type, type_str, &sa);
		if (bind_allowed(&sa, privileged))
			n++;
	}
	return n;
}

static void check_mostly_allowed(enum alg_dict_type type, const char *type_str,
				 bool privileged)
{
	unsigned int n = count_allowed(type, type_str, privileged);

	if (n < ALG_ROUNDS * 3 / 4)
		BUG("alg: af_alg_restrict=1 refuses most names drawn");
	if (n == ALG_ROUNDS)
		BUG("alg: af_alg_restrict=1 never meets a name it refuses");
}

/* Run ALG_ROUNDS socket setups, most of whose binds, if not all,
 * af_alg_restrict=1 must let the caller make. */
static void check_setups_mostly_allowed(bool privileged)
{
	unsigned int i, n = 0;

	capture_bind = true;
	for (i = 0; i < ALG_ROUNDS; i++) {
		proto_alg.socket_setup(-1);
		if (bind_allowed(&bound, privileged))
			n++;
	}
	capture_bind = false;

	if (n < ALG_ROUNDS * 7 / 10)
		BUG("alg: af_alg_restrict=1 refuses most socket setups");
	if (n == ALG_ROUNDS)
		BUG("alg: af_alg_restrict=1 never refuses a socket setup");
}

static void read_restrict(const char *value)
{
	restrict_value = value;
	init_alg_template_dict();
}

void alg_restrict_self_check(void);
void alg_restrict_self_check(void)
{
	pid_t saved_pid = cached_pid;
	uid_t saved_uid = orig_uid;

	read_restrict("1\n");

	/* A root run's parent has the capabilities. */
	orig_uid = 0;
	cached_pid = mainpid;
	check_mostly_allowed(ALG_DICT_HASH, "hash", true);
	check_mostly_allowed(ALG_DICT_SKCIPHER, "skcipher", true);
	check_mostly_allowed(ALG_DICT_AEAD, "aead", true);
	check_setups_mostly_allowed(true);

	/* Every child drops them. */
	cached_pid = mainpid + 1;
	check_mostly_allowed(ALG_DICT_HASH, "hash", false);
	check_mostly_allowed(ALG_DICT_SKCIPHER, "skcipher", false);
	check_setups_mostly_allowed(false);

	/* So does a parent not run as root. */
	orig_uid = 1;
	cached_pid = mainpid;
	check_mostly_allowed(ALG_DICT_HASH, "hash", false);
	check_mostly_allowed(ALG_DICT_SKCIPHER, "skcipher", false);

	/* Unrestricted, the two hashes anyone may bind are two names of
	 * dozens. */
	read_restrict("0\n");
	if (count_allowed(ALG_DICT_HASH, "hash", false) > ALG_ROUNDS / 4)
		BUG("alg: af_alg_restrict=0 narrows the names drawn");
	read_restrict(NULL);
	if (count_allowed(ALG_DICT_HASH, "hash", false) > ALG_ROUNDS / 4)
		BUG("alg: a kernel without af_alg_restrict narrows the names drawn");

	orig_uid = saved_uid;
	cached_pid = saved_pid;
}
