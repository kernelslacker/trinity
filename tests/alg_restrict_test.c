/*
 * Self-check for the AF_ALG dictionary under af_alg_restrict
 * (crypto/af_alg.c): at 1, the default since v7.3, bind() refuses with
 * -ENOENT, before the lookup, any name off its type's allowlist, and the
 * privileged names on it to a caller without CAP_NET_ADMIN in init_user_ns
 * or CAP_SYS_ADMIN, so most names drawn, and most a socket setup binds,
 * must be ones the caller may bind, a few others keeping the refusal.  At
 * 0, or on a kernel without the knob, the draws spread over the whole
 * dictionary.  A key set on a keyed transform the lists name must mostly
 * be of a length it takes, or every operation on it fails with -ENOKEY,
 * and a child, never the parent, runs one operation on the op fd its
 * setup accepts, encrypting or decrypting with an IV of the ivsize
 * af_alg_sendmsg() holds the cipher to.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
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

/* Another suite's text for another path: the next fopen() of
 * fake_fopen_path reads fake_fopen_text, once, while that is set. */
const char *fake_fopen_path;
const char *fake_fopen_text;

FILE *__real_fopen(const char *path, const char *mode);
FILE *__wrap_fopen(const char *path, const char *mode);
FILE *__wrap_fopen(const char *path, const char *mode)
{
	if (fake_fopen_text != NULL && fake_fopen_path != NULL &&
	    strcmp(path, fake_fopen_path) == 0) {
		const char *text = fake_fopen_text;

		fake_fopen_text = NULL;
		return fmemopen((void *) text, strlen(text), "r");
	}
	if (strcmp(path, RESTRICT_PATH) != 0)
		return __real_fopen(path, mode);
	if (restrict_value == NULL) {
		errno = ENOENT;
		return NULL;
	}
	return fmemopen((void *) restrict_value, strlen(restrict_value), "r");
}

/* While set, bind() records the address it is handed and fails as a
 * refusal would, or succeeds while bind_takes is set, with no socket
 * behind it either way; setsockopt() records the length of the key an
 * ALG_SET_KEY sets; and accept4() hands out a /dev/null fd for the op
 * fd, whose sendmsg() and recvmsg() land in last_op. */
static bool capture_bind;
static bool bind_takes;
static struct sockaddr_alg bound;
static bool key_set;
static unsigned int set_keylen;

int __real_bind(int fd, const struct sockaddr *addr, socklen_t len);
int __wrap_bind(int fd, const struct sockaddr *addr, socklen_t len);
int __wrap_bind(int fd, const struct sockaddr *addr, socklen_t len)
{
	if (!capture_bind)
		return __real_bind(fd, addr, len);
	memset(&bound, 0, sizeof(bound));
	memcpy(&bound, addr, len < sizeof(bound) ? len : sizeof(bound));
	if (bind_takes)
		return 0;
	errno = ENOENT;
	return -1;
}

/* What the op fd the accept4() wrapper hands out was last sent, and
 * whether a read followed. */
static struct {
	bool sent;
	bool received;
	bool op_set;
	bool iv_set;
	int send_flags;
	int recv_flags;
	unsigned int op;
	unsigned int ivlen;
} last_op;

int __real_accept4(int fd, struct sockaddr *addr, socklen_t *len, int flags);
int __wrap_accept4(int fd, struct sockaddr *addr, socklen_t *len, int flags);
int __wrap_accept4(int fd, struct sockaddr *addr, socklen_t *len, int flags)
{
	if (!capture_bind)
		return __real_accept4(fd, addr, len, flags);
	return open("/dev/null", O_RDONLY | O_CLOEXEC);
}

ssize_t __real_sendmsg(int fd, const struct msghdr *msg, int flags);
ssize_t __wrap_sendmsg(int fd, const struct msghdr *msg, int flags);
ssize_t __wrap_sendmsg(int fd, const struct msghdr *msg, int flags)
{
	struct cmsghdr *cmsg;
	ssize_t len = 0;
	size_t i;

	if (!capture_bind)
		return __real_sendmsg(fd, msg, flags);
	last_op.sent = true;
	last_op.send_flags = flags;
	for (cmsg = CMSG_FIRSTHDR(msg); cmsg != NULL;
	     cmsg = CMSG_NXTHDR((struct msghdr *) msg, cmsg)) {
		if (cmsg->cmsg_level != SOL_ALG)
			continue;
		if (cmsg->cmsg_type == ALG_SET_OP) {
			last_op.op_set = true;
			memcpy(&last_op.op, CMSG_DATA(cmsg), sizeof(last_op.op));
		} else if (cmsg->cmsg_type == ALG_SET_IV) {
			last_op.iv_set = true;
			memcpy(&last_op.ivlen, CMSG_DATA(cmsg), sizeof(last_op.ivlen));
		}
	}
	for (i = 0; i < msg->msg_iovlen; i++)
		len += msg->msg_iov[i].iov_len;
	return len;
}

ssize_t __real_recvmsg(int fd, struct msghdr *msg, int flags);
ssize_t __wrap_recvmsg(int fd, struct msghdr *msg, int flags);
ssize_t __wrap_recvmsg(int fd, struct msghdr *msg, int flags)
{
	if (!capture_bind)
		return __real_recvmsg(fd, msg, flags);
	last_op.received = true;
	last_op.recv_flags = flags;
	errno = EAGAIN;
	return -1;
}

/*
 * A setsockopt() another suite answers: it sets this while it runs the code
 * that makes the call, and the hook returns 0 or -errno for it.
 */
int (*fake_setsockopt)(int fd, int level, int optname);

int __real_setsockopt(int fd, int level, int optname, const void *optval,
		      socklen_t optlen);
int __wrap_setsockopt(int fd, int level, int optname, const void *optval,
		      socklen_t optlen);
int __wrap_setsockopt(int fd, int level, int optname, const void *optval,
		      socklen_t optlen)
{
	if (fake_setsockopt != NULL) {
		int ret = fake_setsockopt(fd, level, optname);

		if (ret < 0) {
			errno = -ret;
			return -1;
		}
		return ret;
	}
	if (!capture_bind)
		return __real_setsockopt(fd, level, optname, optval, optlen);
	if (level == SOL_ALG && optname == ALG_SET_KEY) {
		key_set = true;
		set_keylen = optlen;
	}
	return 0;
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

/* The key lengths the keyed transforms on the allowlists take: aes,
 * camellia and twofish keys are 16, 24 or 32 bytes, xts takes two of its
 * cipher's (serpent's any even length up to 64), des 8 bytes, des3_ede
 * 24, and an adiantum its xchacha's 32.  hmac takes a key of any length,
 * and the other hashes none.  And the IV each cipher's ivsize demands:
 * adiantum's and hctr2's tweak is 32 bytes, ecb takes none. */
static const struct {
	const char *name;
	unsigned int keylens[3];
	unsigned int ivsize;
} keyed[] = {
	{ "adiantum(xchacha12,aes)", { 32 }, 32 },
	{ "adiantum(xchacha20,aes)", { 32 }, 32 },
	{ "hctr2(aes)", { 16, 24, 32 }, 32 },
	{ "xts(aes)", { 32, 48, 64 }, 16 },
	{ "xts(camellia)", { 32, 48, 64 }, 16 },
	{ "xts(serpent)", { 32, 48, 64 }, 16 },
	{ "xts(twofish)", { 32, 48, 64 }, 16 },
	{ "cbc(aes)", { 16, 24, 32 }, 16 },
	{ "ctr(aes)", { 16, 24, 32 }, 16 },
	{ "ecb(aes)", { 16, 24, 32 }, 0 },
	{ "cbc(des)", { 8 }, 8 },
	{ "ecb(des)", { 8 }, 0 },
	{ "cbc(des3_ede)", { 24 }, 8 },
	{ "ccm(aes)", { 16, 24, 32 }, 16 },
	{ "cmac(aes)", { 16, 24, 32 } },
};

/* keyed[]'s row for @name, ARRAY_SIZE(keyed) for none. */
static unsigned int keyed_row(const unsigned char *name)
{
	unsigned int j;

	for (j = 0; j < ARRAY_SIZE(keyed); j++)
		if (strcmp((const char *) name, keyed[j].name) == 0)
			break;
	return j;
}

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

/* Run ALG_ROUNDS socket setups whose binds succeed: most of the keys
 * set on a transform in keyed[], if not all, must be of a length it
 * takes. */
static void check_keys_mostly_fit(void)
{
	unsigned int i, j, k, set = 0, fit = 0;

	capture_bind = true;
	bind_takes = true;
	for (i = 0; i < ALG_ROUNDS; i++) {
		key_set = false;
		proto_alg.socket_setup(-1);
		if (!key_set)
			continue;
		j = keyed_row(bound.salg_name);
		if (j == ARRAY_SIZE(keyed))
			continue;
		set++;
		for (k = 0; k < ARRAY_SIZE(keyed[j].keylens); k++)
			if (set_keylen == keyed[j].keylens[k])
				break;
		if (k < ARRAY_SIZE(keyed[j].keylens))
			fit++;
	}
	bind_takes = false;
	capture_bind = false;

	if (set == 0)
		BUG("alg: no key set on a keyed transform");
	if (fit < set * 3 / 4)
		BUG("alg: most keys set on a keyed transform are of a length it refuses");
	if (fit == set)
		BUG("alg: no key set is of a length its transform refuses");
}

/* Run ALG_ROUNDS socket setups whose binds succeed.  In a child, most of
 * those on a cipher in keyed[], if not all, must send the op fd one
 * operation, encrypting or decrypting, with an IV of the cipher's ivsize,
 * and read back what it makes, waiting neither time; the parent sends
 * none. */
static void check_ops(bool child)
{
	unsigned int i, j, ciphers = 0, fit = 0, enc = 0, dec = 0;

	capture_bind = true;
	bind_takes = true;
	for (i = 0; i < ALG_ROUNDS; i++) {
		memset(&last_op, 0, sizeof(last_op));
		proto_alg.socket_setup(-1);
		if (!child) {
			if (last_op.sent || last_op.received)
				BUG("alg: the parent runs an operation");
			continue;
		}
		if (strcmp((const char *) bound.salg_type, "skcipher") != 0)
			continue;
		j = keyed_row(bound.salg_name);
		if (j == ARRAY_SIZE(keyed))
			continue;
		ciphers++;
		if (!last_op.sent || !last_op.received ||
		    !(last_op.send_flags & MSG_DONTWAIT) ||
		    !(last_op.recv_flags & MSG_DONTWAIT) ||
		    !last_op.op_set || !last_op.iv_set ||
		    last_op.ivlen != keyed[j].ivsize)
			continue;
		fit++;
		if (last_op.op == ALG_OP_ENCRYPT)
			enc++;
		else if (last_op.op == ALG_OP_DECRYPT)
			dec++;
	}
	bind_takes = false;
	capture_bind = false;

	if (!child)
		return;
	if (ciphers == 0)
		BUG("alg: no setup bound a keyed cipher");
	if (fit < ciphers * 3 / 4)
		BUG("alg: most ciphers set up get no operation with an IV they take");
	if (fit == ciphers)
		BUG("alg: no operation sent has an IV its cipher refuses");
	if (enc == 0 || dec == 0)
		BUG("alg: operations only ever encrypt, or only decrypt");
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
	check_keys_mostly_fit();
	check_ops(false);

	/* Every child drops them. */
	cached_pid = mainpid + 1;
	check_mostly_allowed(ALG_DICT_HASH, "hash", false);
	check_mostly_allowed(ALG_DICT_SKCIPHER, "skcipher", false);
	check_setups_mostly_allowed(false);
	check_ops(true);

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
