/*
 * Self-check for rxrpc_key_install's token arms: add_key() is answered by
 * a model of rxrpc_preparse_xdr()'s walk of the token wrappers and of the
 * rxkad and yfs-rxgk parsers' length checks, and of the v1 branch of
 * rxrpc_preparse() (net/rxrpc/key.c).  Every token the two XDR arms build
 * gets past the walk to its parser, and each length check the arms aim at
 * is met there; the v1 arm's tokens are read as the kernel reads them, in
 * host order, and each check of that branch is met too.  A token that
 * passes its checks is a key, in the keyring add_key() names, and the model
 * holds the op to leaving none of them behind: the quota is per uid, so a
 * key that outlives the op is one fewer for every other child.
 */

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <linux/keyctl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "child.h"		/* struct childdata */
#include "child-api.h"		/* rxrpc_key_install, CHILD_OP_RXRPC_KEY_INSTALL */
#include "debug.h"		/* BUG */
#include "kcov-api.h"		/* childop_cmp_reset, childop_cmp_collect */
#include "childop-cmp.h"	/* childop_cmp_value */
#include "utils.h"		/* waitpid_eintr */

extern bool (*fake_syscall)(long number, const unsigned long a[6], long *ret);	/* landlock_test.c */

/* include/keys/rxrpc-type.h */
#define AFSTOKEN_LENGTH_MAX	16384
#define AFSTOKEN_CELL_MAX	64
#define AFSTOKEN_MAX		8
#define AFSTOKEN_RK_TIX_MAX	12000
#define AFSTOKEN_GK_KEY_MAX	64
#define AFSTOKEN_GK_TOKEN_MAX	16384

/* Tokens each arm builds before it is judged. */
#define TOKENS	256

/* Tokens the v1 arm builds before it is judged: enough that the rarest of
 * its rejects, a wrong security index in about one token in ten, is met
 * many times over. */
#define V1_TOKENS	1000

static unsigned int rxkad_tokens, rxkad_tix_max, rxkad_overclaim, rxkad_accepted;
static unsigned int rxgk_tokens, rxgk_key_max, rxgk_token_max, rxgk_past;
static unsigned int v1_tokens, v1_kver, v1_length, v1_security, v1_accepted;

/* struct rxrpc_key_data_v1 of include/keys/rxrpc-type.h, which follows a
 * u32 version in a v1 payload; the ticket follows it. */
struct v1_header {
	uint16_t security_index;
	uint16_t ticket_length;
	uint32_t expiry;
	uint32_t kvno;
	uint8_t session_key[8];
};

/* No KCOV bracket is open, so trinity_cmp_syscall() collects no
 * comparison, and the consume resolver is shadow-only, so every field
 * commits its draw. */

static uint32_t be32(const uint8_t *p)
{
	uint32_t v;

	memcpy(&v, p, sizeof(v));
	return ntohl(v);
}

/*
 * rxrpc_preparse() and rxrpc_preparse_xdr()'s walk of the wrappers: the
 * first token's body past its sec_ix, with the length its parser is
 * handed in *toklen, or NULL for a payload turned away as not XDR.  The
 * arms write ASCII cell names, where the C locale's isprint() agrees
 * with the kernel's.
 */
static const uint8_t *xdr_walk(const uint8_t *xdr, size_t datalen,
			       uint32_t *sec_ix, uint32_t *toklen)
{
	const uint8_t *p, *first = NULL;
	uint32_t len, paddedlen, ntoken, i;

	if (datalen <= 7 * 4 || datalen > AFSTOKEN_LENGTH_MAX || (datalen & 3))
		return NULL;
	if (be32(xdr) != 0)
		return NULL;
	len = be32(xdr + 4);
	datalen -= 8;
	if (len < 1 || len > AFSTOKEN_CELL_MAX)
		return NULL;
	paddedlen = (len + 3) & ~3U;
	if (paddedlen > datalen)
		return NULL;
	for (i = 0; i < len; i++)
		if (!isprint(xdr[8 + i]))
			return NULL;
	for (; i < paddedlen; i++)
		if (xdr[8 + i] != 0)
			return NULL;
	datalen -= paddedlen;
	p = xdr + 8 + paddedlen;

	if (datalen < 12)
		return NULL;
	ntoken = be32(p);
	p += 4;
	datalen -= 4;
	if (ntoken < 1 || ntoken > AFSTOKEN_MAX)
		return NULL;
	for (i = 0; i < ntoken; i++) {
		uint32_t tl;

		if (datalen < 8)
			return NULL;
		tl = be32(p);
		datalen -= 4;
		paddedlen = (tl + 3) & ~3U;
		if (tl < 20 || tl > datalen || paddedlen > datalen)
			return NULL;
		if (i == 0) {
			*sec_ix = be32(p + 4);
			*toklen = tl - 4;
			first = p + 8;
		}
		datalen -= paddedlen;
		p += 4 + paddedlen;
	}
	return datalen == 0 ? first : NULL;
}

/* rxrpc_preparse_xdr_rxkad()'s length checks; true for a token that makes a key. */
static bool rxkad_checks(const uint8_t *xdr, uint32_t toklen)
{
	uint32_t tktlen;

	if (toklen <= 8 * 4)
		return false;
	tktlen = be32(xdr + 7 * 4);
	if (tktlen > AFSTOKEN_RK_TIX_MAX) {
		rxkad_tix_max++;
		return false;
	}
	if (toklen < 8 * 4 + tktlen) {
		rxkad_overclaim++;
		return false;
	}
	rxkad_accepted++;
	return true;
}

/* rxrpc_preparse_xdr_yfs_rxgk()'s length checks; true for a token that
 * gets past them, which is what makes a key here. */
static bool rxgk_checks(const uint8_t *xdr, uint32_t toklen)
{
	uint32_t raw_keylen, keylen, raw_tktlen, tktlen;

	if (6 * 2 + 2 > toklen / 4)
		return false;
	raw_keylen = be32(xdr + 6 * 2 * 4);
	if (raw_keylen > AFSTOKEN_GK_KEY_MAX) {
		rxgk_key_max++;
		return false;
	}
	keylen = (raw_keylen + 3) & ~3U;
	if ((6 * 2 + 2) * 4 + keylen > toklen)
		return false;
	raw_tktlen = be32(xdr + (6 * 2 + 1) * 4 + keylen);
	if (raw_tktlen > AFSTOKEN_GK_TOKEN_MAX) {
		rxgk_token_max++;
		return false;
	}
	tktlen = (raw_tktlen + 3) & ~3U;
	if ((6 * 2 + 2) * 4 + keylen + tktlen != toklen)
		return false;
	rxgk_past++;
	return true;
}

/*
 * rxrpc_preparse()'s v1 branch.  The version is memcpy()ed into a u32 and
 * the header read as plain u16 and u32 fields: only the XDR format is
 * big-endian, so a host-order token is what gets past the version check
 * on a little-endian host.  The XDR attempt that comes first turns the
 * payload away as not XDR, its first word being the version and not 0.
 */
static bool v1_checks(const uint8_t *data, size_t datalen)
{
	struct v1_header v1;
	uint32_t kver;

	memcpy(&kver, data, sizeof(kver));
	data += sizeof(kver);
	datalen -= sizeof(kver);
	if (kver != 1) {
		v1_kver++;
		return false;
	}
	if (datalen < sizeof(v1))
		BUG("rxrpc_key_install: a v1 token is shorter than its header");
	memcpy(&v1, data, sizeof(v1));
	if (datalen != sizeof(v1) + v1.ticket_length) {
		v1_length++;
		return false;
	}
	if (v1.security_index != 2) {
		v1_security++;
		return false;
	}
	if (v1.ticket_length > AFSTOKEN_RK_TIX_MAX)
		BUG("rxrpc_key_install: a v1 ticket past AFSTOKEN_RK_TIX_MAX");
	v1_accepted++;
	return true;
}

/*
 * The keys and keyrings the model kernel holds.  A keyring is linked into
 * the one it was added to; a token sits in the keyring add_key() named.
 * Clearing a keyring unlinks what is in it, and its quota with them;
 * unlinking the keyring itself leaves them linked to it until the GC gets
 * round to destroying it, so only a clear releases them in time.
 */
#define MODEL_KEYS	512
#define KEY_BASE	1000	/* clear of the negative KEY_SPEC_* ids */

struct model_key {
	int32_t serial;
	int32_t ring;		/* where it is linked */
	bool is_ring;
	bool alive;
	bool revoked;
	bool invalidated;
};
static struct model_key keys[MODEL_KEYS];
static unsigned int nkeys;
static int32_t next_serial = KEY_BASE;
/* What the runs made and sent teardown, so the checks are not vacuous. */
static unsigned int tokens_made, keyrings_made, revoked_keys, unlinked_keys;

static struct model_key *find_key(long serial)
{
	unsigned int i;

	for (i = 0; i < nkeys; i++)
		if (keys[i].serial == (int32_t) serial)
			return &keys[i];
	return NULL;
}

static struct model_key *live_ring(long serial)
{
	struct model_key *k = find_key(serial);

	return k != NULL && k->is_ring && k->alive ? k : NULL;
}

static int32_t new_key(int32_t ring, bool is_ring)
{
	struct model_key *k;

	if (nkeys == MODEL_KEYS)
		BUG("rxrpc_key_install: an op made more keys than the model holds");
	k = &keys[nkeys++];
	memset(k, 0, sizeof(*k));
	k->serial = next_serial++;
	k->ring = ring;
	k->is_ring = is_ring;
	k->alive = true;
	if (is_ring)
		keyrings_made++;
	else
		tokens_made++;
	return k->serial;
}

/* Everything linked into @ring, and into a keyring that goes with it. */
static void drop_links(int32_t ring)
{
	unsigned int i;

	for (i = 0; i < nkeys; i++) {
		if (keys[i].alive && keys[i].ring == ring) {
			keys[i].alive = false;
			if (keys[i].is_ring)
				drop_links(keys[i].serial);
		}
	}
}

static long answer_keyctl(const unsigned long a[6])
{
	struct model_key *k = find_key(a[1]);

	switch (a[0]) {
	case KEYCTL_CLEAR:
		if (live_ring(a[1]) == NULL)
			return -ENOKEY;
		drop_links(k->serial);
		return 0;
	case KEYCTL_UNLINK:
		if (k == NULL || !k->alive)
			return -ENOKEY;
		if (k->ring != (int32_t) a[2])
			return -ENOENT;
		k->alive = false;
		if (!k->is_ring)
			unlinked_keys++;
		return 0;
	case KEYCTL_REVOKE:
		if (k == NULL || !k->alive)
			return -ENOKEY;
		k->revoked = true;
		revoked_keys++;
		return 0;
	case KEYCTL_INVALIDATE:
		if (k == NULL || !k->alive)
			return -ENOKEY;
		k->alive = false;
		k->invalidated = true;
		if (k->is_ring)
			drop_links(k->serial);
		return 0;
	default:
		return -EINVAL;
	}
}

/* The keyring add_key() is to put a token in: one the op made, never the
 * thread keyring, which the child keeps its keys in for life. */
static int32_t token_ring(const unsigned long a[6])
{
	if ((int32_t) a[4] == KEY_SPEC_THREAD_KEYRING)
		BUG("rxrpc_key_install: a key went into the thread keyring");
	if (live_ring(a[4]) == NULL)
		return 0;
	return (int32_t) a[4];
}

/* add_key() and keyctl() stand-in.  A token the arm built to pass its
 * checks, and the empty and server ones, make a key. */
static bool answer_syscall(long number, const unsigned long a[6], long *ret)
{
	const char *type = (const char *) a[0];
	const char *desc = (const char *) a[1];
	const uint8_t *body;
	uint32_t sec_ix, toklen;
	bool accepted = false;
	int32_t ring;

	if (number == __NR_keyctl) {
		*ret = answer_keyctl(a);
		return true;
	}
	if (number != __NR_add_key)
		return false;

	if (strcmp(type, "keyring") == 0) {
		if ((int32_t) a[4] != KEY_SPEC_THREAD_KEYRING)
			BUG("rxrpc_key_install: the op's keyring was not made in the thread keyring");
		*ret = new_key(KEY_SPEC_THREAD_KEYRING, true);
		return true;
	}
	ring = token_ring(a);
	if (ring == 0) {
		*ret = -ENOKEY;
		return true;
	}
	*ret = -EKEYREJECTED;

	if (strncmp(desc, "trinity-rxrpc-v1-", 17) == 0) {
		v1_tokens++;
		accepted = v1_checks((const uint8_t *) a[2], a[3]);
	} else if (strncmp(desc, "trinity-rxrpc-xrxkad-", 21) == 0 ||
		   strncmp(desc, "trinity-rxrpc-xrxgk-", 20) == 0) {
		bool rxkad = strncmp(desc, "trinity-rxrpc-xrxkad-", 21) == 0;

		body = xdr_walk((const uint8_t *) a[2], a[3], &sec_ix, &toklen);
		if (body == NULL)
			BUG("rxrpc_key_install: a ticket arm's token was turned away as not XDR");
		if (rxkad) {
			if (sec_ix != 2)
				BUG("rxrpc_key_install: an rxkad token carried another sec_ix");
			rxkad_tokens++;
			accepted = rxkad_checks(body, toklen);
		} else {
			if (sec_ix != 6)
				BUG("rxrpc_key_install: an rxgk token carried another sec_ix");
			rxgk_tokens++;
			accepted = rxgk_checks(body, toklen);
		}
	} else if (strncmp(desc, "trinity-rxrpc-null-", 19) == 0 ||
		   strcmp(desc, "trinity-rxrpc-probe") == 0 ||
		   strcmp(type, "rxrpc_s") == 0) {
		/* An empty payload is a no-security key, and a server key is
		 * a description and a word's worth of bytes. */
		accepted = true;
	}
	if (accepted)
		*ret = new_key(ring, false);
	return true;
}

/* Where the op leaves the kernel: no key alive, no keyring of its own, and
 * every key it revoked invalidated, so the GC takes it at once and not
 * key_gc_delay later. */
static void check_nothing_left(void)
{
	unsigned int i;

	for (i = 0; i < nkeys; i++) {
		if (keys[i].alive)
			BUG(keys[i].is_ring ?
			    "rxrpc_key_install: the op's keyring outlived it" :
			    "rxrpc_key_install: a key outlived the op");
		if (keys[i].revoked && !keys[i].invalidated)
			BUG("rxrpc_key_install: a revoked key was left for the GC to find");
	}
	nkeys = 0;
}

/* The op in a process of its own, against a kernel with no rxrpc key type:
 * the probe is refused and latches, and the op must still clean up. */
static bool answer_unsupported(long number, const unsigned long a[6], long *ret)
{
	if (number == __NR_add_key && strcmp((const char *) a[0], "rxrpc") == 0) {
		*ret = -ENODEV;
		return true;
	}
	return answer_syscall(number, a, ret);
}

static void unsupported_op_leaves_nothing(void)
{
	static struct childdata child;
	int status;
	pid_t pid;

	pid = fork();
	if (pid < 0)
		BUG("rxrpc_key_install: fork failed");
	if (pid == 0) {
		child.op_type = CHILD_OP_RXRPC_KEY_INSTALL;
		fake_syscall = answer_unsupported;
		(void) rxrpc_key_install(&child);
		fake_syscall = NULL;
		check_nothing_left();
		_exit(nkeys == 0 ? 0 : 1);
	}
	if (waitpid_eintr(pid, &status, 0) != pid || !WIFEXITED(status) ||
	    WEXITSTATUS(status) != 0)
		BUG("rxrpc_key_install: an op that latched unsupported broke the keyring rules, see above");
}

void rxrpc_key_install_self_check(void);
void rxrpc_key_install_self_check(void)
{
	static struct childdata child;
	unsigned int runs;

	child.op_type = CHILD_OP_RXRPC_KEY_INSTALL;
	unsupported_op_leaves_nothing();
	fake_syscall = answer_syscall;
	for (runs = 0; runs < 4096 &&
	     (rxkad_tokens < TOKENS || rxgk_tokens < TOKENS ||
	      v1_tokens < V1_TOKENS); runs++) {
		rxrpc_key_install(&child);
		check_nothing_left();
	}
	fake_syscall = NULL;

	if (rxkad_tokens < TOKENS || rxgk_tokens < TOKENS ||
	    v1_tokens < V1_TOKENS)
		BUG("rxrpc_key_install: too few arm tokens to judge by");
	if (rxkad_tix_max == 0 || rxkad_overclaim == 0 || rxkad_accepted == 0)
		BUG("rxrpc_key_install: an rxkad ticket check went unmet");
	if (rxgk_key_max == 0 || rxgk_token_max == 0 || rxgk_past == 0)
		BUG("rxrpc_key_install: an rxgk length check went unmet");

	/* A quarter of the tokens carry a wrong version, a half a ticket
	 * the header does not describe, and a quarter of the rest a wrong
	 * security index; about 29% reach the allocation and the copy. */
	if (tokens_made == 0 || keyrings_made == 0 || revoked_keys == 0 ||
	    unlinked_keys == 0)
		BUG("rxrpc_key_install: the runs made no key, or sent none to teardown");
	if (v1_kver < V1_TOKENS * 10 / 100 || v1_length < V1_TOKENS * 20 / 100 ||
	    v1_security < V1_TOKENS * 3 / 100 || v1_accepted < V1_TOKENS * 15 / 100) {
		fprintf(stderr, "rxrpc_key_install: v1 tokens %u: version %u, length %u, security index %u, accepted %u\n",
			v1_tokens, v1_kver, v1_length, v1_security, v1_accepted);
		BUG("rxrpc_key_install: a v1 token check went unmet, or too rarely");
	}
}
