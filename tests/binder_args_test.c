/*
 * Self-check for what the binder sanitiser (ioctls/binder.c) sends.
 * binder_ioctl() answers -EINVAL to the BR_ and BC_ protocol words, which
 * are not ioctl requests, and takes BINDER_WRITE_READ's struct to
 * binder_thread_write(), which walks the write buffer a command word and the
 * payload its _IOC_SIZE names at a time, and then to binder_thread_read(),
 * which waits for work when there is none, until a signal ends it.  A write
 * that ends in a transaction or a reply leaves its own thread an error to
 * read back, and any other leaves nothing, so only that one is followed by a
 * read.
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <linux/ioctl.h>

#include "debug.h"		/* BUG */
#include "fake_ioctls.h"
#include "ioctls.h"		/* struct ioctl_group */
#include "rnd.h"		/* rnd_state */
#include "sanitise.h"		/* writable pool */
#include "syscall.h"		/* struct syscallrecord */
#include "utils-macros.h"	/* ARRAY_SIZE */

#ifdef USE_BINDER
#include "kernel/binder.h"

#define ROUNDS		4000
#define BINDER_TYPE	'b'

/* The commands binder_thread_write() takes without ending the write: it
 * answers BC_ATTEMPT_ACQUIRE and BC_ACQUIRE_RESULT with -EINVAL. */
static const unsigned int taken[] = {
	BC_TRANSACTION, BC_REPLY, BC_FREE_BUFFER, BC_INCREFS, BC_ACQUIRE,
	BC_RELEASE, BC_DECREFS, BC_INCREFS_DONE, BC_ACQUIRE_DONE,
	BC_REGISTER_LOOPER, BC_ENTER_LOOPER, BC_EXIT_LOOPER,
	BC_REQUEST_DEATH_NOTIFICATION, BC_CLEAR_DEATH_NOTIFICATION,
	BC_DEAD_BINDER_DONE,
};

static const struct ioctl_group *binder_group(void)
{
	const struct ioctl_group *const *grps;
	unsigned int n, g;
	size_t i;

	grps = fake_ioctl_groups(&n);
	for (g = 0; g < n; g++)
		for (i = 0; i < grps[g]->ioctls_cnt; i++)
			if (grps[g]->ioctls[i].request == BINDER_WRITE_READ)
				return grps[g];
	BUG("binder args: the binder group is not linked");
}

static void sanitise(const struct ioctl_group *grp, struct syscallrecord *rec,
		     unsigned long request)
{
	memset(rec, 0, sizeof(*rec));
	fake_ioctl_request = request;
	grp->sanitise(grp, rec);
}

/* The table ends with 35 protocol words behind the 14 requests, so a draw at
 * random is a request three times in ten.  A word is kept one call in
 * sixteen, to reach binder_ioctl()'s default arm, and every other word is
 * traded for a request. */
static void words_are_one_in_sixteen(const struct ioctl_group *grp)
{
	static struct syscallrecord rec;
	unsigned int i, words = 0, kinds = 0;
	bool seen[16] = { false };

	for (i = 0; i < ROUNDS; i++) {
		sanitise(grp, &rec, BC_ENTER_LOOPER);
		if (_IOC_TYPE(rec.a2) != BINDER_TYPE) {
			if (rec.a2 != BC_ENTER_LOOPER)
				BUG("binder args: a word was traded for another word");
			words++;
			continue;
		}
		if (_IOC_NR(rec.a2) < ARRAY_SIZE(seen) && !seen[_IOC_NR(rec.a2)]) {
			seen[_IOC_NR(rec.a2)] = true;
			kinds++;
		}
	}
	if (words < ROUNDS * 4 / 100 || words > ROUNDS * 9 / 100) {
		fprintf(stderr, "%u of %d draws kept a word\n", words, ROUNDS);
		BUG("binder args: the protocol words are not one draw in sixteen");
	}
	if (kinds < 10) {
		fprintf(stderr, "%u kinds of request\n", kinds);
		BUG("binder args: a word is traded for the same few requests");
	}
}

/* binder_thread_write()'s walk of a write buffer.  Returns the last command
 * it reads, or 0 for a buffer that does not end where its size says. */
static unsigned int last_command(const unsigned char *buf, size_t size,
				 bool seen[ARRAY_SIZE(taken)],
				 unsigned int *handle_zero)
{
	unsigned int cmd = 0;
	size_t off = 0;

	while (off < size) {
		unsigned int handle, i;

		if (size - off < sizeof(cmd))
			return 0;
		memcpy(&cmd, buf + off, sizeof(cmd));
		off += sizeof(cmd);
		for (i = 0; i < ARRAY_SIZE(taken) && taken[i] != cmd; i++)
			;
		if (i == ARRAY_SIZE(taken))
			return 0;
		seen[i] = true;
		if (size - off < _IOC_SIZE(cmd))
			return 0;
		/* Each command that names a ref, a transaction's target too,
		 * starts with a handle. */
		if (cmd == BC_INCREFS || cmd == BC_ACQUIRE || cmd == BC_RELEASE ||
		    cmd == BC_DECREFS || cmd == BC_REQUEST_DEATH_NOTIFICATION ||
		    cmd == BC_CLEAR_DEATH_NOTIFICATION ||
		    cmd == BC_TRANSACTION || cmd == BC_REPLY) {
			memcpy(&handle, buf + off, sizeof(handle));
			if (handle > 3)
				BUG("binder args: a handle no process has been given");
			*handle_zero += handle == 0;
		}
		off += _IOC_SIZE(cmd);
		if ((cmd == BC_TRANSACTION || cmd == BC_REPLY) && off != size)
			BUG("binder args: a command follows a transaction, which ends the write");
	}
	return cmd;
}

static void write_read_builds_a_stream(const struct ioctl_group *grp)
{
	static struct syscallrecord rec;
	bool seen[ARRAY_SIZE(taken)] = { false };
	unsigned int i, reads = 0, handle_zero = 0;

	for (i = 0; i < ROUNDS; i++) {
		const struct binder_write_read *bwr;
		unsigned int last;

		sanitise(grp, &rec, BINDER_WRITE_READ);
		if (rec.a3 == FAKE_IOCTL_JUNK_ARG ||
		    !range_in_writable_pool(rec.a3, sizeof(*bwr)))
			BUG("binder args: BINDER_WRITE_READ got no struct");
		bwr = (const struct binder_write_read *) rec.a3;
		if (bwr->write_consumed != 0 || bwr->read_consumed != 0)
			BUG("binder args: a consumed count is not zero");
		if (bwr->write_size == 0 ||
		    !range_in_writable_pool(bwr->write_buffer, bwr->write_size))
			BUG("binder args: the write buffer is empty or not in the pool");
		last = last_command((const unsigned char *) (uintptr_t) bwr->write_buffer,
				    bwr->write_size, seen, &handle_zero);
		if (last == 0)
			BUG("binder args: the write buffer is not a run of commands");
		if (bwr->read_size == 0)
			continue;
		if (!range_in_writable_pool(bwr->read_buffer, bwr->read_size))
			BUG("binder args: the read buffer is not in the pool");
		if (last != BC_TRANSACTION && last != BC_REPLY)
			BUG("binder args: a read follows a write that leaves nothing to read");
		reads++;
	}
	for (i = 0; i < ARRAY_SIZE(taken); i++)
		if (!seen[i]) {
			fprintf(stderr, "command %#x\n", taken[i]);
			BUG("binder args: a command is never written");
		}
	if (reads == 0)
		BUG("binder args: no write is followed by a read");
	if (handle_zero == 0)
		BUG("binder args: no command names handle 0");
}

void binder_args_self_check(void);
void binder_args_self_check(void)
{
	const struct ioctl_group *grp = binder_group();
	uint64_t rng = rnd_state;

	if (get_writable_struct(1) == NULL)
		writable_pool_init();

	words_are_one_in_sixteen(grp);
	write_read_builds_a_stream(grp);

	rnd_state = rng;
}

#else  /* !USE_BINDER */

void binder_args_self_check(void);
void binder_args_self_check(void)
{
}

#endif /* USE_BINDER */
