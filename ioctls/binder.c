/*
 * /dev/binder ioctls, from the uapi <linux/android/binder.h>, with
 * fallbacks for the later requests (include/kernel/binder.h).  The BR_ and
 * BC_ codes are binder protocol words, not ioctl requests, and the driver
 * answers them -EINVAL.
 */
#ifdef USE_BINDER
#include <stdbool.h>
#include <string.h>

#include "kernel/binder.h"

#include "ioctls.h"
#include "random.h"
#include "rnd.h"
#include "sanitise.h"
#include "syscall.h"
#include "utils.h"

static const struct ioctl binder_ioctls[] = {
	IOCTL(BINDER_WRITE_READ),
	IOCTL(BINDER_SET_IDLE_TIMEOUT),
	IOCTL(BINDER_SET_MAX_THREADS),
	IOCTL(BINDER_SET_IDLE_PRIORITY),
	IOCTL(BINDER_SET_CONTEXT_MGR),
	IOCTL(BINDER_THREAD_EXIT),
	IOCTL(BINDER_VERSION),
	IOCTL(BINDER_GET_NODE_DEBUG_INFO),
	IOCTL(BINDER_GET_NODE_INFO_FOR_REF),
	IOCTL(BINDER_SET_CONTEXT_MGR_EXT),
	IOCTL(BINDER_FREEZE),
	IOCTL(BINDER_GET_FROZEN_INFO),
	IOCTL(BINDER_ENABLE_ONEWAY_SPAM_DETECTION),
	IOCTL(BINDER_GET_EXTENDED_ERROR),

	IOCTL(BR_ERROR),
	IOCTL(BR_OK),
	IOCTL(BR_TRANSACTION),
	IOCTL(BR_REPLY),
	IOCTL(BR_ACQUIRE_RESULT),
	IOCTL(BR_DEAD_REPLY),
	IOCTL(BR_TRANSACTION_COMPLETE),
	IOCTL(BR_INCREFS),
	IOCTL(BR_ACQUIRE),
	IOCTL(BR_RELEASE),
	IOCTL(BR_DECREFS),
	IOCTL(BR_ATTEMPT_ACQUIRE),
	IOCTL(BR_NOOP),
	IOCTL(BR_SPAWN_LOOPER),
	IOCTL(BR_FINISHED),
	IOCTL(BR_DEAD_BINDER),
	IOCTL(BR_CLEAR_DEATH_NOTIFICATION_DONE),
	IOCTL(BR_FAILED_REPLY),

	IOCTL(BC_TRANSACTION),
	IOCTL(BC_REPLY),
	IOCTL(BC_ACQUIRE_RESULT),
	IOCTL(BC_FREE_BUFFER),
	IOCTL(BC_INCREFS),
	IOCTL(BC_ACQUIRE),
	IOCTL(BC_RELEASE),
	IOCTL(BC_DECREFS),
	IOCTL(BC_INCREFS_DONE),
	IOCTL(BC_ACQUIRE_DONE),
	IOCTL(BC_ATTEMPT_ACQUIRE),
	IOCTL(BC_REGISTER_LOOPER),
	IOCTL(BC_ENTER_LOOPER),
	IOCTL(BC_EXIT_LOOPER),
	IOCTL(BC_REQUEST_DEATH_NOTIFICATION),
	IOCTL(BC_CLEAR_DEATH_NOTIFICATION),
	IOCTL(BC_DEAD_BINDER_DONE),
};

/* The magic of the BINDER_* requests; the BR_ and BC_ words carry 'r' and 'c'. */
#define BINDER_IOCTL_TYPE	'b'

/*
 * The commands binder_thread_write() takes without ending the write, which
 * it does with -EINVAL for BC_ATTEMPT_ACQUIRE and BC_ACQUIRE_RESULT.  Each is
 * followed by the _IOC_SIZE bytes of its payload, and one that names a ref
 * or a target starts with the handle.
 */
static const struct {
	unsigned int cmd;
	bool handle;
} binder_write_cmds[] = {
	{ BC_ENTER_LOOPER, false },
	{ BC_REGISTER_LOOPER, false },
	{ BC_EXIT_LOOPER, false },
	{ BC_INCREFS, true },
	{ BC_ACQUIRE, true },
	{ BC_RELEASE, true },
	{ BC_DECREFS, true },
	{ BC_REQUEST_DEATH_NOTIFICATION, true },
	{ BC_CLEAR_DEATH_NOTIFICATION, true },
	{ BC_INCREFS_DONE, false },
	{ BC_ACQUIRE_DONE, false },
	{ BC_FREE_BUFFER, false },
	{ BC_DEAD_BINDER_DONE, false },
	{ BC_TRANSACTION, true },
	{ BC_REPLY, true },
};

/* Four commands of the largest payload, a struct binder_transaction_data. */
#define BINDER_WRITE_MAX	512
#define BINDER_READ_MAX		256

/*
 * BINDER_WRITE_READ with a write buffer of a few commands for
 * binder_thread_write(), which a random struct never reaches: its pointer is
 * not memory.  A handle is 0, the context manager, or one of the first few a
 * process is given.  binder_thread_read() waits for work when there is none,
 * until a signal ends it, so a read buffer goes only with a write that ends
 * in a transaction or a reply: those leave the thread an error to read back
 * at once, and a transaction stops the write, so it is the last command.
 */
static void sanitise_binder_write_read(struct syscallrecord *rec)
{
	struct binder_write_read *bwr;
	unsigned char *buf, *p;
	unsigned int cmd = 0, n, i;

	bwr = get_writable_struct(sizeof(*bwr));
	buf = get_writable_struct(BINDER_WRITE_MAX);
	if (bwr == NULL || buf == NULL)
		return;
	memset(bwr, 0, sizeof(*bwr));

	p = buf;
	n = 1 + rnd_modulo_u32(4);
	for (i = 0; i < n && cmd != BC_TRANSACTION && cmd != BC_REPLY; i++) {
		const unsigned int pick = rnd_modulo_u32(ARRAY_SIZE(binder_write_cmds));
		const size_t size = _IOC_SIZE(binder_write_cmds[pick].cmd);

		cmd = binder_write_cmds[pick].cmd;
		memcpy(p, &cmd, sizeof(cmd));
		p += sizeof(cmd);
		generate_rand_bytes(p, size);
		if (binder_write_cmds[pick].handle) {
			const __u32 handle = rnd_modulo_u32(4);

			memcpy(p, &handle, sizeof(handle));
		}
		p += size;
	}
	bwr->write_size = p - buf;
	bwr->write_buffer = (uintptr_t) buf;

	if (cmd == BC_TRANSACTION || cmd == BC_REPLY) {
		void *reply = get_writable_struct(BINDER_READ_MAX);

		if (reply != NULL) {
			bwr->read_size = BINDER_READ_MAX;
			bwr->read_buffer = (uintptr_t) reply;
		}
	}
	rec->a3 = (unsigned long) bwr;
}

/*
 * The table ends with the protocol words, 35 behind the 14 requests, so a
 * draw at random is a word seven times in ten and every one of them is
 * answered -EINVAL by binder_ioctl()'s default arm.  Keep one word in
 * sixteen to reach it, and trade the rest for a request.
 */
static void binder_sanitise(const struct ioctl_group *grp,
			    struct syscallrecord *rec)
{
	pick_random_ioctl(grp, rec);

	if (_IOC_TYPE(rec->a2) != BINDER_IOCTL_TYPE && !ONE_IN(16)) {
		do
			rec->a2 = grp->ioctls[rnd_modulo_u32(grp->ioctls_cnt)].request;
		while (_IOC_TYPE(rec->a2) != BINDER_IOCTL_TYPE);
		rec->a3 = ioctl_arg_for_request(grp, (int) rec->a1, rec->a2);
	}

	if (rec->a2 == BINDER_WRITE_READ)
		sanitise_binder_write_read(rec);
}

static const char *const binder_miscdevs[] = {
	"binder",
};

static const struct ioctl_group binder_grp = {
	.devtype = DEV_MISC,
	.devs = binder_miscdevs,
	.devs_cnt = ARRAY_SIZE(binder_miscdevs),
	.sanitise = binder_sanitise,
	.ioctls = binder_ioctls,
	.ioctls_cnt = ARRAY_SIZE(binder_ioctls),
};

REG_IOCTL_GROUP(binder_grp)
#endif
