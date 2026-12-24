/*
 * SYSCALL_DEFINE2(mq_notify, mqd_t, mqdes, const struct sigevent __user *, u_notification)
 */
#include <mqueue.h>
#include <signal.h>
#include <string.h>
#include <sys/socket.h>
#include "net.h"
#include "random.h"
#include "rnd.h"
#include "sanitise.h"
#include "shm.h"
#include "stats_ring.h"
#include "trinity.h"
#include "utils.h"

/* <linux/mqueue.h> has it, but its struct mq_attr clashes with libc's. */
#ifndef NOTIFY_COOKIE_LEN
#define NOTIFY_COOKIE_LEN	32
#endif

/*
 * The socket this child's last mq_notify named for a SIGEV_THREAD
 * notification, -1 for none: process memory, which no sibling can write,
 * and the call's post handler runs before the next sanitise does.
 */
static int thread_sock = -1;

static void sanitise_mq_notify(struct syscallrecord *rec)
{
	struct sigevent *sev;
	int fd;

	thread_sock = -1;

	/* Half the time pass NULL to deregister notification. */
	if (RAND_BOOL()) {
		rec->a2 = 0;
		return;
	}

	sev = (struct sigevent *) get_writable_address(sizeof(*sev));
	if (sev == NULL)
		return;
	memset(sev, 0, sizeof(*sev));

	switch (rnd_modulo_u32(3)) {
	case 0:
		sev->sigev_notify = SIGEV_NONE;
		break;
	case 1:
		sev->sigev_notify = SIGEV_SIGNAL;
		sev->sigev_signo = 1 + (rnd_modulo_u32(31));
		break;
	default:
		/*
		 * do_mq_notify() copies the cookie from sival_ptr before it
		 * looks at the socket, then attaches it to the AF_NETLINK
		 * socket sigev_signo names (netlink_getsockbyfd(),
		 * netlink_attachskb()).  One in eight keeps a signal number,
		 * for the lookup's refusals.  The cookie comes from the call's
		 * pool, the low one for a compat call, whose kernel reads
		 * sival_ptr's low 32 bits.
		 */
		sev->sigev_notify = SIGEV_THREAD;
		sev->sigev_value.sival_ptr = get_writable_address(NOTIFY_COOKIE_LEN);
		fd = -1;
		if (!ONE_IN(8))
			fd = get_rand_socket_fd_of_triplet(proto_netlink.valid_triplets,
							   proto_netlink.nr_triplets);
		sev->sigev_signo = fd >= 0 ? fd : 1 + (int) rnd_modulo_u32(31);
		thread_sock = fd;
		break;
	}
	sigevent_for_abi(rec, sev);

	rec->a2 = (unsigned long) sev;

	avoid_shared_buffer_inout(&rec->a2, sizeof(struct sigevent));
}

static void post_mq_notify(struct syscallrecord *rec)
{
	unsigned long a1 = rec->a1;

	/*
	 * A successful mq_notify with a non-NULL sevp installs a
	 * notification subscription on the message queue underlying mqdes.
	 * The subscription persists on the queue until it is explicitly
	 * removed (mq_notify with sevp=NULL on the same mqdes) or the queue
	 * itself is destroyed.  The OBJ_FD_MQ pool is OBJ_GLOBAL: queues
	 * are seeded once at init by fds/mq.c and outlive every child, so
	 * unregistered notifications accumulate on those queues for the
	 * full duration of the run.  Mirror the IPC_RMID-in-post pattern
	 * from semget/msgget and the cleanup post handler from
	 * inotify_add_watch: on a successful registering call, issue the
	 * matching deregister so the kernel state does not leak.
	 *
	 * sevp==NULL was already a deregistration; nothing to undo.  Read
	 * rec->a2 at post time without a snapshot: a sibling stomp could
	 * either flip a real registration into a skipped cleanup or trigger
	 * a redundant deregister, both bounded outcomes that do not warrant
	 * the extra post_state plumbing.
	 */
	if (rec->retval != 0)
		return;
	if (rec->a2 == 0)
		return;

	/*
	 * mqdes is an int fd in rec->a1.  looks_like_corrupted_ptr is the
	 * wrong shape here (fds and pointers share no value range), so do
	 * an explicit fd-sanity check: reject negative values and anything
	 * with high bits set, which is the pointer-scribble signature.  PID
	 * scribbles into the small-int fd range are not detectable here,
	 * but the kernel bounces those with EBADF.
	 */
	if ((long) a1 < 0 || a1 >= 0x10000UL) {
		outputerr("post_mq_notify: rejected suspicious mqdes=%lu (pid-scribbled?)\n",
			  a1);
		post_handler_corrupt_ptr_bump_at(rec, NULL,
						 CORRUPT_PTR_SITE_MQ_NOTIFY);
		return;
	}

	mq_notify((int) a1, NULL);

	/*
	 * The registration charged its cookie to the socket, and the
	 * deregistration above, or a message that woke it first, queued it
	 * there (remove_notification(), __do_notify()): take one message
	 * back off, so a pooled socket nobody reads does not fill and stall
	 * every later SIGEV_THREAD call in netlink_attachskb() until the
	 * alarm.  Nothing may be queued, if another read took it first.
	 */
	if (thread_sock >= 0) {
		char cookie[NOTIFY_COOKIE_LEN];

		recv(thread_sock, cookie, sizeof(cookie), MSG_DONTWAIT);
	}
}

struct syscallentry syscall_mq_notify = {
	.name = "mq_notify",
	.group = GROUP_IPC,
	.num_args = 2,
	.argtype = { [0] = ARG_FD_MQ, [1] = ARG_ADDRESS },
	.argname = { [0] = "mqdes", [1] = "u_notification" },
	.flags = NEED_ALARM | REEXEC_SANITISE_OK,
	.sanitise = sanitise_mq_notify,
	.post = post_mq_notify,
	.rettype = RET_ZERO_SUCCESS,
};
