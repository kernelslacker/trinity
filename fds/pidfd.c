/* pidfd FD provider. */

#include <errno.h>
#include <sys/syscall.h>
#include <fcntl.h>
#include <unistd.h>

#include "child-api.h"
#include "syscall-gate.h"
#include "fd-event.h"
#include "fd.h"
#include "objects.h"
#include "params.h"
#include "pids.h"
#include "random.h"
#include "rnd.h"
#include "sanitise.h"
#include "shm.h"
#include "trinity.h"
#include "utils.h"

#include "kernel/pidfd.h"

static void pidfd_dump(struct object *obj, enum obj_scope scope)
{
	struct pidfdobj *po = &obj->pidfdobj;

	output(2, "pidfd fd:%d pid:%d scope:%d\n",
		po->fd, po->pid, scope);
}

static int open_pidfd(pid_t pid, unsigned int flags)
{
#ifdef __NR_pidfd_open
	return trinity_raw_syscall(__NR_pidfd_open, pid, flags);
#else
	errno = ENOSYS;
	return -1;
#endif
}

static int init_pidfd_fds(void)
{
	struct objhead *head;
	struct object *obj;
	int fd;

	head = get_objhead(OBJ_GLOBAL, OBJ_FD_PIDFD);
	head->destroy = &close_fd_destructor;
	head->dump = &pidfd_dump;
	/*
	 * pidfdobj holds only scalars, so the OBJ_GLOBAL pool's contents
	 * stay valid across fork/COW and cross-process reads are safe.
	 */

	/* Children haven't been forked yet at init time, so only pid 1
	 * is available. */
	fd = open_pidfd(1, 0);
	if (fd >= 0) {
		obj = alloc_object();
		if (obj == NULL) {
			close(fd);
			return false;
		}
		obj->pidfdobj.fd = fd;
		obj->pidfdobj.pid = 1;
		add_object(obj, OBJ_GLOBAL, OBJ_FD_PIDFD);
	}

	return fd >= 0;
}

static int get_rand_pidfd(void)
{
	int stale = -1;

	if (objects_empty(OBJ_FD_PIDFD) == true)
		return -1;

	/*
	 * A post-deref fcntl(F_GETFD) probe catches a pidfd this child has
	 * since closed; notify_child_fd_closed() drops it from the fd
	 * snapshots, not from the pool.  The pool holds the one pidfd
	 * opened at init, so a re-pick after a stale draw lands on it
	 * again: tell the parent once, and a few draws are all a pool
	 * that has grown needs.
	 */
	for (int i = 0; i < 4; i++) {
		struct object *obj;
		int fd;

		obj = get_random_object(OBJ_FD_PIDFD, OBJ_GLOBAL);
		if (!objpool_check(obj, OBJ_FD_PIDFD))
			continue;

		fd = obj->pidfdobj.fd;
		if (fd < 0 || fd == stale)
			continue;

		if (fcntl(fd, F_GETFD) < 0) {
			/* Not reached from fork grandchildren; this_child() returns the child's own slot. */
			struct childdata *child = this_child();

			/* Publish the stale fd to the parent and drop the
			 * local snapshots.  get_rand_pidfd() runs in child
			 * context (called from arg-generation), so
			 * this_child() resolves the producing child here.
			 * The live_fds ring eviction inside the helper
			 * keeps the same fd from being re-picked through
			 * the live-fd cache on the next syscall. */
			if (child != NULL)
				notify_child_fd_closed(child, fd);
			stale = fd;
			continue;
		}

		return fd;
	}

	return -1;
}

static const struct fd_provider pidfd_fd_provider = {
	.name = "pidfd",
	.objtype = OBJ_FD_PIDFD,
	.enabled = true,
	.init = &init_pidfd_fds,
	.get = &get_rand_pidfd,
	/*
	 * pidfd_poll() returns ready only when the referenced task exits;
	 * for a long-running target, ep_item_poll parks on the task's
	 * exit waitqueue with no bound.  Bar from epoll/select/poll watch
	 * sets; direct waitid()/pidfd_send_signal() remains available.
	 */
	.poll_can_block = true,
};

REG_FD_PROV(pidfd_fd_provider);

