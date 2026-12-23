/* Watch-queue notification pipe FDs (pipe2(O_NOTIFICATION_PIPE)). */

#include <errno.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <fcntl.h>

#include "child.h"
#include "fd.h"
#include "objects.h"
#include "owned-fd-ring.h"
#include "random.h"
#include "sanitise.h"
#include "shm.h"
#include "utils.h"

#include "kernel/fcntl.h"
#include "kernel/watch_queue.h"
/*
 * Userspace only reads an O_NOTIFICATION_PIPE pipe: the kernel posts the
 * notification records itself (post_one_notification()), and write() on the
 * other end fails with -EXDEV (pipe_write()).  We expose the read end as the
 * OBJ_FD_WATCH_QUEUE fd and keep the write end alive in peer_fd so the
 * destructor can close the pair atomically — closing the writer alone would
 * race POLLHUP into the read side and (more importantly) leak a write-end fd
 * per regenerate cycle.
 */

#define WATCH_QUEUE_INIT_POOL		4

/*
 * struct watch_notification_filter, which <linux/watch_queue.h> cannot be
 * included to give (see kernel/watch_queue.h), with room for the two
 * filters this file asks for.
 */
struct wq_type_filter {
	__u32 type;
	__u32 info_filter;
	__u32 info_mask;
	__u32 subtype_filter[8];
};

struct wq_filter {
	__u32 nr_filters;
	__u32 reserved;
	struct wq_type_filter filters[2];
};

/* WATCH_TYPE_META and WATCH_TYPE_KEY_NOTIFY, and the watch id of a
 * notification's info word. */
#define WQ_TYPE_META		0
#define WQ_TYPE_KEY_NOTIFY	1
#define WQ_INFO_ID		0x0000ff00

/*
 * A notification pipe has no notes to post a notification into until
 * IOC_WATCH_QUEUE_SET_SIZE gives it some: with none allocated,
 * post_one_notification() (kernel/watch_queue.c) takes its lost path every
 * time, and a watch on it, KEYCTL_WATCH_KEY's say, never posts anything.
 * watch_queue_set_size() takes 1 to 512 notes.  One pipe in four also gets a
 * filter, of a type or two the kernel keeps and a subtype mask that lets
 * some of the key notifications through; watch_queue_set_filter() refuses
 * a reserved word that is not zero, an info_filter bit outside its
 * info_mask, and an info_mask that reaches the record length.  Neither call
 * is fatal when it fails: past the pipe-buffer limit an unprivileged user
 * gets -EPERM for the size.
 */
static void arm_watch_queue(int fd)
{
	(void) ioctl(fd, IOC_WATCH_QUEUE_SET_SIZE,
		     (unsigned long) RAND_RANGE(1, 512));

	if (ONE_IN(4)) {
		struct wq_filter f;
		unsigned int i;

		memset(&f, 0, sizeof(f));
		f.nr_filters = 1 + RAND_BOOL();
		for (i = 0; i < f.nr_filters; i++) {
			f.filters[i].type = i == 0 ? WQ_TYPE_KEY_NOTIFY :
						     WQ_TYPE_META;
			if (RAND_BOOL()) {
				f.filters[i].info_mask = WQ_INFO_ID;
				f.filters[i].info_filter =
					rnd_modulo_u32(256) << 8;
			}
			f.filters[i].subtype_filter[0] =
				1 + rnd_modulo_u32(255);
		}
		(void) ioctl(fd, IOC_WATCH_QUEUE_SET_FILTER, &f);
	}
}

static void watch_queue_destructor(struct object *obj)
{
	struct watch_queueobj *wq = &obj->watch_queueobj;

	if (wq->fd >= 0)
		close(wq->fd);
	if (wq->peer_fd >= 0)
		close(wq->peer_fd);
}

static void watch_queue_dump(struct object *obj, enum obj_scope scope)
{
	struct watch_queueobj *wq = &obj->watch_queueobj;

	output(2, "watch_queue read_fd:%d write_fd:%d scope:%d\n",
		wq->fd, wq->peer_fd, scope);
}

/*
 * A failed pipe2() is non-fatal: the pool just stays smaller, or empty
 * on a kernel built without CONFIG_WATCH_QUEUE.
 */
static int init_watch_queue_fds(void)
{
	struct objhead *head;
	unsigned int opened = 0;
	unsigned int i;

	head = get_objhead(OBJ_GLOBAL, OBJ_FD_WATCH_QUEUE);
	head->destroy = &watch_queue_destructor;
	head->dump = &watch_queue_dump;

	for (i = 0; i < WATCH_QUEUE_INIT_POOL; i++) {
		struct object *obj;
		int pipefd[2];

		if (pipe2(pipefd, O_NOTIFICATION_PIPE | O_CLOEXEC) < 0)
			continue;

		obj = alloc_object();
		if (obj == NULL) {
			close(pipefd[0]);
			close(pipefd[1]);
			return false;
		}
		arm_watch_queue(pipefd[0]);
		obj->watch_queueobj.fd = pipefd[0];
		obj->watch_queueobj.peer_fd = pipefd[1];
		add_object(obj, OBJ_GLOBAL, OBJ_FD_WATCH_QUEUE);
		opened++;
	}

	output(1, "watch_queue: %u of %u opened.\n",
		opened, WATCH_QUEUE_INIT_POOL);

	return true;
}

static int get_rand_watch_queue_fd(void)
{
	if (objects_empty(OBJ_FD_WATCH_QUEUE) == true)
		return -1;

	/*
	 * Versioned slot pick + objpool_check() before the
	 * obj->watch_queueobj.fd deref.  A version-validated object-slot
	 * read guards the lockless reader against a recycled object
	 * (cf. get_rand_socketinfo in fds/sockets.c).  Same OBJ_GLOBAL
	 * lockless-reader UAF window:
	 * between the lockless slot pick and the consumer's read of
	 * the watch_queue fd routed into ioctl/read via the fd_provider .get callback,
	 * the parent can destroy the obj; release_obj() zeroes the chunk
	 * and routes it through deferred-free, so the stale slot pointer
	 * can read a zeroed or recycled chunk.
	 */
	for (int i = 0; i < 1000; i++) {
		struct object *obj;
		int fd;

		obj = get_random_object(OBJ_FD_WATCH_QUEUE, OBJ_GLOBAL);
		if (!objpool_check(obj, OBJ_FD_WATCH_QUEUE))
			continue;

		fd = obj->watch_queueobj.fd;
		if (fd < 0)
			continue;

		return fd;
	}

	return -1;
}

/*
 * Periodic child-tick top-up.  See the block comment above
 * epoll_try_replenish() (fds/epoll.c) for the general contract.
 * Both ends go into the ring: closing the write end EOFs the
 * notification pipe, and add_object() from child context is a no-op -- the
 * ring is the only viable owner here.  Non-fatal on failure; kernels
 * without CONFIG_WATCH_QUEUE just get a no-op.
 */
static void watch_queue_try_replenish(unsigned int budget)
{
	/* Not reached from fork grandchildren; this_child() returns the child's own slot. */
	struct childdata *child = this_child();
	unsigned int i;
	/*
	 * See the block comment above memfd_try_replenish() (fds/memfd.c) for
	 * the rationale.  child_fd_ring_push() is a shared, pure-overwrite
	 * hint cache -- it does not own the fds it evicts.  We push both
	 * pipe ends per tick, so every pair past live_fds's
	 * CHILD_FD_RING_SIZE-slot window would leak (kernel pipe-page +
	 * notification-buffer pages) for the child's life.  Keep a
	 * per-child MAX_OWNED_FDS-slot ring of the pipe fds WE created and
	 * close the one that ages out before reusing its slot.
	 */
	static struct owned_fd_ring created_fds;

	if (child == NULL)
		return;

	for (i = 0; i < budget; i++) {
		int pipefd[2];

		if (pipe2(pipefd, O_NOTIFICATION_PIPE | O_CLOEXEC) < 0)
			return;

		arm_watch_queue(pipefd[0]);
		owned_fd_ring_record(&created_fds, pipefd[0]);
		owned_fd_ring_record(&created_fds, pipefd[1]);

		child_fd_ring_push(&child->live_fds, pipefd[0]);
		child_fd_ring_push(&child->live_fds, pipefd[1]);
	}
}

static const struct fd_provider watch_queue_fd_provider = {
	.name = "watch_queue",
	.objtype = OBJ_FD_WATCH_QUEUE,
	.enabled = true,
	.init = &init_watch_queue_fds,
	.get = &get_rand_watch_queue_fd,
	.try_replenish = &watch_queue_try_replenish,
};

REG_FD_PROV(watch_queue_fd_provider);
