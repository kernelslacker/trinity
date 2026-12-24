/*
 * Self-check for how the post handlers pool and retire the descriptors a
 * call returns, run as shipped against a fake object pool: dup, dup2, dup3,
 * fcntl(F_DUPFD*), pidfd_getfd, the socket producers, the open family, the
 * pidfs namespace getters, bpf's BPF_PROG_STREAM_OPEN, the typed producers,
 * open_tree, epoll_create, fsopen, fspick, io_uring_setup, pidfd_open and
 * signalfd, close and close_range, and the key serials keyctl pools.
 * Whatever object a number held is retired, copy pooled or not, and a
 * retire never closes the number.
 */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <linux/gpio.h>

#include "arg_coupling.h"	/* validate_arg_coupling */
#include "bpf.h"		/* BPF_PROG_STREAM_OPEN */
#include "fake_objects.h"	/* fake_get_objhead */
#include "syscalls/bpf-internal.h"	/* post_bpf_prog_load */
#include "child.h"
#include "debug.h"		/* BUG */
#include "fake_ioctls.h"	/* fake_ioctl_group */
#include "fd.h"			/* lowest_protected_fd_in_range */
#include "fd-event.h"		/* notify_child_fd_closed */
#include "ioctls.h"		/* struct ioctl_group */
#include "kcov-shared.h"	/* kcov_shm */
#include "net.h"		/* TRINITY_PF_MAX */
#include "objects.h"
#include "pathnames.h"		/* get_testfile_path */
#include "publish_resource.h"
#include "rnd.h"		/* rnd_seed */
#include "sanitise.h"		/* get_pid */
#include "shm.h"
#include "syscall.h"		/* struct syscallrecord */
#include "syscall-internal.h"	/* register_returned_fd */
#include "syscalls/syscalls.h"	/* syscall_dup, syscall_close, ... */
#include "unblocker.h"		/* accept_unblocker_fire */
#include "utils.h"		/* waitpid_eintr */
#include "utils-macros.h"	/* ARRAY_SIZE */

#include "kernel/fcntl.h"	/* F_DUPFD_CLOEXEC */
#include "kernel/keyctl.h"	/* KEY_SPEC_BPF_KEYRING, ... */
#include "kernel/nsfs.h"	/* NS_GET_NSTYPE */
#include "kernel/socket.h"	/* SOCK_NONBLOCK */

extern struct childdata *fake_this_child;	/* fake_shm.c */

/* The ctime-rule seams of ctime_rule_test.c. */
enum fake_ctime_rule { FAKE_CTIME_REAL, FAKE_CTIME_HOLDS, FAKE_CTIME_FAILS };
extern enum fake_ctime_rule fake_ctime_rule;
extern struct timespec fake_ctime_refuse_upto;
extern bool fake_mnt_ids;
extern bool fake_no_mnt_id;
extern struct object *(*fake_find_object_by_fd)(int fd);	/* fake_fds.c */
extern struct object *(*fake_find_local_object_by_fd)(enum objecttype type,
						       int fd);	/* fake_objects.c */
extern const void *post_state_disowned;	/* post_oracle_test.c */
extern bool fake_rand_bitmask_draws;	/* genl_ops_test.c */
extern bool stomps_expected;		/* post_oracle_test.c */
extern bool (*fake_syscall)(long number, const unsigned long a[6],
			    long *ret);	/* landlock_test.c */
extern const struct ioctl_group *fake_linked_ioctl_group;	/* ioctl_sanitise_test.c */
extern struct object *(*fake_publish_resource)(enum objecttype type,
					       unsigned long id,
					       const struct resource_meta *meta);	/* landlock_test.c */

/* Numbers no fd table in the test holds, so the post handlers' fstat()
 * oracle finds nothing to compare. */
#define SRC		90001
#define NEW		90002
#define KCOV_FD		90100
#define KCOV_CMP_FD	90101

#define POOL_MAX	64
#define LOG_MAX		8	/* closes and range closes a case can log */

struct pool_entry {
	bool used;
	bool local;
	bool stale;		/* the object predates the call */
	int fd;
	struct object obj;
};

static struct pool_entry pool[POOL_MAX];
static struct childdata fake_child;

/* What the fakes saw. */
static unsigned int published;
static unsigned int retires;
static int retired_fd;
static unsigned int closes;
static int closed_fds[LOG_MAX];
static unsigned int range_retires;
static unsigned int range_retired_lo;
static unsigned int range_retired_hi;
static unsigned int range_closes;
static int closed_lo[LOG_MAX];
static int closed_hi[LOG_MAX];
static unsigned int global_removes;
static unsigned int destroys;
static int destroyed_fds[POOL_MAX];	/* in the order destroyed */
static enum obj_scope destroyed_scope;
static enum objecttype destroyed_type;

/* The slot_version the next object the fake pool stamps gets, as the real
 * pool's per-type counter does: older objects carry smaller ones. */
static unsigned int fake_versions;

/* The pool head carries no destructor, as a type whose provider never ran
 * leaves it. */
static bool no_destructor;

/* destroy_object() closes the number the object holds, as the head's
 * destructor does. */
static bool destroy_closes;

/* A type publish_resource() does not route: it returns NULL for it. */
static enum objecttype unrouted;

static unsigned int failed;

static void check(const char *what, const char *case_name, bool ok)
{
	if (ok)
		return;
	fprintf(stderr, "fd pool: %s: %s\n", case_name, what);
	failed++;
}

static void pool_add(bool local, int fd, enum objecttype type)
{
	unsigned int i;

	for (i = 0; i < POOL_MAX; i++) {
		struct pool_entry *e = &pool[i];

		if (e->used)
			continue;
		memset(e, 0, sizeof(*e));
		e->used = true;
		e->local = local;
		e->fd = fd;
		e->obj.obj_type = type;
		if (type == OBJ_FD_TESTFILE)
			e->obj.testfileobj.fd = fd;
		e->obj.slot_version = ++fake_versions;
		e->stale = true;
		return;
	}
	BUG("fd pool: the fake pool is full");
}

static struct pool_entry *pool_find(int fd, enum objecttype type)
{
	unsigned int i;

	for (i = 0; i < POOL_MAX; i++) {
		if (pool[i].used && pool[i].fd == fd &&
		    pool[i].obj.obj_type == type)
			return &pool[i];
	}
	return NULL;
}

static unsigned int pool_count(int fd)
{
	unsigned int i, n = 0;

	for (i = 0; i < POOL_MAX; i++) {
		if (pool[i].used && pool[i].fd == fd)
			n++;
	}
	return n;
}

/* How many local objects of @type the pool holds. */
static unsigned int pool_local_count(enum objecttype type)
{
	unsigned int i, n = 0;

	for (i = 0; i < POOL_MAX; i++) {
		if (pool[i].used && pool[i].local && pool[i].obj.obj_type == type)
			n++;
	}
	return n;
}

static struct object *fake_lookup(int fd)
{
	unsigned int i;

	for (i = 0; i < POOL_MAX; i++) {
		if (pool[i].used && pool[i].fd == fd)
			return &pool[i].obj;
	}
	return NULL;
}

/* The publish_resource() of these cases, hooked through landlock_test.c's
 * wrap while they run: the object goes into the fake pool. */
static struct object *pool_publish_resource(enum objecttype type,
					    unsigned long id,
					    const struct resource_meta *meta)
{
	unsigned int i;

	if (type == unrouted)
		return NULL;

	for (i = 0; i < POOL_MAX; i++) {
		struct pool_entry *e = &pool[i];

		if (e->used)
			continue;
		memset(e, 0, sizeof(*e));
		e->used = true;
		e->local = true;
		e->fd = (int) id;
		e->obj.obj_type = type;
		if (type == OBJ_FD_TESTFILE)
			e->obj.testfileobj.fd = (int) id;
		/* The one piece of the metadata the real one stamps that a case
		 * reads back: the type of a map or a program. */
		if (type == OBJ_FD_BPF_MAP && meta != NULL)
			e->obj.bpfobj.map_type = meta->subtype;
		if (type == OBJ_FD_BPF_PROG && meta != NULL)
			e->obj.bpfprogobj.prog_type = meta->subtype;
		e->obj.slot_version = ++fake_versions;
		published++;
		return &e->obj;
	}
	BUG("fd pool: the fake pool is full");
	return NULL;
}

static struct object *fake_find_local(enum objecttype type, int fd)
{
	struct pool_entry *e = pool_find(fd, type);

	return e != NULL && e->local ? &e->obj : NULL;
}

/* The child's snapshot of the global pool, as accept asks it about the
 * listener it took the connection on.  A test with a snapshot of its own
 * answers through the hook instead. */
struct fd_hash_entry *(*fake_fd_hash_lookup)(int fd);

struct fd_hash_entry *fd_hash_lookup(int fd)
{
	static struct fd_hash_entry entry;
	unsigned int i;

	if (fake_fd_hash_lookup != NULL)
		return fake_fd_hash_lookup(fd);
	for (i = 0; i < POOL_MAX; i++) {
		if (!pool[i].used || pool[i].local || pool[i].fd != fd)
			continue;
		entry.fd = fd;
		entry.type = pool[i].obj.obj_type;
		entry.obj = &pool[i].obj;
		return &entry;
	}
	return NULL;
}

/* Drops every local object at @fd, as the real one does, so a handler
 * that retires after it publishes loses the object it just made.  A test
 * with a pool of its own takes the call through the hook instead. */
void (*fake_remove_local_objects_by_fd)(int fd);

void remove_local_objects_by_fd(int fd)
{
	unsigned int i;

	if (fake_remove_local_objects_by_fd != NULL) {
		fake_remove_local_objects_by_fd(fd);
		return;
	}
	retires++;
	retired_fd = fd;
	for (i = 0; i < POOL_MAX; i++) {
		if (pool[i].used && pool[i].local && pool[i].fd == fd)
			pool[i].used = false;
	}
}

/* A test that counts the reports itself takes the call through the hook
 * instead of the log below. */
void (*fake_notify_child_fd_closed)(struct childdata *child, int fd);

void notify_child_fd_closed(struct childdata *child, int fd)
{
	if (fake_notify_child_fd_closed != NULL) {
		fake_notify_child_fd_closed(child, fd);
		return;
	}
	if (closes < LOG_MAX)
		closed_fds[closes] = fd;
	closes++;
}

/* Drops every local object whose number is in [lo, hi], the walk of the
 * pool the real one makes, asking @gone about each when there is one, and
 * records the bounds it was given. */
void remove_local_objects_in_range(unsigned int lo, unsigned int hi,
				   bool (*gone)(int fd))
{
	unsigned int i;

	range_retires++;
	range_retired_lo = lo;
	range_retired_hi = hi;
	for (i = 0; i < POOL_MAX; i++) {
		if (pool[i].used && pool[i].local && pool[i].fd >= 0 &&
		    (unsigned int) pool[i].fd >= lo &&
		    (unsigned int) pool[i].fd <= hi &&
		    (gone == NULL || gone(pool[i].fd)))
			pool[i].used = false;
	}
}

void notify_child_fd_closed_range(struct childdata *child, int lo, int hi)
{
	(void) child;
	if (range_closes < LOG_MAX) {
		closed_lo[range_closes] = lo;
		closed_hi[range_closes] = hi;
	}
	range_closes++;
}

/* The parent-side close path, a no-op in a child.  A test that wants
 * the numbers takes the call through the hook instead. */
void (*fake_remove_object_by_fd)(int fd);

void remove_object_by_fd(int fd)
{
	if (fake_remove_object_by_fd != NULL) {
		fake_remove_object_by_fd(fd);
		return;
	}
	global_removes++;
}

/* fcntl's sanitiser picks the owner pid for F_SETOWN, pick_clockid() the
 * target of a process CPU clock, capget's sanitiser the task its header
 * names and prctl's the tracer of PR_SET_PTRACER.  These cases run only
 * post handlers, so a draw is a BUG unless a case that runs such a
 * sanitiser sets fake_pid_draws, which hands out the test's own pid. */
bool fake_pid_draws;

unsigned int get_pid(void)
{
	if (!fake_pid_draws)
		BUG("fd pool: a handler asked for a pid");
	return (unsigned int) getpid();
}

/* The accept and socketcall sanitisers reach these two; the cases run the
 * post handlers.  scrub_inputs_test.c runs socketcall's sanitiser, setting
 * fake_no_random_socket to have the pool come up empty, and
 * sanitiser_owned_mask_test.c accept's, setting fake_accept_unblocker_fires
 * to have its connect go nowhere. */
bool fake_accept_unblocker_fires;

void __wrap_accept_unblocker_fire(int fd, const struct socketinfo *si);
void __wrap_accept_unblocker_fire(int fd, const struct socketinfo *si)
{
	(void) fd;
	(void) si;
	if (!fake_accept_unblocker_fires)
		BUG("fd pool: a handler fired the accept unblocker");
}

bool fake_no_random_socket;

struct socketinfo *get_rand_socketinfo(void)
{
	if (!fake_no_random_socket)
		BUG("fd pool: a handler asked for a random socket");
	return NULL;
}

static void fake_destructor(struct object *obj)
{
	(void) obj;
}

static struct object *head_array[POOL_MAX];
static struct objhead head_view;

/* The head of the child's local pool of @type, over the objects the fake
 * pool holds for it: the array in the order they were added, which is
 * not the order they were made in when a test says so. */
static struct objhead *fake_pool_head(enum obj_scope scope,
				      enum objecttype type)
{
	unsigned int i, n = 0;

	if (scope != OBJ_LOCAL)
		return NULL;
	for (i = 0; i < POOL_MAX; i++) {
		if (pool[i].used && pool[i].local &&
		    pool[i].obj.obj_type == type)
			head_array[n++] = &pool[i].obj;
	}
	memset(&head_view, 0, sizeof(head_view));
	head_view.array = head_array;
	head_view.num_entries = n;
	head_view.array_capacity = POOL_MAX;
	head_view.destroy = no_destructor ? NULL : fake_destructor;
	return &head_view;
}

/* An object outside the fd pool that a test expects destroyed, and the
 * pool it was destroyed from: arg_coupling_test.c's retired mappings. */
struct object *fake_destroy_expected;
enum objecttype fake_destroyed_type;

/* Takes the object out of the pool and out of its head, the last slot
 * into the one it empties, as the real one does before it runs the head's
 * destructor, and records what it was asked to destroy.  It closes
 * nothing unless a test says the destructor does: that is the real one's
 * to run, and a handler that closed the number itself would show as a
 * closed fd. */
void __wrap_destroy_object(struct object *obj, enum obj_scope scope,
			   enum objecttype type);
void __wrap_destroy_object(struct object *obj, enum obj_scope scope,
			   enum objecttype type)
{
	unsigned int i;

	if (fake_destroy_expected != NULL && obj == fake_destroy_expected) {
		fake_destroyed_type = type;
		return;
	}
	destroyed_scope = scope;
	destroyed_type = type;
	for (i = 0; i < POOL_MAX; i++) {
		if (pool[i].used && &pool[i].obj == obj)
			break;
	}
	if (i == POOL_MAX)
		BUG("fd pool: destroy_object() was given an object outside the pool");
	destroyed_fds[destroys++] = pool[i].fd;
	if (destroy_closes)
		close(pool[i].fd);
	pool[i].used = false;

	for (i = 0; i < head_view.num_entries; i++) {
		if (head_array[i] != obj)
			continue;
		head_array[i] = head_array[--head_view.num_entries];
		return;
	}
	BUG("fd pool: destroy_object() was given an object its head does not hold");
}

/* What the fakes saw, from the last call on. */
static void forget_calls(void)
{
	published = 0;
	retires = 0;
	closes = 0;
	range_retires = 0;
	range_closes = 0;
	global_removes = 0;
	destroys = 0;
}

/* Run @entry's post handler on a call that returned @retval, and check
 * that the call counts as one dup when it worked and none when it did
 * not. */
static void run(const struct syscallentry *entry, const char *case_name,
		unsigned long a1, unsigned long a2, unsigned long retval)
{
	static struct syscallrecord rec;
	unsigned long duped = shm->stats.fd.duped;
	bool worked = (long) retval >= 0 && retval < FD_NR_MAX;

	memset(&rec, 0, sizeof(rec));
	rec.a1 = a1;
	rec.a2 = a2;
	rec.retval = retval;
	rec.errno_post = (retval == (unsigned long) -1L) ? EBADF : 0;

	forget_calls();
	entry->post(&rec);

	check("the dup count did not move by one per call that worked",
	      case_name, shm->stats.fd.duped == duped + (worked ? 1 : 0));
}

static void reset(void)
{
	memset(pool, 0, sizeof(pool));
	unrouted = OBJ_NONE;
	fake_versions = 0;
	no_destructor = false;
	destroy_closes = false;
}

/* The copy of a socket carries its triplet, as an accepted one does. */
static void copy_joins_the_sources_pool(void)
{
	const struct syscallentry *entries[] = {
		&syscall_dup, &syscall_dup2, &syscall_dup3,
	};
	unsigned int i;

	for (i = 0; i < 3; i++) {
		const char *name = entries[i]->name;
		struct pool_entry *e;

		reset();
		pool_add(false, SRC, OBJ_FD_SOCKET);
		pool_find(SRC, OBJ_FD_SOCKET)->obj.sockinfo.triplet =
			(struct socket_triplet) { 2, 1, 6 };
		pool_add(true, 90010, OBJ_FD_EVENTFD);

		run(entries[i], name, SRC, NEW, NEW);
		e = pool_find(NEW, OBJ_FD_SOCKET);
		check("a copy of a global socket is not a local socket",
		      name, e != NULL && e->local);
		check("the copy of a socket lost its triplet", name,
		      e != NULL && e->obj.sockinfo.triplet.family == 2 &&
		      e->obj.sockinfo.triplet.type == 1 &&
		      e->obj.sockinfo.triplet.protocol == 6);
		check("the copy is not the only object at its number", name,
		      pool_count(NEW) == 1);
		check("the source left its pool", name,
		      pool_find(SRC, OBJ_FD_SOCKET) != NULL);
		check("a retire took an object at another number", name,
		      pool_find(90010, OBJ_FD_EVENTFD) != NULL);

		/* The type is the source's, not a fixed one. */
		reset();
		pool_add(true, SRC, OBJ_FD_EVENTFD);
		run(entries[i], name, SRC, NEW, NEW);
		check("a copy of an eventfd is not a local eventfd", name,
		      pool_find(NEW, OBJ_FD_EVENTFD) != NULL &&
		      pool_count(NEW) == 1);
	}
}

/* A number the call returns can hold an object from before: a fd that
 * was closed and its number handed out again, or the file dup2 closed.
 * It goes, whether or not the copy is pooled, and never takes the copy
 * with it. */
static void old_object_is_retired(void)
{
	const struct syscallentry *entries[] = { &syscall_dup2, &syscall_dup3 };
	unsigned int i;

	for (i = 0; i < 2; i++) {
		const char *name = entries[i]->name;
		struct pool_entry *e;

		/* Another type held the number. */
		reset();
		pool_add(false, SRC, OBJ_FD_SOCKET);
		pool_add(true, NEW, OBJ_FD_PIPE);
		run(entries[i], name, SRC, NEW, NEW);
		check("the replaced pipe is still pooled", name,
		      pool_find(NEW, OBJ_FD_PIPE) == NULL);
		check("the copy is not a local socket", name,
		      pool_find(NEW, OBJ_FD_SOCKET) != NULL &&
		      pool_count(NEW) == 1);
		check("the replaced number was not retired exactly once", name,
		      retires == 1 && retired_fd == NEW);
		check("the close of the replaced fd was not reported once", name,
		      closes == 1 && closed_fds[0] == NEW);

		/* The same type held it: one object, and a new one. */
		reset();
		pool_add(true, SRC, OBJ_FD_EVENTFD);
		pool_add(true, NEW, OBJ_FD_EVENTFD);
		run(entries[i], name, SRC, NEW, NEW);
		e = pool_find(NEW, OBJ_FD_EVENTFD);
		check("an eventfd copied over an eventfd is not one object",
		      name, pool_count(NEW) == 1);
		check("the replaced eventfd's object was kept", name,
		      e != NULL && !e->stale);
		check("the source's own object was disturbed", name,
		      pool_find(SRC, OBJ_FD_EVENTFD) != NULL &&
		      pool_find(SRC, OBJ_FD_EVENTFD)->stale);

		/* The source is not tracked: the copy joins the pool of
		 * returned files, and the file it replaced is gone. */
		reset();
		pool_add(true, NEW, OBJ_FD_PIPE);
		run(entries[i], name, SRC, NEW, NEW);
		check("the replaced pipe is still pooled", name,
		      pool_find(NEW, OBJ_FD_PIPE) == NULL);
		check("a copy of an untracked source was not pooled as a file",
		      name, pool_find(NEW, OBJ_FD_TESTFILE) != NULL &&
		      pool_count(NEW) == 1 && published == 1);
	}

	/* dup: a free number, held by an object whose fd was closed. */
	reset();
	pool_add(true, SRC, OBJ_FD_TIMERFD);
	pool_add(true, NEW, OBJ_FD_PIPE);
	run(&syscall_dup, "dup", SRC, 0, NEW);
	check("a stale object at the number dup returned is still pooled",
	      "dup", pool_find(NEW, OBJ_FD_PIPE) == NULL &&
	      pool_find(NEW, OBJ_FD_TIMERFD) != NULL && pool_count(NEW) == 1);
	check("dup reported a close it did not make", "dup", closes == 0);

	reset();
	pool_add(true, NEW, OBJ_FD_PIPE);
	run(&syscall_dup, "dup", SRC, 0, NEW);
	check("a stale object survived a dup of an untracked fd",
	      "dup", pool_find(NEW, OBJ_FD_PIPE) == NULL);
	check("a dup of an untracked fd was not pooled as a file", "dup",
	      pool_find(NEW, OBJ_FD_TESTFILE) != NULL && pool_count(NEW) == 1);
}

/* dup2(fd, fd) succeeds and changes nothing: nothing is closed, retired
 * or published, so the object the fd has stays the one it had.  dup3
 * refuses the call before the post handler sees it. */
static void same_fd_is_a_no_op(void)
{
	struct pool_entry *e;

	reset();
	pool_add(true, SRC, OBJ_FD_PIPE);
	run(&syscall_dup2, "dup2(fd, fd)", SRC, SRC, SRC);
	e = pool_find(SRC, OBJ_FD_PIPE);
	check("dup2(fd, fd) replaced the fd's object", "dup2(fd, fd)",
	      e != NULL && e->stale && pool_count(SRC) == 1);
	check("dup2(fd, fd) retired, published or reported a close",
	      "dup2(fd, fd)", retires == 0 && published == 0 && closes == 0);
}

/* A call that failed, or returned what no fd table holds, pools and
 * retires nothing. */
static void failed_call_pools_nothing(void)
{
	static const unsigned long returns[] = {
		(unsigned long) -1L, FD_NR_MAX, (unsigned long) -4096L,
	};
	const struct syscallentry *entries[] = {
		&syscall_dup, &syscall_dup2, &syscall_dup3,
	};
	unsigned int i, j;

	for (i = 0; i < 3; i++) {
		for (j = 0; j < 3; j++) {
			const char *name = entries[i]->name;

			reset();
			pool_add(false, SRC, OBJ_FD_SOCKET);
			pool_add(true, NEW, OBJ_FD_PIPE);
			run(entries[i], name, SRC, NEW, returns[j]);
			check("a call that returned no fd changed the pool", name,
			      published == 0 && retires == 0 && closes == 0 &&
			      pool_count(NEW) == 1 &&
			      pool_find(NEW, OBJ_FD_PIPE) != NULL);
		}
	}
}

/* stdio is never pooled; a dup that lands there leaves it alone. */
static void stdio_is_not_pooled(void)
{
	unsigned long fd;

	for (fd = 0; fd <= 2; fd++) {
		reset();
		pool_add(false, SRC, OBJ_FD_SOCKET);
		run(&syscall_dup, "dup", SRC, 0, fd);
		check("a dup that landed on stdio was pooled", "dup",
		      published == 0 && retires == 0 && pool_count((int) fd) == 0);
	}
}

/* The fds the protected registry shields stay out of every pool, as the
 * source of a copy and as the number a dup2 overwrites. */
static void protected_fds_are_not_pooled(void)
{
	reset();
	pool_add(false, SRC, OBJ_FD_SOCKET);
	run(&syscall_dup2, "dup2", SRC, KCOV_FD, KCOV_FD);
	check("a dup2 over the kcov fd pooled it", "dup2",
	      published == 0 && retires == 0 && pool_count(KCOV_FD) == 0);

	/* An object under the protected number: the registry, not an
	 * untracked source, is what keeps its copy out. */
	reset();
	pool_add(false, KCOV_CMP_FD, OBJ_FD_EVENTFD);
	run(&syscall_dup, "dup", KCOV_CMP_FD, 0, NEW);
	check("a dup of the kcov cmp fd was pooled", "dup",
	      published == 0 && pool_count(NEW) == 0);

	reset();
	pool_add(false, KCOV_CMP_FD, OBJ_FD_EVENTFD);
	run(&syscall_dup3, "dup3", KCOV_CMP_FD, NEW, NEW);
	check("a dup3 of the kcov cmp fd was pooled", "dup3",
	      published == 0 && pool_count(NEW) == 0);
}

/* The copy of an fd no pool tracks, a provider's replenish fd for one,
 * goes to the pool of returned files, which holds POOLED_FD_MAX at most:
 * a full one destroys its oldest file.  A copy that pool refuses is
 * closed, or it would keep the file alive with nothing to close it. */
static void untracked_copy_is_capped_or_closed(void)
{
	const struct syscallentry *entries[] = {
		&syscall_dup, &syscall_dup2, &syscall_dup3,
	};
	unsigned int i, k;

	for (i = 0; i < ARRAY_SIZE(entries); i++) {
		const char *name = entries[i]->name;
		int src, copy;

		src = eventfd(0, 0);
		copy = dup(src);
		if (src < 0 || copy < 0)
			BUG("fd pool: cannot make a descriptor to copy");

		reset();
		for (k = 0; k < POOLED_FD_MAX; k++) {
			pool_add(true, 91000 + k, OBJ_FD_TESTFILE);
			pool_find(91000 + k, OBJ_FD_TESTFILE)->obj.slot_version =
				1000 - k;
		}
		run(entries[i], name, (unsigned long) src,
		    (unsigned long) copy, (unsigned long) copy);
		check("a full pool did not make room for the copy", name,
		      destroys == 1 &&
		      destroyed_fds[0] == 91000 + POOLED_FD_MAX - 1 &&
		      pool_find(copy, OBJ_FD_TESTFILE) != NULL);
		check("a pooled copy was closed", name,
		      fcntl(copy, F_GETFD) != -1);

		reset();
		no_destructor = true;
		run(entries[i], name, (unsigned long) src,
		    (unsigned long) copy, (unsigned long) copy);
		check("a copy the pool refused was pooled or left open", name,
		      published == 0 && fcntl(copy, F_GETFD) == -1);
		check("the source of a refused copy was closed", name,
		      fcntl(src, F_GETFD) != -1);
		close(src);
	}
}

/* The fstat oracle judges a copy against its source before the copy is
 * pooled: a copy the pool refuses is closed, and an fstat() of the closed
 * number would leave the call unjudged.  A copy that names a file other
 * than its source's stands in for a dup the kernel got wrong. */
static void oracle_judges_a_copy_the_pool_refuses(void)
{
	const struct syscallentry *entries[] = {
		&syscall_dup, &syscall_dup2, &syscall_dup3,
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(entries); i++) {
		const char *name = entries[i]->name;
		unsigned long before = shm->stats.oracle.fd_oracle_anomalies;
		int src, copy;

		src = eventfd(0, 0);
		copy = open("/dev/null", O_RDONLY);
		if (src < 0 || copy < 0)
			BUG("fd pool: cannot make two files to compare");

		reset();
		no_destructor = true;
		run(entries[i], name, (unsigned long) src,
		    (unsigned long) copy, (unsigned long) copy);
		check("a copy the pool refused was left open", name,
		      fcntl(copy, F_GETFD) == -1);
		check("a copy of the wrong file went unjudged", name,
		      shm->stats.oracle.fd_oracle_anomalies == before + 1);
		close(src);
	}
}

/* A type publish_resource() cannot route stays unpooled, and the copy
 * stays open: the handler must not close what it could not pool. */
static void unrouted_type_stays_open(void)
{
	int src = open("/dev/null", O_RDONLY);
	int copy;

	if (src < 0)
		BUG("fd pool: cannot open /dev/null");
	copy = dup(src);
	if (copy < 0)
		BUG("fd pool: cannot dup /dev/null");

	reset();
	unrouted = OBJ_FD_SCRATCH_BLOCK;
	pool_add(false, src, OBJ_FD_SCRATCH_BLOCK);
	run(&syscall_dup, "dup", (unsigned long) src, 0, (unsigned long) copy);
	check("a copy of an unrouted type was pooled", "dup",
	      pool_count(copy) == 0);
	check("the copy of an unrouted type was closed", "dup",
	      fcntl(copy, F_GETFD) != -1);

	close(copy);
	close(src);
}

/* Run fcntl's post handler on a call of @cmd on @a1 that returned
 * @retval, and check that it counts as one dup when a duplicating cmd
 * worked and none otherwise. */
static void run_fcntl(unsigned long cmd, unsigned long a1,
		      unsigned long retval, const char *case_name)
{
	static struct syscallrecord rec;
	unsigned long duped = shm->stats.fd.duped;
	bool dups = cmd == F_DUPFD || cmd == F_DUPFD_CLOEXEC;
	bool worked = (long) retval >= 0 && retval < FD_NR_MAX;

	memset(&rec, 0, sizeof(rec));
	rec.a1 = a1;
	rec.a2 = cmd;
	rec.retval = retval;
	rec.errno_post = (retval == (unsigned long) -1L) ? EBADF : 0;

	forget_calls();
	syscall_fcntl.post(&rec);

	check("the dup count did not move by one per duplicating call that worked",
	      case_name, shm->stats.fd.duped == duped + (dups && worked ? 1 : 0));
}

/* F_DUPFD and F_DUPFD_CLOEXEC copy a descriptor as dup does: the copy
 * joins the pool its source came from, and the number it took is retired
 * first, copy pooled or not. */
static void fcntl_dupfd_pools_the_copy(void)
{
	static const struct {
		const char *name;
		unsigned long cmd;
	} cmds[] = {
		{ "fcntl(F_DUPFD)", F_DUPFD },
		{ "fcntl(F_DUPFD_CLOEXEC)", F_DUPFD_CLOEXEC },
	};
	static const unsigned long no_fd[] = { (unsigned long) -1L, FD_NR_MAX };
	unsigned int i, j;

	for (i = 0; i < 2; i++) {
		const char *name = cmds[i].name;
		struct pool_entry *e;

		reset();
		pool_add(false, SRC, OBJ_FD_SOCKET);
		pool_find(SRC, OBJ_FD_SOCKET)->obj.sockinfo.triplet =
			(struct socket_triplet) { 2, 1, 6 };
		pool_add(true, 90010, OBJ_FD_EVENTFD);
		run_fcntl(cmds[i].cmd, SRC, NEW, name);
		e = pool_find(NEW, OBJ_FD_SOCKET);
		check("a copy of a global socket is not a local socket", name,
		      e != NULL && e->local);
		check("the copy of a socket lost its triplet", name,
		      e != NULL && e->obj.sockinfo.triplet.family == 2 &&
		      e->obj.sockinfo.triplet.type == 1 &&
		      e->obj.sockinfo.triplet.protocol == 6);
		check("the copy is not the only object at its number", name,
		      pool_count(NEW) == 1);
		check("the source left its pool", name,
		      pool_find(SRC, OBJ_FD_SOCKET) != NULL);
		check("a retire took an object at another number", name,
		      pool_find(90010, OBJ_FD_EVENTFD) != NULL);

		/* The type is the source's, not a fixed one. */
		reset();
		pool_add(true, SRC, OBJ_FD_EVENTFD);
		run_fcntl(cmds[i].cmd, SRC, NEW, name);
		check("a copy of an eventfd is not a local eventfd", name,
		      pool_find(NEW, OBJ_FD_EVENTFD) != NULL &&
		      pool_count(NEW) == 1);

		/* The number it took held an object from before. */
		reset();
		pool_add(true, SRC, OBJ_FD_TIMERFD);
		pool_add(true, NEW, OBJ_FD_PIPE);
		run_fcntl(cmds[i].cmd, SRC, NEW, name);
		check("a stale object under the F_DUPFD result is still pooled",
		      name, pool_find(NEW, OBJ_FD_PIPE) == NULL &&
		      pool_find(NEW, OBJ_FD_TIMERFD) != NULL &&
		      pool_count(NEW) == 1);
		check("the stale number was not retired exactly once", name,
		      retires == 1 && retired_fd == NEW);
		check("F_DUPFD reported a close it did not make", name,
		      closes == 0);

		/* The source is not tracked: the copy joins the pool of
		 * returned files, and the number is free all the same. */
		reset();
		pool_add(true, NEW, OBJ_FD_PIPE);
		run_fcntl(cmds[i].cmd, SRC, NEW, name);
		check("a stale object survived an F_DUPFD of an untracked fd",
		      name, pool_find(NEW, OBJ_FD_PIPE) == NULL);
		check("an F_DUPFD of an untracked fd was not pooled as a file",
		      name, pool_find(NEW, OBJ_FD_TESTFILE) != NULL &&
		      pool_count(NEW) == 1);

		/* A call that failed, or returned what no fd table holds. */
		for (j = 0; j < 2; j++) {
			reset();
			pool_add(false, SRC, OBJ_FD_SOCKET);
			pool_add(true, NEW, OBJ_FD_PIPE);
			run_fcntl(cmds[i].cmd, SRC, no_fd[j], name);
			check("an F_DUPFD that returned no fd changed the pool",
			      name, published == 0 && retires == 0 &&
			      pool_count(NEW) == 1);
		}

		/* stdio and the protected fds stay out of every pool. */
		reset();
		pool_add(false, SRC, OBJ_FD_SOCKET);
		run_fcntl(cmds[i].cmd, SRC, 1, name);
		check("an F_DUPFD that landed on stdio was pooled", name,
		      published == 0 && retires == 0 && pool_count(1) == 0);

		reset();
		pool_add(false, KCOV_CMP_FD, OBJ_FD_EVENTFD);
		run_fcntl(cmds[i].cmd, KCOV_CMP_FD, NEW, name);
		check("an F_DUPFD of the kcov cmp fd was pooled", name,
		      published == 0 && pool_count(NEW) == 0);
	}
}

/* A cmd that is not a dup returns a number that only looks like an fd: a
 * flags word, a pipe size, an owner pid.  None of them is pooled. */
static void fcntl_other_cmds_pool_nothing(void)
{
	static const struct {
		const char *name;
		unsigned long cmd;
	} cmds[] = {
		{ "fcntl(F_GETFL)", F_GETFL },
		{ "fcntl(F_GETPIPE_SZ)", F_GETPIPE_SZ },
		{ "fcntl(F_GETOWN)", F_GETOWN },
	};
	unsigned int i;

	for (i = 0; i < 3; i++) {
		reset();
		pool_add(false, SRC, OBJ_FD_SOCKET);
		pool_add(true, NEW, OBJ_FD_PIPE);
		run_fcntl(cmds[i].cmd, SRC, NEW, cmds[i].name);
		check("a cmd that is not a dup pooled or retired something",
		      cmds[i].name, published == 0 && retires == 0 &&
		      pool_count(NEW) == 1);
	}
}

/* A type publish_resource() cannot route stays unpooled, and the copy
 * stays open: the handler must not close what it could not pool. */
static void fcntl_dupfd_of_an_unrouted_type_stays_open(void)
{
	int src = open("/dev/null", O_RDONLY);
	int copy;

	if (src < 0)
		BUG("fd pool: cannot open /dev/null");
	copy = fcntl(src, F_DUPFD, 0);
	if (copy < 0)
		BUG("fd pool: cannot F_DUPFD /dev/null");

	reset();
	unrouted = OBJ_FD_SCRATCH_BLOCK;
	pool_add(false, src, OBJ_FD_SCRATCH_BLOCK);
	run_fcntl(F_DUPFD, (unsigned long) src, (unsigned long) copy,
		  "fcntl(F_DUPFD)");
	check("a copy of an unrouted type was pooled", "fcntl(F_DUPFD)",
	      pool_count(copy) == 0);
	check("the copy of an unrouted type was closed", "fcntl(F_DUPFD)",
	      fcntl(copy, F_GETFD) != -1);

	close(copy);
	close(src);
}

/* Run pidfd_getfd's post handler on a call that returned @retval. */
static void run_getfd(unsigned long retval)
{
	static struct syscallrecord rec;

	memset(&rec, 0, sizeof(rec));
	rec.retval = retval;
	rec.errno_post = (retval == (unsigned long) -1L) ? EBADF : 0;

	forget_calls();
	syscall_pidfd_getfd.post(&rec);
}

/* A copy of an fd of another process has no source in our pools to take a
 * type from.  What the kernel says of the number it took does: a socket
 * is a socket whose triplet it reports, and a fifo is a pipe end, which
 * end by its access mode.  The copy stays open and pooled. */
static void getfd_pools_a_socket_or_pipe(void)
{
	struct pool_entry *e;
	int sv[2], pp[2], dgram;

	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0,
		       sv) != 0)
		BUG("fd pool: cannot make a socketpair");
	dgram = socket(AF_UNIX, SOCK_DGRAM, 0);
	if (dgram < 0)
		BUG("fd pool: cannot make a unix datagram socket");
	if (pipe(pp) != 0)
		BUG("fd pool: cannot make a pipe");

	reset();
	pool_add(false, 90010, OBJ_FD_EVENTFD);
	run_getfd(sv[0]);
	e = pool_find(sv[0], OBJ_FD_SOCKET);
	check("a socket pidfd_getfd returned was not pooled", "pidfd_getfd",
	      e != NULL && e->local && pool_count(sv[0]) == 1);
	check("the pooled socket has the wrong triplet", "pidfd_getfd",
	      e != NULL && e->obj.sockinfo.triplet.family == AF_UNIX &&
	      e->obj.sockinfo.triplet.type == SOCK_STREAM &&
	      e->obj.sockinfo.triplet.protocol == 0);
	check("a pooled socket was closed", "pidfd_getfd",
	      fcntl(sv[0], F_GETFD) != -1);
	check("a pidfd_getfd retired an object at another number",
	      "pidfd_getfd", pool_find(90010, OBJ_FD_EVENTFD) != NULL);

	run_getfd(dgram);
	e = pool_find(dgram, OBJ_FD_SOCKET);
	check("the triplet of a datagram socket was not its own", "pidfd_getfd",
	      e != NULL && e->obj.sockinfo.triplet.family == AF_UNIX &&
	      e->obj.sockinfo.triplet.type == SOCK_DGRAM);

	run_getfd(pp[0]);
	e = pool_find(pp[0], OBJ_FD_PIPE);
	check("the read end of a pipe was not pooled as a reader",
	      "pidfd_getfd", e != NULL && e->local && e->obj.pipeobj.reader);
	check("a pooled pipe end was closed", "pidfd_getfd",
	      fcntl(pp[0], F_GETFD) != -1);

	run_getfd(pp[1]);
	e = pool_find(pp[1], OBJ_FD_PIPE);
	check("the write end of a pipe was pooled as a reader", "pidfd_getfd",
	      e != NULL && e->local && !e->obj.pipeobj.reader);

	close(sv[0]);
	close(sv[1]);
	close(dgram);
	close(pp[0]);
	close(pp[1]);
}

/* A file whose type cannot be told from fstat() is not pooled, and the
 * copy is closed, as it was before any of this was pooled. */
static void getfd_closes_what_it_cannot_classify(void)
{
	struct stat st;
	int fds[3], i;

	fds[0] = eventfd(0, 0);
	fds[1] = open("/dev/null", O_RDONLY);
	fds[2] = open("/", O_RDONLY | O_DIRECTORY);
	for (i = 0; i < 3; i++) {
		if (fds[i] < 0)
			BUG("fd pool: cannot open a file to classify");
	}
	/* The eventfd is the case that matters: its inode is the one every
	 * anon-inode fd shares, so fstat() cannot tell it from an epoll fd. */
	if (fstat(fds[0], &st) != 0 || S_ISSOCK(st.st_mode) ||
	    S_ISFIFO(st.st_mode))
		BUG("fd pool: an eventfd looks like a socket or a pipe");

	for (i = 0; i < 3; i++) {
		reset();
		pool_add(true, fds[i], OBJ_FD_PIPE);
		run_getfd(fds[i]);
		check("an fd that cannot be classified was pooled",
		      "pidfd_getfd", published == 0);
		check("an fd that cannot be classified was left open",
		      "pidfd_getfd", fcntl(fds[i], F_GETFD) == -1);
		check("the stale object under an unclassified fd survived",
		      "pidfd_getfd", pool_count(fds[i]) == 0);
	}
}

/* A number the call handed out can hold an object from before; it goes
 * before the copy is pooled, and never takes the copy with it. */
static void getfd_retires_the_old_object(void)
{
	int pp[2];

	if (pipe(pp) != 0)
		BUG("fd pool: cannot make a pipe");

	reset();
	pool_add(true, pp[0], OBJ_FD_EVENTFD);
	pool_add(true, pp[0], OBJ_FD_PIPE);
	run_getfd(pp[0]);
	check("a stale object under the number pidfd_getfd returned survived",
	      "pidfd_getfd", pool_find(pp[0], OBJ_FD_EVENTFD) == NULL &&
	      pool_count(pp[0]) == 1 && published == 1);
	check("the stale number was not retired exactly once", "pidfd_getfd",
	      retires == 1 && retired_fd == pp[0]);
	check("pidfd_getfd reported a close it did not make", "pidfd_getfd",
	      closes == 0);

	close(pp[0]);
	close(pp[1]);
}

/* Nothing is pooled or closed for a call that failed or returned a number
 * no fd table holds, for a stdio number, or for a number the protected
 * registry shields, where a new file must not be taken for the one the
 * registry means. */
static void getfd_pools_nothing_it_should_not(void)
{
	static const unsigned long returns[] = {
		(unsigned long) -1L, FD_NR_MAX, (unsigned long) -4096L,
	};
	int pp[2], saved, i;

	if (pipe(pp) != 0)
		BUG("fd pool: cannot make a pipe");

	for (i = 0; i < 3; i++) {
		reset();
		pool_add(true, pp[0], OBJ_FD_PIPE);
		run_getfd(returns[i]);
		check("a pidfd_getfd that returned no fd changed the pool",
		      "pidfd_getfd", published == 0 && retires == 0 &&
		      pool_count(pp[0]) == 1);
		check("a pidfd_getfd that returned no fd closed one",
		      "pidfd_getfd", fcntl(pp[0], F_GETFD) != -1);
	}

	reset();
	fake_child.kcov.fd = pp[0];
	run_getfd(pp[0]);
	fake_child.kcov.fd = KCOV_FD;
	check("a copy on a protected number was pooled", "pidfd_getfd",
	      published == 0 && pool_count(pp[0]) == 0);
	check("a copy on a protected number was left open", "pidfd_getfd",
	      fcntl(pp[0], F_GETFD) == -1);
	close(pp[1]);

	/* A pipe that lands on number 0, where stdin was, if it was open. */
	saved = fcntl(0, F_DUPFD_CLOEXEC, 10);
	close(0);
	if (pipe(pp) != 0 || pp[0] != 0)
		BUG("fd pool: cannot make a pipe on fd 0");
	reset();
	run_getfd(0);
	check("a copy on a stdio number was pooled", "pidfd_getfd",
	      published == 0 && retires == 0 && pool_count(0) == 0);
	check("a copy on a stdio number was left open", "pidfd_getfd",
	      fcntl(0, F_GETFD) == -1);
	close(pp[1]);
	if (saved >= 0) {
		if (dup2(saved, 0) != 0)
			BUG("fd pool: cannot restore stdin");
		close(saved);
	}
}

/* close_range()'s flag bits, as the kernel reads them. */
#define CR_UNSHARE		(1U << 1)
#define CR_CLOEXEC		(1U << 2)
#define CR_EXCEPT		(1U << 3)
#define CR_CLOEXEC_ONLY		(1U << 4)

/* The snapshot syscalls/fs/close_range.c installs and its post handler
 * reads back.  A drift in either makes the handler skip the call, which
 * the cases below report as a retire that did not happen. */
struct close_range_snap {
	unsigned long magic;
	unsigned int fd;
	unsigned int max_fd;
	unsigned int flags;
};
#define CLOSE_RANGE_SNAP_MAGIC	0x43524E474D41475FUL

/* Set to leave rec->aN holding what a sibling's stray write could leave
 * there, so a handler that reads the slots, not the snapshot, goes wrong. */
static bool stomped_args;

static void run_close(unsigned long fd, unsigned long retval, int err)
{
	static struct syscallrecord rec;

	memset(&rec, 0, sizeof(rec));
	rec.a1 = fd;
	rec.retval = retval;
	rec.errno_post = err;

	forget_calls();
	syscall_close.post(&rec);
}

/* Run close_range's post handler on a call for [lo, hi] with @flags that
 * returned @retval, the way sanitise would have recorded it. */
static void run_close_range(unsigned int lo, unsigned int hi,
			    unsigned int flags, unsigned long retval)
{
	static struct syscallrecord rec;
	struct close_range_snap *snap = malloc(sizeof(*snap));

	if (snap == NULL)
		BUG("fd pool: cannot allocate a close_range snapshot");
	*snap = (struct close_range_snap) {
		.magic = CLOSE_RANGE_SNAP_MAGIC,
		.fd = lo, .max_fd = hi, .flags = flags,
	};

	memset(&rec, 0, sizeof(rec));
	rec.a1 = stomped_args ? 0 : lo;
	rec.a2 = stomped_args ? UINT_MAX : hi;
	rec.a3 = stomped_args ? 0 : flags;
	rec.post_state = (unsigned long) snap;
	rec.retval = retval;
	rec.errno_post = retval == 0 ? 0 : EINVAL;

	forget_calls();
	syscall_close_range.post(&rec);
}

/* Whether the child was told, one number at a time, that @fd closed. */
static bool reported_closed(int fd)
{
	unsigned int i;

	for (i = 0; i < closes && i < LOG_MAX; i++) {
		if (closed_fds[i] == fd)
			return true;
	}
	return false;
}

/* A close that worked frees its number: whatever local object it held
 * names a file that is gone.  The child's global object is not the pool's
 * to retire, and the close is still reported once. */
static void close_retires_the_fds_objects(void)
{
	reset();
	pool_add(true, SRC, OBJ_FD_SOCKET);
	pool_add(true, 90010, OBJ_FD_EVENTFD);
	run_close(SRC, 0, 0);
	check("the closed fd's local object is still pooled", "close",
	      pool_count(SRC) == 0);
	check("a close retired an object at another number", "close",
	      pool_find(90010, OBJ_FD_EVENTFD) != NULL);
	check("close did not retire its number exactly once", "close",
	      retires == 1 && retired_fd == SRC);
	check("close did not report the close exactly once", "close",
	      closes == 1 && closed_fds[0] == SRC);
	check("close retired a range", "close", range_retires == 0);

	/* A number a stale object and a newer one both name. */
	reset();
	pool_add(true, SRC, OBJ_FD_EVENTFD);
	pool_add(true, SRC, OBJ_FD_PIPE);
	run_close(SRC, 0, 0);
	check("an object survived the close of a number two held", "close",
	      pool_count(SRC) == 0);

	reset();
	pool_add(false, SRC, OBJ_FD_PIPE);
	run_close(SRC, 0, 0);
	check("close retired the child's global object", "close",
	      pool_find(SRC, OBJ_FD_PIPE) != NULL);
}

/* close() takes the number off the fd table before it flushes the file,
 * so a close that failed in the flush freed it all the same.  Only EBADF,
 * no such fd, leaves the number and its object alone, and so does
 * --dry-run's synthesized ENOSYS, which never reached the kernel. */
static void a_failed_close_retires_only_what_it_freed(void)
{
	static const struct {
		int err;
		bool freed;
	} failures[] = {
		{ EIO, true }, { EINTR, true }, { ENOSPC, true },
		{ EBADF, false }, { ENOSYS, false },
	};
	unsigned int i;

	for (i = 0; i < sizeof(failures) / sizeof(failures[0]); i++) {
		char name[32];

		snprintf(name, sizeof(name), "close failed with errno %d",
			 failures[i].err);
		reset();
		pool_add(true, SRC, OBJ_FD_PIPE);
		run_close(SRC, (unsigned long) -1L, failures[i].err);
		if (failures[i].freed)
			check("a close that freed its number left the object pooled",
			      name, pool_count(SRC) == 0 && retires == 1 &&
			      closes == 1 && closed_fds[0] == SRC);
		else
			check("a close that freed nothing changed the pool",
			      name, pool_count(SRC) == 1 && retires == 0 &&
			      closes == 0);
	}
}

/* A plain close_range, with or without UNSHARE, closes every number in
 * [lo, hi] in the caller's table: unshared, the copy it keeps lacks them. */
static void close_range_retires_the_range(void)
{
	static const struct {
		const char *name;
		unsigned int flags;
	} plain[] = {
		{ "close_range", 0 },
		{ "close_range(UNSHARE)", CR_UNSHARE },
	};
	unsigned int i;
	int live;

	for (i = 0; i < 2; i++) {
		const char *name = plain[i].name;

		reset();
		pool_add(true, 90010, OBJ_FD_EVENTFD);
		pool_add(true, 90020, OBJ_FD_PIPE);
		pool_add(true, 90025, OBJ_FD_SOCKET);
		pool_add(true, 90030, OBJ_FD_TIMERFD);
		pool_add(true, 90040, OBJ_FD_MEMFD);
		pool_add(false, 90025, OBJ_FD_PIPE);
		run_close_range(90020, 90030, plain[i].flags, 0);
		check("an object in the closed range is still pooled", name,
		      pool_find(90020, OBJ_FD_PIPE) == NULL &&
		      pool_find(90025, OBJ_FD_SOCKET) == NULL &&
		      pool_find(90030, OBJ_FD_TIMERFD) == NULL);
		check("an object outside the closed range was retired", name,
		      pool_find(90010, OBJ_FD_EVENTFD) != NULL &&
		      pool_find(90040, OBJ_FD_MEMFD) != NULL);
		check("a close_range retired the child's global object", name,
		      pool_find(90025, OBJ_FD_PIPE) != NULL);
		check("the retire did not take the bounds of the call", name,
		      range_retires == 1 && range_retired_lo == 90020 &&
		      range_retired_hi == 90030);
		check("the close was not reported once for the range", name,
		      range_closes == 1 && closed_lo[0] == 90020 &&
		      closed_hi[0] == 90030);
		check("close_range retired numbers one at a time", name,
		      retires == 0);
	}

	/* A span the protected-fd guard cut to just below 60000, from a
	 * close_range(lo, ~0U), closed every number in it: the report, which
	 * evicts the child's fd-hash and live-fd ring entries, covers it
	 * whole, and so does one that runs on to the largest fd number. */
	reset();
	run_close_range(500, 59999, 0, 0);
	check("a wide closed span was not reported whole", "close_range",
	      range_closes == 1 && closed_lo[0] == 500 &&
	      closed_hi[0] == 59999);
	reset();
	run_close_range(500, UINT_MAX, 0, 0);
	check("a span to ~0U was not reported up to INT_MAX", "close_range",
	      range_closes == 1 && closed_lo[0] == 500 &&
	      closed_hi[0] == INT_MAX);

	/* The kernel's zero is the whole answer for a plain close: a pooled
	 * number the test never closed goes all the same. */
	live = open("/dev/null", O_RDONLY);
	if (live < 0)
		BUG("fd pool: cannot open /dev/null");
	reset();
	pool_add(true, live, OBJ_FD_PIPE);
	run_close_range(live, live, 0, 0);
	check("a plain close_range probed a pooled fd before retiring it",
	      "close_range", pool_count(live) == 0);
	close(live);
}

/* EXCEPT closes everything outside [lo, hi]: those numbers are what gets
 * retired and what gets reported, as the span below lo and the span above
 * hi, whole up to INT_MAX, as far as an fd's number goes.  A span no fd can
 * be in is not reported, and an object inside [lo, hi] is not the call's to
 * retire. */
static void close_range_except_retires_the_complement(void)
{
	static const int numbers[] = {
		5, 90010, 90020, 90025, 90030, 90031, 95000, 95015,
	};
	static const struct {
		const char *name;
		unsigned int lo, hi, flags;
		unsigned int spans;
		int span_lo[2], span_hi[2];
	} cases[] = {
		{ "EXCEPT [90020, 90030]", 90020, 90030, CR_EXCEPT, 2,
		  { 0, 90031 }, { 90019, INT_MAX } },
		{ "EXCEPT|UNSHARE [90020, 90030]", 90020, 90030,
		  CR_EXCEPT | CR_UNSHARE, 2,
		  { 0, 90031 }, { 90019, INT_MAX } },
		{ "EXCEPT [0, 90030]", 0, 90030, CR_EXCEPT, 1,
		  { 90031 }, { INT_MAX } },
		{ "EXCEPT [90020, ~0U]", 90020, UINT_MAX, CR_EXCEPT, 1,
		  { 0 }, { 90019 } },
		{ "EXCEPT [0, ~0U]", 0, UINT_MAX, CR_EXCEPT, 0 },
		{ "EXCEPT [1 << 31, ~0U]", 1U << 31, UINT_MAX, CR_EXCEPT, 1,
		  { 0 }, { INT_MAX } },
		{ "EXCEPT [10, (1 << 31) + 5]", 10, (1U << 31) + 5, CR_EXCEPT,
		  1, { 0 }, { 9 } },
		{ "EXCEPT [10, INT_MAX - 100]", 10, INT_MAX - 100, CR_EXCEPT,
		  2, { 0, INT_MAX - 99 }, { 9, INT_MAX } },
	};
	unsigned int c, n, s;

	for (c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
		const char *name = cases[c].name;

		reset();
		for (n = 0; n < sizeof(numbers) / sizeof(numbers[0]); n++)
			pool_add(true, numbers[n], OBJ_FD_PIPE);
		run_close_range(cases[c].lo, cases[c].hi, cases[c].flags, 0);

		for (n = 0; n < sizeof(numbers) / sizeof(numbers[0]); n++) {
			unsigned int fd = (unsigned int) numbers[n];
			bool outside = fd < cases[c].lo || fd > cases[c].hi;
			char what[64];

			snprintf(what, sizeof(what), "fd %u %s", fd, outside ?
				 "outside the window is still pooled" :
				 "inside the window was retired");
			check(what, name, outside ? pool_count(fd) == 0 :
			      pool_count(fd) == 1);
		}
		check("the closed spans were not reported once each", name,
		      range_closes == cases[c].spans);
		for (s = 0; s < cases[c].spans && s < range_closes; s++)
			check("a reported span is not one the call closed", name,
			      closed_lo[s] == cases[c].span_lo[s] &&
			      closed_hi[s] == cases[c].span_hi[s]);
		check("EXCEPT retired numbers one at a time", name,
		      retires == 0);
	}
}

/* CLOEXEC_ONLY closes only what was close-on-exec, which the call does
 * not say, so the handler asks the kernel about the pooled fds in the
 * span it acted on and retires and reports the ones it no longer has.  A
 * fd that is still open is neither, and nothing outside that span is the
 * call's to retire, whatever state its number is in. */
static void close_range_cloexec_only_retires_what_is_gone(void)
{
	int devnull = open("/dev/null", O_RDONLY);
	int dead_low, live_mid, dead_mid, live_high;
	unsigned int i;

	if (devnull < 0)
		BUG("fd pool: cannot open /dev/null");
	/* dead_low < live_mid < dead_mid < live_high, so the numbers are
	 * real: the test closes two of them and leaves two open. */
	dead_low = fcntl(devnull, F_DUPFD, 300);
	live_mid = dead_low < 0 ? -1 : fcntl(devnull, F_DUPFD, dead_low + 1);
	dead_mid = live_mid < 0 ? -1 : fcntl(devnull, F_DUPFD, live_mid + 1);
	live_high = dead_mid < 0 ? -1 : fcntl(devnull, F_DUPFD, dead_mid + 1);
	if (live_high < 0)
		BUG("fd pool: cannot get four fds above 300");
	close(dead_low);
	close(dead_mid);

	for (i = 0; i < 2; i++) {
		unsigned int flags = CR_CLOEXEC_ONLY | (i ? CR_UNSHARE : 0);
		const char *name = i ? "CLOEXEC_ONLY|UNSHARE" : "CLOEXEC_ONLY";

		reset();
		pool_add(true, dead_low, OBJ_FD_EVENTFD);
		pool_add(true, live_mid, OBJ_FD_PIPE);
		pool_add(true, dead_mid, OBJ_FD_TIMERFD);
		pool_add(true, live_high, OBJ_FD_SOCKET);
		pool_add(true, 90010, OBJ_FD_MEMFD);
		run_close_range(dead_low, dead_mid, flags, 0);
		check("a pooled fd the kernel no longer has stayed pooled",
		      name, pool_count(dead_low) == 0 &&
		      pool_count(dead_mid) == 0);
		check("a pooled fd that is still open was retired", name,
		      pool_count(live_mid) == 1);
		check("an object outside the span was retired", name,
		      pool_count(live_high) == 1 && pool_count(90010) == 1);
		check("the fds found gone were not reported one by one", name,
		      closes == 2 && reported_closed(dead_low) &&
		      reported_closed(dead_mid));
		check("the report named a fd that is still open", name,
		      !reported_closed(live_mid) && !reported_closed(live_high));
		check("a span was reported for a close of some of it", name,
		      range_closes == 0);
	}

	/* The window [live_mid, dead_mid] is what the call leaves alone: the
	 * gone fds below and above it are its doing, and the one in it, gone
	 * though it is, is not. */
	reset();
	pool_add(true, dead_low, OBJ_FD_EVENTFD);
	pool_add(true, live_mid, OBJ_FD_PIPE);
	pool_add(true, dead_mid, OBJ_FD_TIMERFD);
	pool_add(true, live_high, OBJ_FD_SOCKET);
	pool_add(true, 90010, OBJ_FD_MEMFD);
	run_close_range(live_mid, dead_mid, CR_EXCEPT | CR_CLOEXEC_ONLY, 0);
	check("a gone fd outside the window stayed pooled",
	      "EXCEPT|CLOEXEC_ONLY",
	      pool_count(dead_low) == 0 && pool_count(90010) == 0);
	check("an object inside the window was retired", "EXCEPT|CLOEXEC_ONLY",
	      pool_count(live_mid) == 1 && pool_count(dead_mid) == 1);
	check("an open fd outside the window was retired",
	      "EXCEPT|CLOEXEC_ONLY", pool_count(live_high) == 1);
	check("the fds found gone were not reported one by one",
	      "EXCEPT|CLOEXEC_ONLY", closes == 2 &&
	      reported_closed(dead_low) && reported_closed(90010));
	check("the report named a fd the call left open",
	      "EXCEPT|CLOEXEC_ONLY", !reported_closed(live_mid) &&
	      !reported_closed(dead_mid) && !reported_closed(live_high));
	check("a span was reported for a close of some of it",
	      "EXCEPT|CLOEXEC_ONLY", range_closes == 0);

	close(live_mid);
	close(live_high);
	close(devnull);
}

/* Marking close-on-exec closes nothing, and the kernel never answers a
 * flags word it does not know with a zero. */
static void close_range_that_closes_nothing(void)
{
	static const unsigned int flags[] = {
		CR_CLOEXEC, CR_CLOEXEC | CR_UNSHARE, CR_CLOEXEC | CR_EXCEPT,
		CR_CLOEXEC | CR_CLOEXEC_ONLY, 1U << 30, 1U << 31,
		CR_EXCEPT | (1U << 5),
	};
	unsigned int i;

	for (i = 0; i < sizeof(flags) / sizeof(flags[0]); i++) {
		char name[48];

		snprintf(name, sizeof(name), "close_range flags %#x", flags[i]);
		reset();
		pool_add(true, 90025, OBJ_FD_SOCKET);
		run_close_range(90020, 90030, flags[i], 0);
		check("a close_range that closed nothing retired objects",
		      name, range_retires == 0 && pool_count(90025) == 1);
		check("a close_range that closed nothing reported a close",
		      name, range_closes == 0 && closes == 0);
	}
}

/* [lo, ~0U] is how a caller closes everything above lo.  The retire
 * walks the pool, so it reaches every object however far up the range
 * goes, where the span the call reports is capped. */
static void close_range_to_the_top_walks_the_pool(void)
{
	reset();
	pool_add(true, 90010, OBJ_FD_EVENTFD);
	pool_add(true, 90020, OBJ_FD_PIPE);
	pool_add(true, 90015 + 5000, OBJ_FD_SOCKET);
	run_close_range(90015, UINT_MAX, 0, 0);
	check("an object above lo survived a close_range to UINT_MAX",
	      "close_range", pool_find(90020, OBJ_FD_PIPE) == NULL &&
	      pool_find(90015 + 5000, OBJ_FD_SOCKET) == NULL);
	check("an object below lo was retired by a close_range to UINT_MAX",
	      "close_range", pool_find(90010, OBJ_FD_EVENTFD) != NULL);
	check("the retire was not given the whole range", "close_range",
	      range_retires == 1 && range_retired_lo == 90015 &&
	      range_retired_hi == UINT_MAX);
}

/* A call that failed closed nothing, and a snapshot that names no range
 * the kernel could have closed is not acted on.  The slots the post
 * handler is called with are not what it acts on either. */
static void close_range_guards(void)
{
	reset();
	pool_add(true, 90025, OBJ_FD_SOCKET);
	run_close_range(90020, 90030, 0, (unsigned long) -1L);
	check("a close_range that failed changed the pool", "close_range",
	      range_retires == 0 && range_closes == 0 &&
	      pool_count(90025) == 1);

	run_close_range(90030, 90020, 0, 0);
	check("an inverted range retired objects", "close_range",
	      range_retires == 0 && pool_count(90025) == 1);

	run_close_range(90030, 90020, CR_EXCEPT, 0);
	check("an inverted EXCEPT window retired objects", "close_range",
	      range_retires == 0 && pool_count(90025) == 1);

	run_close_range(1U << 31, UINT_MAX, 0, 0);
	check("a range of negative fds retired objects", "close_range",
	      range_retires == 0 && pool_count(90025) == 1);

	/* A stray write to the slots after the call must not redirect the
	 * retire: it destroys objects. */
	reset();
	pool_add(true, 90025, OBJ_FD_SOCKET);
	pool_add(true, 90050, OBJ_FD_PIPE);
	stomped_args = true;
	run_close_range(90020, 90030, 0, 0);
	stomped_args = false;
	check("a stomped slot redirected the retire", "close_range",
	      range_retired_lo == 90020 && range_retired_hi == 90030 &&
	      pool_find(90050, OBJ_FD_PIPE) != NULL &&
	      pool_find(90025, OBJ_FD_SOCKET) == NULL);
}

/* The generator draws the flags from the entry's list, so the list is
 * what the guard and the retire above have to cover: every flag the
 * kernel reads, and none it does not. */
static void close_range_offers_the_flags_it_handles(void)
{
	const struct arglist *list = &syscall_close_range.arg_params[2].list;
	unsigned long offered = 0;
	unsigned int i;

	for (i = 0; i < list->num; i++)
		offered |= list->values[i];
	check("the flags offered are not the flags the handlers cover",
	      "close_range", offered == (CR_UNSHARE | CR_CLOEXEC | CR_EXCEPT |
					 CR_CLOEXEC_ONLY));
}

/* close_range()'s disposable high-fd sandbox, which its sanitiser opens
 * on first use: where it starts and the most slots it takes. */
#define SANDBOX_BASE		2048
#define SANDBOX_SLOTS		64

/* The sanitiser's last word on the range, whatever shape it picked: the
 * kernel is never told to close a protected fd.  A plain range holds none
 * of them.  EXCEPT closes everything outside the range, so there the
 * range holds all of them.  The fake child's protected fds are stderr and
 * its two kcov fds. */
static void close_range_sanitiser_spares_protected_fds(void)
{
	static const struct {
		unsigned long a1, a2;
	} presets[] = {
		{ 90000, 90010 },	/* clear of every protected fd */
		{ 90010, 90000 },	/* inverted; may come out upright */
		{ 3, 90100 },		/* holds one kcov fd, not the other */
		{ 90100, 90101 },	/* the kcov pair, not stderr */
		{ 0, 1 },		/* below stderr */
		{ 3, UINT_MAX },	/* open-ended */
		{ UINT_MAX, UINT_MAX },	/* gen_arg_fd's exhaustion fallback */
	};
	static const unsigned int flagsets[] = {
		0, CR_UNSHARE, CR_CLOEXEC_ONLY, CR_EXCEPT,
		CR_EXCEPT | CR_UNSHARE, CR_EXCEPT | CR_CLOEXEC_ONLY,
		CR_EXCEPT | CR_CLOEXEC,
	};
	static const unsigned int protected_fds[] = {
		STDERR_FILENO, KCOV_FD, KCOV_CMP_FD,
	};
	const unsigned int npresets = sizeof(presets) / sizeof(presets[0]);
	const unsigned int nflagsets = sizeof(flagsets) / sizeof(flagsets[0]);
	static struct syscallrecord rec;
	unsigned int except_calls = 0, plain_calls = 0;
	unsigned int widened = 0, truncated = 0;
	unsigned int n, p;

	/* The registry the cases expect: stderr and the fake child's kcov
	 * pair, and nothing in between. */
	if (lowest_protected_fd_in_range(STDERR_FILENO + 1, KCOV_FD - 1) >= 0)
		BUG("fd pool: an unexpected fd is protected");

	kcov_shm = calloc(1, sizeof(*kcov_shm));
	if (kcov_shm == NULL)
		BUG("fd pool: cannot allocate the kcov diag block");
	rnd_seed(1);

	for (n = 0; n < 150 * npresets * nflagsets; n++) {
		unsigned int w = n / nflagsets % npresets;
		unsigned int f = n % nflagsets;
		unsigned long before =
			kcov_shm->pc_diag.close_range_protect_truncate_count;
		bool ok = true, widened_now = false, truncated_now = false;
		unsigned int lo, hi, flags;
		char name[96];

		memset(&rec, 0, sizeof(rec));
		rec.a1 = presets[w].a1;
		rec.a2 = presets[w].a2;
		rec.a3 = flagsets[f];
		syscall_close_range.sanitise(&rec);
		lo = (unsigned int) rec.a1;
		hi = (unsigned int) rec.a2;
		flags = (unsigned int) rec.a3;

		/* An inverted range is refused before anything is closed. */
		if (lo <= hi) {
			for (p = 0; p < 3; p++) {
				bool inside = lo <= protected_fds[p] &&
					      protected_fds[p] <= hi;

				ok = ok && (inside == !!(flags & CR_EXCEPT));
			}
			if (flags & CR_EXCEPT) {
				except_calls++;
				widened_now = lo == STDERR_FILENO &&
					      hi == KCOV_CMP_FD;
			} else {
				plain_calls++;
				truncated_now = lo == 3 && hi == KCOV_FD - 1;
			}
		}
		widened += widened_now;
		truncated += truncated_now;

		snprintf(name, sizeof(name),
			 "sanitise(preset %u, flags %#x) -> [%u, %u], flags %#x",
			 w, flagsets[f], lo, hi, flags);
		check(flags & CR_EXCEPT ?
		      "EXCEPT left a protected fd outside its window" :
		      "a plain range sweeps a protected fd", name, ok);
		check("a rewritten range was not counted exactly once", name,
		      (!widened_now && !truncated_now) ||
		      kcov_shm->pc_diag.close_range_protect_truncate_count ==
		      before + 1);

		/* Release the snapshot sanitise took. */
		rec.retval = (unsigned long) -1L;
		rec.errno_post = EINVAL;
		syscall_close_range.post(&rec);
		if (!ok)
			goto out;
	}

	/* The loop above is only worth anything if it reached the shapes
	 * the guard acts on. */
	check("the sanitiser never produced an EXCEPT range", "close_range",
	      except_calls >= 100);
	check("the sanitiser never produced a plain range", "close_range",
	      plain_calls >= 100);
	check("the sanitiser never widened an EXCEPT range", "close_range",
	      widened > 0);
	check("the sanitiser never truncated a plain range", "close_range",
	      truncated > 0);

out:
	free(kcov_shm);
	kcov_shm = NULL;
}

/* The sanitiser's snapshot records the triple it vetted, and the guard on
 * the range only means something if that triple is what reaches the
 * kernel.  Chain substitution rewrites one slot after the sanitiser, and
 * all three take a number: a return of 8 in the flags is EXCEPT, a pid in
 * max_fd runs the range back over the kcov fds.  validate_arg_coupling()
 * has to pass a call as vetted, judging each slot as the kernel reads it,
 * refuse any other, and refuse a record whose snapshot cannot vouch for
 * it: an unvetted range does more harm than one wasted call. */
static void close_range_validator_holds_the_vetted_range(void)
{
	static const struct {
		unsigned long a1, a2, a3;
	} presets[] = {
		{ 90000, 90010, 0 },
		{ 3, 90100, CR_EXCEPT },
		{ 90010, 90000, CR_UNSHARE },
		{ UINT_MAX, UINT_MAX, CR_EXCEPT | CR_CLOEXEC_ONLY },
		{ 5, 9, CR_CLOEXEC },
	};
	const unsigned int npresets = sizeof(presets) / sizeof(presets[0]);
	struct syscallentry entry = syscall_close_range;
	struct syscallentry other = { .name = "probe", .num_args = 3 };
	static struct syscallrecord rec;
	unsigned long *const slot[3] = { &rec.a1, &rec.a2, &rec.a3 };
	struct close_range_snap *snap;
	unsigned long was;
	unsigned int n, s;

	rnd_seed(1);

	/* Whatever the sanitiser draws is a call it vetted. */
	for (n = 0; n < 500; n++) {
		memset(&rec, 0, sizeof(rec));
		rec.entry = &entry;
		rec.a1 = presets[n % npresets].a1;
		rec.a2 = presets[n % npresets].a2;
		rec.a3 = presets[n % npresets].a3;
		entry.sanitise(&rec);
		check("a call the sanitiser vetted was refused", "close_range",
		      validate_arg_coupling(&rec, rec.entry) == 0);
		rec.retval = (unsigned long) -1L;
		rec.errno_post = EINVAL;
		entry.post(&rec);
	}

	memset(&rec, 0, sizeof(rec));
	rec.entry = &entry;
	rec.a1 = 90000;
	rec.a2 = 90010;
	entry.sanitise(&rec);
	snap = (struct close_range_snap *) rec.post_state;

	/* Each slot, rewritten to what a substitute can be: EXCEPT, a value
	 * past the base the protected fds sit above, all ones, and the two
	 * ways an upper half can come along.  Only a rewrite the kernel reads
	 * differently is refused. */
	for (s = 0; s < 3; s++) {
		was = *slot[s];
		for (n = 0; n < 6; n++) {
			unsigned long sub;
			bool changed;
			char name[64];

			switch (n) {
			case 0: sub = CR_EXCEPT; break;
			case 1: sub = PROTECTED_FD_HIGH_BASE + 5; break;
			case 2: sub = UINT_MAX; break;
			case 3: sub = was | (1UL << 40); break;
			case 4: sub = (1UL << 40) | (was ^ 1); break;
			default: sub = was; break;
			}
			changed = (unsigned int) sub != (unsigned int) was;
			*slot[s] = sub;
			snprintf(name, sizeof(name), "a%u := %#lx, vetted %#lx",
				 s + 1, sub, was);
			check(changed ? "a rewritten slot reached the kernel" :
			      "a slot the kernel reads as vetted was refused",
			      name, validate_arg_coupling(&rec, rec.entry) ==
			      (changed ? -1 : 0));
			*slot[s] = was;
		}
	}

	/* Nothing vouches for the range without its snapshot: none at all,
	 * a pid where the pointer was, one the ownership table does not
	 * hold, or one whose magic is not close_range's. */
	rec.post_state = 0;
	check("a call with no snapshot was passed", "close_range",
	      validate_arg_coupling(&rec, rec.entry) == -1);
	rec.post_state = 12345;
	check("a call whose snapshot is a pid was passed", "close_range",
	      validate_arg_coupling(&rec, rec.entry) == -1);
	rec.post_state = (unsigned long) snap;
	post_state_disowned = snap;
	check("a call whose snapshot is not owned was passed", "close_range",
	      validate_arg_coupling(&rec, rec.entry) == -1);
	post_state_disowned = NULL;
	snap->magic ^= 1UL;
	check("a call whose snapshot has the wrong magic was passed",
	      "close_range", validate_arg_coupling(&rec, rec.entry) == -1);
	snap->magic ^= 1UL;
	check("a call refused for its snapshot was refused once it was whole",
	      "close_range", validate_arg_coupling(&rec, rec.entry) == 0);

	/* Only close_range is held to a snapshot. */
	rec.entry = &other;
	rec.a3 = CR_EXCEPT;
	check("a syscall other than close_range was refused", "close_range",
	      validate_arg_coupling(&rec, rec.entry) == 0);
	rec.entry = &entry;

	rec.retval = (unsigned long) -1L;
	rec.errno_post = EINVAL;
	entry.post(&rec);
}

/* The socket a producer published at @fd: local, with the triplet
 * { @family, @type, @protocol }. */
static bool is_socket_with(int fd, unsigned int family, unsigned int type,
			   unsigned int protocol)
{
	struct pool_entry *e = pool_find(fd, OBJ_FD_SOCKET);

	return e != NULL && e->local && pool_count(fd) == 1 &&
	       e->obj.sockinfo.triplet.family == family &&
	       e->obj.sockinfo.triplet.type == type &&
	       e->obj.sockinfo.triplet.protocol == protocol;
}

static void run_socket(unsigned long family, unsigned long type,
		       unsigned long protocol, unsigned long retval)
{
	static struct syscallrecord rec;

	memset(&rec, 0, sizeof(rec));
	rec.a1 = family;
	rec.a2 = type;
	rec.a3 = protocol;
	rec.retval = retval;
	rec.errno_post = (retval == (unsigned long) -1L) ? EAFNOSUPPORT : 0;

	forget_calls();
	syscall_socket.post(&rec);
}

/* The snapshot syscalls/socket/socketpair.c installs and its post handler
 * reads back. */
struct socketpair_snap {
	unsigned long magic;
	uint64_t poison_seed;
};
#define SOCKETPAIR_SNAP_MAGIC	0x534F434B5F4D4147UL

/* Run socketpair's post handler on a call for the triplet that returned
 * @retval and wrote @sv. */
static void run_socketpair(unsigned long family, unsigned long type,
			   unsigned long protocol, int *sv,
			   unsigned long retval)
{
	static struct syscallrecord rec;
	struct socketpair_snap *snap = calloc(1, sizeof(*snap));

	if (snap == NULL)
		BUG("fd pool: cannot allocate a socketpair snapshot");
	snap->magic = SOCKETPAIR_SNAP_MAGIC;

	memset(&rec, 0, sizeof(rec));
	rec.a1 = family;
	rec.a2 = type;
	rec.a3 = protocol;
	rec.a4 = (unsigned long) sv;
	rec.post_state = (unsigned long) snap;
	rec.retval = retval;

	forget_calls();
	syscall_socketpair.ret_objtype_via_post(&rec);
	free(snap);
}

/* Run an accept or accept4 post handler on a call that took a connection
 * on @listener and returned @retval. */
static void run_accept(const struct syscallentry *entry, int listener,
		       unsigned long retval)
{
	static struct syscallrecord rec;

	memset(&rec, 0, sizeof(rec));
	rec.a1 = (unsigned long) listener;
	rec.retval = retval;
	rec.errno_post = (retval == (unsigned long) -1L) ? EAGAIN : 0;

	forget_calls();
	entry->post(&rec);
}

/* The multiplexer's args block: four words are all any call here uses.
 * post_socketcall() hands it to deferred_freeptr(), which turns away a block
 * zmalloc_tracked() did not make, with one line on stderr, so it is still
 * ours to free. */
static void run_socketcall(unsigned long call, unsigned long a0,
			   unsigned long a1, unsigned long a2,
			   unsigned long a3, unsigned long retval)
{
	static struct syscallrecord rec;
	unsigned long *args = calloc(6, sizeof(*args));

	if (args == NULL)
		BUG("fd pool: cannot allocate a socketcall args block");
	args[0] = a0;
	args[1] = a1;
	args[2] = a2;
	args[3] = a3;

	memset(&rec, 0, sizeof(rec));
	rec.a1 = call;
	rec.a2 = (unsigned long) args;
	rec.post_state = (unsigned long) args;
	rec.retval = retval;

	forget_calls();
	syscall_socketcall.post(&rec);
	free(args);
}

/* socket() publishes the fd it returned as a local socket with the
 * triplet it was called with, flags and all, and leaves it open. */
static void socket_publishes_a_local_socket(void)
{
	int fd = open("/dev/null", O_RDONLY);

	if (fd < 0)
		BUG("fd pool: cannot open /dev/null");

	reset();
	pool_add(true, 90010, OBJ_FD_EVENTFD);
	run_socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, NEW);
	check("a new socket is not the local socket the call made", "socket",
	      is_socket_with(NEW, AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0) &&
	      published == 1);
	check("a socket() retired an object at another number", "socket",
	      pool_find(90010, OBJ_FD_EVENTFD) != NULL && retires == 0);

	reset();
	run_socket(AF_UNIX, SOCK_DGRAM, 0, (unsigned long) -1L);
	check("a socket() that failed published something", "socket",
	      published == 0);

	/* A family no protocol table covers: the fd is closed unpooled. */
	reset();
	run_socket(TRINITY_PF_MAX, SOCK_STREAM, 0, (unsigned long) fd);
	check("a socket of an unknown family was pooled", "socket",
	      published == 0 && pool_count(fd) == 0);
	check("a socket of an unknown family was left open", "socket",
	      fcntl(fd, F_GETFD) == -1);
}

/* socketpair() publishes each end it wrote back, as a local socket with
 * the call's triplet, unless the number could not be a pooled fd or the
 * pool already tracks it. */
static void socketpair_publishes_each_end(void)
{
	int sv[2] = { NEW, NEW + 1 };
	int stdio[2] = { 1, FD_NR_MAX };

	reset();
	run_socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv, 0);
	check("socketpair did not publish both ends as local sockets",
	      "socketpair", published == 2 &&
	      is_socket_with(NEW, AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0) &&
	      is_socket_with(NEW + 1, AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0));

	reset();
	pool_add(true, NEW, OBJ_FD_SOCKET);
	run_socketpair(AF_UNIX, SOCK_STREAM, 0, sv, 0);
	check("socketpair published an end the pool already had",
	      "socketpair", published == 1 && pool_count(NEW) == 1 &&
	      is_socket_with(NEW + 1, AF_UNIX, SOCK_STREAM, 0));

	reset();
	run_socketpair(AF_UNIX, SOCK_STREAM, 0, stdio, 0);
	check("socketpair published a stdio or out-of-range number",
	      "socketpair", published == 0);

	reset();
	run_socketpair(AF_UNIX, SOCK_STREAM, 0, sv, (unsigned long) -1L);
	check("a socketpair that failed published something", "socketpair",
	      published == 0);
}

/* An accepted socket inherits the triplet of the listener it came
 * from, when the child's global snapshot has the listener as a socket. */
static void accept_inherits_the_listeners_triplet(void)
{
	const struct syscallentry *entries[] = {
		&syscall_accept, &syscall_accept4,
	};
	unsigned int i;

	for (i = 0; i < 2; i++) {
		const char *name = entries[i]->name;
		struct pool_entry *e;

		reset();
		pool_add(false, SRC, OBJ_FD_SOCKET);
		pool_find(SRC, OBJ_FD_SOCKET)->obj.sockinfo.triplet =
			(struct socket_triplet) { 2, 1, 6 };
		run_accept(entries[i], SRC, NEW);
		check("an accepted socket did not inherit the listener's triplet",
		      name, is_socket_with(NEW, 2, 1, 6) && published == 1);
		check("the listener was disturbed by an accept", name,
		      pool_find(SRC, OBJ_FD_SOCKET) != NULL);

		/* A listener the snapshot does not hold, or does not hold as
		 * a socket, passes nothing on; the socket is pooled all the
		 * same. */
		reset();
		run_accept(entries[i], SRC, NEW);
		check("a socket from an untracked listener was not pooled bare",
		      name, is_socket_with(NEW, 0, 0, 0) && published == 1);

		/* The pipe's own fields sit where a socket's triplet would,
		 * so a copy taken from it would not come out zero. */
		reset();
		pool_add(false, SRC, OBJ_FD_PIPE);
		pool_find(SRC, OBJ_FD_PIPE)->obj.pipeobj.fd = SRC;
		pool_find(SRC, OBJ_FD_PIPE)->obj.pipeobj.flags = 7;
		run_accept(entries[i], SRC, NEW);
		e = pool_find(NEW, OBJ_FD_SOCKET);
		check("a socket accepted on a pipe's number took the pipe's fields",
		      name, e != NULL && e->local &&
		      e->obj.sockinfo.triplet.family == 0 &&
		      e->obj.sockinfo.triplet.type == 0 &&
		      e->obj.sockinfo.triplet.protocol == 0);

		reset();
		pool_add(false, SRC, OBJ_FD_SOCKET);
		run_accept(entries[i], SRC, (unsigned long) -1L);
		check("an accept that failed published something", name,
		      published == 0);
	}
}

/* socketcall() reaches the same publishes through its own switch. */
static void socketcall_publishes_like_the_calls_it_carries(void)
{
	int sv[2] = { NEW, NEW + 1 };
	int fd = open("/dev/null", O_RDONLY);

	if (fd < 0)
		BUG("fd pool: cannot open /dev/null");

	reset();
	run_socketcall(1 /* SYS_SOCKET */, AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC,
		       0, 0, NEW);
	check("socketcall(SYS_SOCKET) did not publish a local socket",
	      "socketcall",
	      is_socket_with(NEW, AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0) &&
	      published == 1);

	reset();
	run_socketcall(1 /* SYS_SOCKET */, TRINITY_PF_MAX, SOCK_STREAM, 0, 0,
		       (unsigned long) fd);
	check("socketcall(SYS_SOCKET) pooled a socket of an unknown family",
	      "socketcall", published == 0 && pool_count(fd) == 0);
	check("socketcall(SYS_SOCKET) left a socket of an unknown family open",
	      "socketcall", fcntl(fd, F_GETFD) == -1);

	reset();
	run_socketcall(1 /* SYS_SOCKET */, AF_UNIX, SOCK_STREAM, 0, 0,
		       (unsigned long) -1L);
	check("a socketcall(SYS_SOCKET) that failed published something",
	      "socketcall", published == 0);

	reset();
	run_socketcall(8 /* SYS_SOCKETPAIR */, AF_UNIX, SOCK_STREAM, 0,
		       (unsigned long) sv, 0);
	check("socketcall(SYS_SOCKETPAIR) did not publish both ends",
	      "socketcall", published == 2 &&
	      is_socket_with(NEW, AF_UNIX, SOCK_STREAM, 0) &&
	      is_socket_with(NEW + 1, AF_UNIX, SOCK_STREAM, 0));

	reset();
	pool_add(false, SRC, OBJ_FD_SOCKET);
	pool_find(SRC, OBJ_FD_SOCKET)->obj.sockinfo.triplet =
		(struct socket_triplet) { 10, 2, 17 };
	run_socketcall(5 /* SYS_ACCEPT */, SRC, 0, 0, 0, NEW);
	check("socketcall(SYS_ACCEPT) did not inherit the listener's triplet",
	      "socketcall", is_socket_with(NEW, 10, 2, 17) && published == 1);

	reset();
	pool_add(false, SRC, OBJ_FD_SOCKET);
	pool_find(SRC, OBJ_FD_SOCKET)->obj.sockinfo.triplet =
		(struct socket_triplet) { 10, 2, 17 };
	run_socketcall(18 /* SYS_ACCEPT4 */, SRC, 0, 0, 0, NEW);
	check("socketcall(SYS_ACCEPT4) did not inherit the listener's triplet",
	      "socketcall", is_socket_with(NEW, 10, 2, 17) && published == 1);

	reset();
	run_socketcall(5 /* SYS_ACCEPT */, SRC, 0, 0, 0, (unsigned long) -1L);
	check("a socketcall(SYS_ACCEPT) that failed published something",
	      "socketcall", published == 0);
}

enum file_kind { FILE_REG, FILE_DIR, FILE_CHR, FILE_FIFO, FILE_SOCK, FILE_NSFS };

/* The open family, as the dispatcher runs their post handlers. */
static const struct syscallentry *const open_entries[] = {
	&syscall_open, &syscall_openat, &syscall_openat2,
	&syscall_open_by_handle_at, &syscall_creat,
};

/* The how pointer in openat2's third slot, which its post handler clears
 * once the call is done. */
#define OPEN_HOW	0x4f50454eUL

/* A descriptor that names a @kind of file.  *peer gets the other end of a
 * pipe or socket pair, or -1. */
static int open_kind(enum file_kind kind, int *peer)
{
	int sv[2];

	*peer = -1;
	switch (kind) {
	case FILE_REG:
		return memfd_create("open-pool", 0);
	case FILE_DIR:
		return open(".", O_RDONLY | O_DIRECTORY);
	case FILE_CHR:
		return open("/dev/null", O_RDONLY);
	case FILE_FIFO:
		if (pipe(sv) != 0)
			return -1;
		*peer = sv[1];
		return sv[0];
	case FILE_SOCK:
		if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
			return -1;
		*peer = sv[1];
		return sv[0];
	case FILE_NSFS:
		/* What a namespace getter returns: a file on nsfs. */
		return open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
	}
	return -1;
}

static struct syscallrecord open_rec;

/* Run @entry's post handler on a call that returned @retval. */
static void run_open(const struct syscallentry *entry, unsigned long retval)
{
	memset(&open_rec, 0, sizeof(open_rec));
	if (entry == &syscall_openat2)
		open_rec.a3 = OPEN_HOW;
	open_rec.retval = retval;
	open_rec.errno_post = (retval == (unsigned long) -1L) ? ENOENT : 0;

	forget_calls();
	entry->post(&open_rec);
}

/* A file or a directory the call returned joins the child's pool, and
 * the descriptor stays open for the calls that follow. */
static void open_pools_a_file_or_directory(void)
{
	static const enum file_kind kinds[] = { FILE_REG, FILE_DIR };
	unsigned int i, k;

	for (i = 0; i < ARRAY_SIZE(open_entries); i++) {
		const char *name = open_entries[i]->name;

		for (k = 0; k < ARRAY_SIZE(kinds); k++) {
			struct pool_entry *e;
			int peer, fd;

			reset();
			fd = open_kind(kinds[k], &peer);
			if (fd < 0)
				BUG("fd pool: cannot make a descriptor to open");
			run_open(open_entries[i], (unsigned long) fd);
			e = pool_find(fd, OBJ_FD_TESTFILE);
			check("a file or directory the call returned was not pooled",
			      name, e != NULL && e->local &&
			      pool_count(fd) == 1 && published == 1);
			check("a pooled descriptor was closed", name,
			      fcntl(fd, F_GETFD) != -1);
			close(fd);
		}
	}
}

/* A device, a FIFO or a socket is closed: whatever a driver does on
 * open, and a FIFO that blocks, are not the pool's to hold, and a later
 * write must not reach them. */
static void open_closes_what_is_neither_a_file_nor_a_directory(void)
{
	static const enum file_kind kinds[] = { FILE_CHR, FILE_FIFO, FILE_SOCK };
	unsigned int i, k;

	for (i = 0; i < ARRAY_SIZE(open_entries); i++) {
		const char *name = open_entries[i]->name;

		for (k = 0; k < ARRAY_SIZE(kinds); k++) {
			int peer, fd;

			reset();
			fd = open_kind(kinds[k], &peer);
			if (fd < 0)
				BUG("fd pool: cannot make a descriptor to open");
			pool_add(true, fd, OBJ_FD_EVENTFD);
			run_open(open_entries[i], (unsigned long) fd);
			check("a device, FIFO or socket was pooled", name,
			      published == 0);
			check("a device, FIFO or socket was left open", name,
			      fcntl(fd, F_GETFD) == -1);
			check("what the number held was not retired", name,
			      retires == 1 && retired_fd == fd &&
			      pool_count(fd) == 0);
			if (peer >= 0)
				close(peer);
		}
	}
}

/* A call that failed, or returned what no fd table holds, pools and
 * retires nothing; openat2 clears the how it was handed. */
static void open_that_failed_pools_nothing(void)
{
	static const unsigned long returns[] = {
		(unsigned long) -1L, FD_NR_MAX, (unsigned long) -4096L,
	};
	unsigned int i, j;

	for (i = 0; i < ARRAY_SIZE(open_entries); i++) {
		for (j = 0; j < ARRAY_SIZE(returns); j++) {
			const char *name = open_entries[i]->name;

			reset();
			pool_add(true, NEW, OBJ_FD_PIPE);
			run_open(open_entries[i], returns[j]);
			check("a call that returned no fd changed the pool", name,
			      published == 0 && retires == 0 && destroys == 0 &&
			      pool_count(NEW) == 1 &&
			      pool_find(NEW, OBJ_FD_PIPE) != NULL);
			if (open_entries[i] == &syscall_openat2)
				check("openat2 kept its how after a failed call",
				      name, open_rec.a3 == 0);
		}
	}
}

/* The number the call returned is free or was just closed, so an object
 * from before names a file that is gone.  It goes, whether or not the new
 * file is pooled, and never takes the new object with it. */
static void open_retires_the_old_object(void)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(open_entries); i++) {
		const char *name = open_entries[i]->name;
		struct pool_entry *e;
		int peer, fd;

		/* Another type held the number. */
		reset();
		fd = open_kind(FILE_REG, &peer);
		pool_add(true, fd, OBJ_FD_SOCKET);
		run_open(open_entries[i], (unsigned long) fd);
		check("the object the number held is still pooled", name,
		      pool_find(fd, OBJ_FD_SOCKET) == NULL);
		check("the file was not pooled alone at its number", name,
		      pool_find(fd, OBJ_FD_TESTFILE) != NULL &&
		      pool_count(fd) == 1);
		check("the old object was not retired once", name,
		      retires == 1 && retired_fd == fd);
		close(fd);

		/* The same type held it: one object, and a new one. */
		reset();
		fd = open_kind(FILE_REG, &peer);
		pool_add(true, fd, OBJ_FD_TESTFILE);
		run_open(open_entries[i], (unsigned long) fd);
		e = pool_find(fd, OBJ_FD_TESTFILE);
		check("a file opened over a pooled one is not one object",
		      name, pool_count(fd) == 1);
		check("the old object was kept", name,
		      e != NULL && !e->stale);
		close(fd);
	}
}

/* A number the protected registry shields stays out of the pool, and out
 * of the retire: it is not this call's to clean up after. */
static void open_never_pools_a_protected_number(void)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(open_entries); i++) {
		const char *name = open_entries[i]->name;
		int peer, fd;

		reset();
		fd = open_kind(FILE_REG, &peer);
		fake_child.fail_nth_fd = fd;
		run_open(open_entries[i], (unsigned long) fd);
		fake_child.fail_nth_fd = -1;
		check("a protected number was pooled", name,
		      published == 0 && pool_count(fd) == 0);
		check("a protected number was left open", name,
		      fcntl(fd, F_GETFD) == -1);
		check("a protected number was retired", name, retires == 0);
	}
}

/* POOLED_FD_MAX files at most, the oldest closed through the pool's
 * destructor to make room.  The pool lists its newest object first, so a
 * pick by position finds the wrong one.  A pool already past its cap is
 * brought back under it. */
static void open_pool_is_capped_and_evicts_the_oldest(void)
{
	int fds[POOLED_FD_MAX + 8];
	unsigned int i, k, n;
	int peer, fd;

	for (n = POOLED_FD_MAX - 1; n <= POOLED_FD_MAX + 8; n += 9) {
		unsigned int excess = n < POOLED_FD_MAX ? 0 :
				      n - POOLED_FD_MAX + 1;

		reset();
		for (i = 0; i < n; i++) {
			fds[i] = open_kind(FILE_REG, &peer);
			pool_add(true, fds[i], OBJ_FD_TESTFILE);
			pool_find(fds[i], OBJ_FD_TESTFILE)->obj.slot_version =
				1000 - i;
		}

		fd = open_kind(FILE_REG, &peer);
		run_open(&syscall_openat, (unsigned long) fd);

		check("a pool below its cap lost an object, or one at it kept its excess",
		      "openat", destroys == excess);
		for (k = 0; k < destroys && k < n; k++) {
			check("an object was destroyed before an older one",
			      "openat", destroyed_fds[k] == fds[n - 1 - k]);
			check("the handler closed the number the destructor owns",
			      "openat", fcntl(fds[n - 1 - k], F_GETFD) != -1);
		}
		check("a destroy was not of the local testfile pool", "openat",
		      destroys == 0 || (destroyed_scope == OBJ_LOCAL &&
					destroyed_type == OBJ_FD_TESTFILE));
		check("the newest pooled object was destroyed", "openat",
		      pool_find(fds[0], OBJ_FD_TESTFILE) != NULL);
		check("the new file was not pooled", "openat",
		      published == 1 && pool_count(fd) == 1);
		check("the pool is not at its cap once the file is in", "openat",
		      pool_local_count(OBJ_FD_TESTFILE) == POOLED_FD_MAX);

		for (i = 0; i < n; i++)
			close(fds[i]);
		close(fd);
	}
}

/* Only a pooled result makes room: a device the call returned is closed
 * and the pool stays as it was. */
static void open_closing_a_device_does_not_evict(void)
{
	int fds[POOLED_FD_MAX];
	unsigned int i;
	int peer, fd;

	reset();
	for (i = 0; i < POOLED_FD_MAX; i++) {
		fds[i] = open_kind(FILE_REG, &peer);
		pool_add(true, fds[i], OBJ_FD_TESTFILE);
	}
	fd = open_kind(FILE_CHR, &peer);
	run_open(&syscall_open, (unsigned long) fd);
	check("closing a device evicted a pooled file", "open",
	      destroys == 0 && published == 0);

	for (i = 0; i < POOLED_FD_MAX; i++)
		close(fds[i]);
}

/* A pool head with no destructor cannot close what it owns, so nothing is
 * pooled in it: the result is closed instead of leaked. */
static void open_without_a_destructor_closes(void)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(open_entries); i++) {
		const char *name = open_entries[i]->name;
		int peer, fd;

		reset();
		no_destructor = true;
		fd = open_kind(FILE_REG, &peer);
		run_open(open_entries[i], (unsigned long) fd);
		check("a file was pooled where nothing can close it", name,
		      published == 0 && pool_count(fd) == 0);
		check("a file nothing owns was left open", name,
		      fcntl(fd, F_GETFD) == -1);
	}
}

/* The fstat oracle reports an fd the kernel handed out that points at
 * nothing; openat2 has none. */
static void open_oracle_reports_a_dead_fd(void)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(open_entries); i++) {
		const char *name = open_entries[i]->name;
		unsigned long before = shm->stats.oracle.fd_oracle_anomalies;

		reset();
		run_open(open_entries[i], NEW);
		check("a returned fd that fstat() cannot see was pooled", name,
		      published == 0 && pool_count(NEW) == 0);
		if (open_entries[i] != &syscall_openat2)
			check("the fstat oracle did not fire", name,
			      shm->stats.oracle.fd_oracle_anomalies == before + 1);
	}
}

/* openat2's struct open_how, as the uapi lays it out. */
struct open_how_view {
	uint64_t flags;
	uint64_t mode;
	uint64_t resolve;
};

/* openat2 refuses a mode unless the open creates: O_CREAT, or the whole of
 * O_TMPFILE, which glibc spells with O_DIRECTORY in it, so that an open of
 * a directory alone takes none.  The flags are a random subset of the
 * open flags, O_DIRECTORY and O_TMPFILE among them. */
static void openat2_sets_a_mode_only_for_an_open_that_creates(void)
{
	unsigned int i;

	fake_rand_bitmask_draws = true;
	for (i = 0; i < 1000; i++) {
		const struct open_how_view *how;
		struct syscallrecord rec;

		memset(&rec, 0, sizeof(rec));
		rec.a1 = (unsigned long) AT_FDCWD;
		rec.a2 = (unsigned long) "/";
		syscall_openat2.sanitise(&rec);
		how = (const struct open_how_view *) rec.a3;
		check("a mode went with flags that create nothing", "openat2",
		      how->mode == 0 || (how->flags & O_CREAT) ||
		      (how->flags & O_TMPFILE) == O_TMPFILE);
		/* The release .cleanup makes leaks here: this binary's
		 * zmalloc_tracked() registers nothing with the alloc-track. */
		free((void *) rec.post_state);
	}
	fake_rand_bitmask_draws = false;
}

/* build_open_flags() refuses O_CREAT beside O_DIRECTORY, which O_TMPFILE
 * carries too, so open, openat and openat2 keep that pair to a small share
 * of the opens that create.  The flags are a random subset of the open
 * flags, each drawn one time in two. */
static void opens_that_create_seldom_name_a_directory(void)
{
	static struct syscallentry *const entries[] = {
		&syscall_open, &syscall_openat, &syscall_openat2,
	};
	unsigned int e, i;

	fake_rand_bitmask_draws = true;
	for (e = 0; e < ARRAY_SIZE(entries); e++) {
		unsigned int creates = 0, refused = 0;

		for (i = 0; i < 4000; i++) {
			struct syscallrecord rec;
			unsigned long flags;

			memset(&rec, 0, sizeof(rec));
			if (entries[e] == &syscall_open) {
				rec.a1 = (unsigned long) "/";
			} else {
				rec.a1 = (unsigned long) AT_FDCWD;
				rec.a2 = (unsigned long) "/";
			}
			entries[e]->sanitise(&rec);
			if (entries[e] == &syscall_open)
				flags = rec.a2;
			else if (entries[e] == &syscall_openat)
				flags = rec.a3;
			else
				flags = ((const struct open_how_view *) rec.a3)->flags;
			/* As above: nothing here frees through the alloc-track. */
			free((void *) rec.post_state);

			if (!(flags & O_CREAT))
				continue;
			creates++;
			refused += (flags & O_DIRECTORY) != 0;
		}
		check("most opens that create name a directory too",
		      entries[e]->name, creates != 0 && refused * 4 < creates);
	}
	fake_rand_bitmask_draws = false;
}

/* What fstat() would say of a @mode file nothing else in the test holds. */
static struct stat stat_of(mode_t mode)
{
	struct stat st;

	memset(&st, 0, sizeof(st));
	st.st_mode = mode | 0600;
	st.st_dev = 1;
	st.st_ino = 2;
	return st;
}

/* The kinds of file fstat() tells apart: a file or a directory is the
 * pool's, and nothing else is, whatever the number. */
static void open_result_is_pooled_by_kind(void)
{
	static const struct {
		mode_t mode;
		const char *name;
		bool pooled;
	} kinds[] = {
		{ S_IFREG, "a regular file", true },
		{ S_IFDIR, "a directory", true },
		{ S_IFCHR, "a character device", false },
		{ S_IFBLK, "a block device", false },
		{ S_IFIFO, "a FIFO", false },
		{ S_IFSOCK, "a socket", false },
		{ S_IFLNK, "a symlink", false },
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(kinds); i++) {
		struct stat st = stat_of(kinds[i].mode);
		bool pooled;

		reset();
		pool_add(true, NEW, OBJ_FD_PIPE);
		forget_calls();
		pooled = pool_open_result(NEW, &st);
		check(kinds[i].pooled ? "a file or directory was refused"
				      : "a special file was pooled",
		      kinds[i].name, pooled == kinds[i].pooled);
		check("the pool does not agree with what was returned",
		      kinds[i].name, published == (kinds[i].pooled ? 1U : 0U) &&
		      pool_count(NEW) == (kinds[i].pooled ? 1U : 0U));
		check("what the number held was not retired", kinds[i].name,
		      retires == 1 && retired_fd == NEW &&
		      pool_find(NEW, OBJ_FD_PIPE) == NULL);
	}
}

/* A RET_FD retval naming a protected number is not registered; the fake
 * set_object_fd() aborts if it is. */
static void retfd_registration_skips_protected_numbers(void)
{
	struct syscallentry entry = { .name = "retfd" };
	struct syscallrecord rec = { 0 };
	unsigned long before;

	entry.ret_objtype = OBJ_FD_EVENTFD;
	rec.retval = KCOV_FD;
	reset();
	forget_calls();
	before = shm->stats.fd_runtime.stdio;
	register_returned_fd(&entry, &rec);
	check("a protected retval was registered", "register_returned_fd",
	      published == 0 && pool_count(KCOV_FD) == 0 &&
	      shm->stats.fd_runtime.stdio == before + 1);
}

/* stdio and the protected numbers are no pool's, and no call's to retire
 * under. */
static void pool_leaves_stdio_and_protected_numbers_alone(void)
{
	struct stat st = stat_of(S_IFREG);
	int peer, fd;
	unsigned long n;

	for (n = 0; n <= 2; n++) {
		reset();
		pool_add(true, (int) n, OBJ_FD_PIPE);
		forget_calls();
		check("a stdio number was pooled by an open", "open",
		      !pool_open_result((int) n, &st));
		check("a stdio number was pooled", "pool_returned_fd",
		      !pool_returned_fd((int) n));
		check("a stdio number's object was retired", "open",
		      published == 0 && retires == 0 &&
		      pool_find((int) n, OBJ_FD_PIPE) != NULL);
	}

	reset();
	fd = open_kind(FILE_REG, &peer);
	fake_child.kcov.fd = fd;
	forget_calls();
	check("the kcov fd's number was pooled by an open", "open",
	      !pool_open_result(fd, &st));
	check("the kcov fd's number was pooled", "pool_returned_fd",
	      !pool_returned_fd(fd));
	check("a protected number was retired or published", "open",
	      published == 0 && retires == 0);
	fake_child.kcov.fd = KCOV_FD;
	close(fd);
}

/* A path can reopen a protected file under a number the registry does
 * not know; a write or an ftruncate on that one tears the file as surely
 * as on the original.  Another regular file is pooled. */
static void open_result_naming_a_protected_file_is_refused(void)
{
	int *const slots[] = { &fake_child.fail_nth_fd, &fake_child.tainted_fd };
	unsigned int i, k;

	for (i = 0; i < ARRAY_SIZE(slots); i++) {
		for (k = 0; k < ARRAY_SIZE(open_entries); k++) {
			const char *name = open_entries[k]->name;
			int peer, held, alias, other;

			reset();
			held = open_kind(FILE_REG, &peer);
			alias = dup(held);
			other = open_kind(FILE_REG, &peer);
			if (held < 0 || alias < 0 || other < 0)
				BUG("fd pool: cannot make files to open");

			*slots[i] = held;
			run_open(open_entries[k], (unsigned long) alias);
			check("a second name of a protected file was pooled",
			      name, published == 0 && pool_count(alias) == 0);
			check("a second name of a protected file was left open",
			      name, fcntl(alias, F_GETFD) == -1);

			run_open(open_entries[k], (unsigned long) other);
			check("a file that is not protected was refused", name,
			      published == 1 && pool_count(other) == 1);

			*slots[i] = -1;
			close(held);
			close(other);
		}
	}
}

/* The calls the O_PATH oracle looked up and could not judge. */
#define OPENAT_INCONCLUSIVE	(shm->stats.oracle.openat_oracle_inconclusive)

/*
 * openat's O_PATH oracle compares the fd's inode with the path's, but only
 * for a path whose binding held across the call: the sanitiser looks the
 * path up just before it, the handler looks it up again just after, and an
 * fd that differs from two lookups that agree is an anomaly.  The fd comes
 * from one walk of the path and a lookup is another, so a path that moved
 * between them, or a call that is not the one the sanitiser looked at,
 * says nothing about the kernel.
 */
static const char oracle_template[] = "/tmp/trinity-openat-oracle-test.XXXXXX";
static char oracle_dir[sizeof(oracle_template)];
static char oracle_a[sizeof(oracle_template) + 2];
static char oracle_b[sizeof(oracle_template) + 2];
static char oracle_c[sizeof(oracle_template) + 2];

/* Three files at @oracle_a, @oracle_b and @oracle_c, in a directory of
 * their own: three inodes. */
static void oracle_files(void)
{
	const char *const paths[] = { oracle_a, oracle_b, oracle_c };
	unsigned int i;
	int fd;

	if (oracle_a[0] == '\0') {
		memcpy(oracle_dir, oracle_template, sizeof(oracle_template));
		if (mkdtemp(oracle_dir) == NULL)
			BUG("fd pool: no scratch directory for the oracle");
		snprintf(oracle_a, sizeof(oracle_a), "%s/a", oracle_dir);
		snprintf(oracle_b, sizeof(oracle_b), "%s/b", oracle_dir);
		snprintf(oracle_c, sizeof(oracle_c), "%s/c", oracle_dir);
	}
	for (i = 0; i < ARRAY_SIZE(paths); i++) {
		unlink(paths[i]);
		fd = open(paths[i], O_CREAT | O_WRONLY, 0600);
		if (fd < 0)
			BUG("fd pool: cannot make an oracle file");
		close(fd);
	}
}

static void oracle_files_remove(void)
{
	unlink(oracle_a);
	unlink(oracle_b);
	unlink(oracle_c);
	rmdir(oracle_dir);
	oracle_a[0] = '\0';
}

static int open_o_path(const char *path)
{
	int fd = open(path, O_PATH);

	if (fd < 0)
		BUG("fd pool: cannot open a path with O_PATH");
	return fd;
}

/* openat's sanitiser over open_rec.  Every case needs it to leave a1 and a2
 * as they were set, which holds while the stand-in for get_testfile_path()
 * in arg_coupling_test.c returns NULL: one that returned a path would have
 * the sanitiser repoint the call, and the cases would judge another file. */
static void sanitise_openat_rec(void)
{
	unsigned long a1 = open_rec.a1, a2 = open_rec.a2;

	syscall_openat.sanitise(&open_rec);
	if (open_rec.a1 != a1 || open_rec.a2 != a2)
		BUG("fd pool: openat's sanitiser repointed the call");
}

/* That sanitiser over (AT_FDCWD, @path), with O_PATH and whatever flags it
 * ORs in, none of which keeps the oracle off a path that is no symlink.
 * The call is left in open_rec. */
static void sanitise_openat_path(const char *path)
{
	memset(&open_rec, 0, sizeof(open_rec));
	open_rec.a1 = (unsigned long) AT_FDCWD;
	open_rec.a2 = (unsigned long) path;
	open_rec.a3 = O_PATH;
	sanitise_openat_rec();
}

/* Run openat's post handler on open_rec as a call that returned @fd, and
 * count the anomalies it reported. */
static unsigned long post_openat_path(int fd)
{
	unsigned long before = shm->stats.oracle.fd_oracle_anomalies;

	open_rec.retval = (unsigned long) fd;
	reset();
	forget_calls();
	syscall_openat.post(&open_rec);
	return shm->stats.oracle.fd_oracle_anomalies - before;
}

/*
 * openat (AT_FDCWD, @path, @flags) through the sanitiser and the post
 * handler, as a call that returned an fd on @fd_path, left in *@fdp, and
 * the anomalies counted.  The call is made again until its two lookups
 * agree: an entry another process makes or removes in a directory on the
 * path, /tmp among them, changes that directory's ctime between them, which
 * the oracle cannot tell from the path moving.
 */
#define HELD_TRIES	16

static unsigned long held_openat_path(const char *path, unsigned long flags,
				      const char *fd_path, int *fdp)
{
	unsigned int tries;

	for (tries = 0; tries < HELD_TRIES; tries++) {
		unsigned long inconclusive = OPENAT_INCONCLUSIVE, anomalies;

		memset(&open_rec, 0, sizeof(open_rec));
		open_rec.a1 = (unsigned long) AT_FDCWD;
		open_rec.a2 = (unsigned long) path;
		open_rec.a3 = flags;
		sanitise_openat_rec();
		*fdp = open_o_path(fd_path);
		anomalies = post_openat_path(*fdp);
		if (OPENAT_INCONCLUSIVE == inconclusive)
			return anomalies;
		close(*fdp);
	}
	BUG("fd pool: the O_PATH oracle never found a binding that held");
	return 0;
}

/* The fd is the file the path names, or another file with the path
 * holding still: the oracle clears the first and fires on the second, and
 * pools the file either way.  A binding that holds is judged, never
 * counted as inconclusive, or held_openat_path() runs out of calls. */
static void openat_oracle_compares_the_inode(void)
{
	int fd;

	oracle_files();
	check("the O_PATH oracle fired on the file the path names", "openat",
	      held_openat_path(oracle_a, O_PATH, oracle_a, &fd) == 0);
	check("a file the oracle cleared was not pooled", "openat",
	      published == 1 && pool_count(fd) == 1);
	close(fd);

	/* O_NOFOLLOW changes only what a trailing symlink opens, so a call
	 * on a regular file is judged with it as well. */
	oracle_files();
	check("the O_PATH oracle did not judge an O_NOFOLLOW call", "openat",
	      held_openat_path(oracle_a, O_PATH | O_NOFOLLOW, oracle_b, &fd) == 1);
	close(fd);

	oracle_files();
	check("the O_PATH oracle missed an inode mismatch", "openat",
	      held_openat_path(oracle_a, O_PATH, oracle_b, &fd) == 1);
	check("a file the oracle flagged was not pooled", "openat",
	      published == 1 && pool_count(fd) == 1);
	close(fd);
	oracle_files_remove();
}

/* The sanitiser looks @oracle_a up, @oracle_b is renamed over it, and the
 * open returns an fd on @fd_path, opened before the rename when @open_first
 * and after it when not.  Returns the anomalies the post handler counted. */
static unsigned long renamed_path_anomalies(bool open_first,
					    const char *fd_path)
{
	unsigned long anomalies, inconclusive = OPENAT_INCONCLUSIVE;
	int fd = -1;

	oracle_files();
	sanitise_openat_path(oracle_a);
	if (open_first)
		fd = open_o_path(fd_path);
	if (rename(oracle_b, oracle_a) != 0)
		BUG("fd pool: cannot rename over the O_PATH oracle's file");
	if (!open_first)
		fd = open_o_path(fd_path);
	anomalies = post_openat_path(fd);
	check("a file whose path moved was not pooled", "openat",
	      published == 1 && pool_count(fd) == 1);
	check("a path that moved was not counted as inconclusive once",
	      "openat", OPENAT_INCONCLUSIVE == inconclusive + 1);
	close(fd);
	return anomalies;
}

/* Whether @fd is a directory on another filesystem than @path. */
static bool on_another_filesystem(int fd, const char *path)
{
	struct stat st_fd, st_path;

	return fstat(fd, &st_fd) == 0 && stat(path, &st_path) == 0 &&
	       S_ISDIR(st_fd.st_mode) && st_fd.st_dev != st_path.st_dev;
}

/* A path that moved, a procfs magic link that names another file for the
 * open than for the lookups either side of it, an fd on procfs, and a
 * directory fd on another filesystem: none is the kernel's doing, and none
 * is reported. */
static void openat_oracle_ignores_a_path_that_moved(void)
{
	unsigned long inconclusive;
	char link[64];
	int afd, bfd, fd, slot;

	/* After the open the fd keeps the old inode and the later lookup
	 * finds the new one; before it, the fd and the later lookup agree
	 * and the sanitiser's lookup is the stale one; and an fd that is
	 * neither file leaves nothing to say the binding held. */
	check("a path renamed over after the open was reported", "openat",
	      renamed_path_anomalies(true, oracle_a) == 0);
	check("a path renamed over before the open was reported", "openat",
	      renamed_path_anomalies(false, oracle_a) == 0);
	check("an fd unlike both lookups of a path that moved was reported",
	      "openat", renamed_path_anomalies(false, oracle_c) == 0);

	/* The path is gone by the later lookup. */
	oracle_files();
	sanitise_openat_path(oracle_a);
	fd = open_o_path(oracle_a);
	if (unlink(oracle_a) != 0)
		BUG("fd pool: cannot unlink the O_PATH oracle's file");
	inconclusive = OPENAT_INCONCLUSIVE;
	check("a path unlinked after the open was reported", "openat",
	      post_openat_path(fd) == 0);
	check("a path that was unlinked was not counted as inconclusive",
	      "openat", OPENAT_INCONCLUSIVE == inconclusive + 1);
	close(fd);

	/* a moves away and comes back inside the window, so the open finds
	 * b and both lookups find a.  The move changes a's ctime, which the
	 * kernel keeps at the coarse clock's grain, so a tick passes after
	 * the sanitiser's lookup first. */
	oracle_files();
	sanitise_openat_path(oracle_a);
	nanosleep(&(const struct timespec) { 0, 20 * 1000 * 1000 }, NULL);
	if (rename(oracle_a, oracle_c) != 0 || rename(oracle_b, oracle_a) != 0)
		BUG("fd pool: cannot move the O_PATH oracle's file away");
	fd = open_o_path(oracle_a);
	if (rename(oracle_a, oracle_b) != 0 || rename(oracle_c, oracle_a) != 0)
		BUG("fd pool: cannot move the O_PATH oracle's file back");
	inconclusive = OPENAT_INCONCLUSIVE;
	check("a path that moved away and back was reported", "openat",
	      post_openat_path(fd) == 0);
	check("a path that moved away and back was not counted as inconclusive",
	      "openat", OPENAT_INCONCLUSIVE == inconclusive + 1);
	close(fd);

	/* An automount trigger opened with O_DIRECTORY: the fd lands on the
	 * root of what it mounted while both lookups stay on the trigger.  A
	 * directory on another filesystem stands in for that root. */
	fd = open("/dev", O_PATH | O_DIRECTORY);
	if (fd < 0 || !on_another_filesystem(fd, oracle_dir)) {
		if (fd >= 0)
			close(fd);
		fd = open("/sys", O_PATH | O_DIRECTORY);
	}
	if (fd >= 0 && on_another_filesystem(fd, oracle_dir)) {
		sanitise_openat_path(oracle_dir);
		inconclusive = OPENAT_INCONCLUSIVE;
		check("a directory fd on another filesystem was reported",
		      "openat", post_openat_path(fd) == 0);
		check("a directory fd on another filesystem was not counted as inconclusive",
		      "openat", OPENAT_INCONCLUSIVE == inconclusive + 1);
	}
	if (fd >= 0)
		close(fd);

	/* A path ending in '/', "." or ".." has lstat() follow a final
	 * symlink just as the open does, so such a path is left out as a
	 * symlink is: each of these names the directory through a link, and
	 * the fd handed back is a file. */
	oracle_files();
	{
		char link_path[sizeof(oracle_template) + 2];
		char tails[3][sizeof(link_path) + 3];
		unsigned int t;

		snprintf(link_path, sizeof(link_path), "%s/l", oracle_dir);
		if (symlink(oracle_dir, link_path) != 0)
			BUG("fd pool: cannot make a symlink for the O_PATH oracle");
		snprintf(tails[0], sizeof(tails[0]), "%s/", link_path);
		snprintf(tails[1], sizeof(tails[1]), "%s/.", link_path);
		snprintf(tails[2], sizeof(tails[2]), "%s/..", link_path);
		inconclusive = OPENAT_INCONCLUSIVE;
		for (t = 0; t < ARRAY_SIZE(tails); t++) {
			sanitise_openat_path(tails[t]);
			fd = open_o_path(oracle_a);
			check("a path ending past a symlink was judged", "openat",
			      post_openat_path(fd) == 0);
			close(fd);
		}
		check("a path ending past a symlink was counted as inconclusive",
		      "openat", OPENAT_INCONCLUSIVE == inconclusive);
		unlink(link_path);
	}

	/* The link names b for the open and a again for the later lookup, so
	 * the lookups agree and the fd differs from both. */
	oracle_files();
	inconclusive = OPENAT_INCONCLUSIVE;
	afd = open_o_path(oracle_a);
	bfd = open_o_path(oracle_b);
	slot = dup(afd);
	if (slot < 0)
		BUG("fd pool: cannot dup an fd for the O_PATH oracle");
	snprintf(link, sizeof(link), "/proc/self/fd/%d", slot);
	sanitise_openat_path(link);
	if (dup2(bfd, slot) < 0)
		BUG("fd pool: cannot move a magic link");
	fd = open_o_path(link);
	if (dup2(afd, slot) < 0)
		BUG("fd pool: cannot move a magic link back");
	check("a magic link that moved and came back was reported", "openat",
	      post_openat_path(fd) == 0);
	close(fd);
	close(slot);
	close(afd);
	close(bfd);

	/* The same two lookups of a file on procfs, an fd on another. */
	sanitise_openat_path("/proc/self/status");
	fd = open_o_path("/proc/self/cmdline");
	check("an fd on procfs was judged", "openat",
	      post_openat_path(fd) == 0);
	close(fd);
	check("a call that was not judged was counted as inconclusive",
	      "openat", OPENAT_INCONCLUSIVE == inconclusive);
	oracle_files_remove();
}

/* A directory on the path, rather than the file it ends in, moves away and
 * comes back inside the window, so the open finds another directory's file
 * while both lookups of the whole path find the first file, its ctime
 * untouched.  Each directory the path walks through is looked up either
 * side as well, so the move shows in the ctime of the one it went
 * through, and the call is inconclusive.  A symlink on the way can be
 * repointed and restored past what any lookup sees, a procfs magic link
 * among them, so a path through one is not judged at all. */
static void openat_oracle_holds_the_directories(void)
{
	char d[sizeof(oracle_template) + 2], e[sizeof(d)], f[sizeof(d)];
	char l[sizeof(d)], da[sizeof(d) + 2], ea[sizeof(da)], la[sizeof(da)];
	char magic[64];
	unsigned long inconclusive;
	int fd, dfd, efd, slot;

	oracle_files();
	snprintf(d, sizeof(d), "%s/d", oracle_dir);
	snprintf(e, sizeof(e), "%s/e", oracle_dir);
	snprintf(f, sizeof(f), "%s/f", oracle_dir);
	snprintf(l, sizeof(l), "%s/l", oracle_dir);
	snprintf(da, sizeof(da), "%s/a", d);
	snprintf(ea, sizeof(ea), "%s/a", e);
	snprintf(la, sizeof(la), "%s/a", l);
	if (mkdir(d, 0700) != 0 || mkdir(e, 0700) != 0 ||
	    (fd = open(da, O_CREAT | O_WRONLY, 0600)) < 0)
		BUG("fd pool: cannot make the O_PATH oracle's directories");
	close(fd);
	if ((fd = open(ea, O_CREAT | O_WRONLY, 0600)) < 0)
		BUG("fd pool: cannot make the O_PATH oracle's directories");
	close(fd);

	/* d moves to f and e takes its name for the open, then back.  A tick
	 * of the coarse clock passes first, as for a file that moved. */
	sanitise_openat_path(da);
	nanosleep(&(const struct timespec) { 0, 20 * 1000 * 1000 }, NULL);
	if (rename(d, f) != 0 || rename(e, d) != 0)
		BUG("fd pool: cannot move the O_PATH oracle's directory away");
	fd = open_o_path(da);
	if (rename(d, e) != 0 || rename(f, d) != 0)
		BUG("fd pool: cannot move the O_PATH oracle's directory back");
	inconclusive = OPENAT_INCONCLUSIVE;
	check("a directory that moved away and back was reported", "openat",
	      post_openat_path(fd) == 0);
	check("a directory that moved away and back was not counted as inconclusive",
	      "openat", OPENAT_INCONCLUSIVE == inconclusive + 1);
	close(fd);

	/* l names d for both lookups and e for the open. */
	if (symlink(d, l) != 0)
		BUG("fd pool: cannot make a symlink for the O_PATH oracle");
	sanitise_openat_path(la);
	if (unlink(l) != 0 || symlink(e, l) != 0)
		BUG("fd pool: cannot repoint the O_PATH oracle's symlink");
	fd = open_o_path(la);
	if (unlink(l) != 0 || symlink(d, l) != 0)
		BUG("fd pool: cannot restore the O_PATH oracle's symlink");
	inconclusive = OPENAT_INCONCLUSIVE;
	check("a path through a symlink that moved and came back was reported",
	      "openat", post_openat_path(fd) == 0);
	check("a path through a symlink was judged", "openat",
	      OPENAT_INCONCLUSIVE == inconclusive);
	close(fd);

	/* The same with a magic link, which moves with a dup2(). */
	dfd = open(d, O_PATH | O_DIRECTORY);
	efd = open(e, O_PATH | O_DIRECTORY);
	slot = dfd >= 0 ? dup(dfd) : -1;
	if (efd < 0 || slot < 0)
		BUG("fd pool: cannot open the O_PATH oracle's directories");
	snprintf(magic, sizeof(magic), "/proc/self/fd/%d/a", slot);
	sanitise_openat_path(magic);
	if (dup2(efd, slot) < 0)
		BUG("fd pool: cannot move a magic link");
	fd = open_o_path(magic);
	if (dup2(dfd, slot) < 0)
		BUG("fd pool: cannot move a magic link back");
	inconclusive = OPENAT_INCONCLUSIVE;
	check("a path through a magic link that moved and came back was reported",
	      "openat", post_openat_path(fd) == 0);
	check("a path through a magic link was judged", "openat",
	      OPENAT_INCONCLUSIVE == inconclusive);
	close(fd);
	close(slot);
	close(dfd);
	close(efd);

	unlink(l);
	unlink(da);
	unlink(ea);
	rmdir(d);
	rmdir(e);
	oracle_files_remove();
}

/* Write @text to the /proc/self file @path, for a user namespace's maps. */
static bool write_proc_self(const char *path, const char *text)
{
	int fd = open(path, O_WRONLY);
	bool ok;

	if (fd < 0)
		return false;
	ok = write(fd, text, strlen(text)) == (ssize_t) strlen(text);
	close(fd);
	return ok;
}

/* A mount that covers a directory on the path for the open alone puts the
 * fd on another file, on another mount, while the lookups either side of
 * it find the first file with nothing changed: the call is inconclusive.
 * It runs in a child of its own, in its own user and mount namespace, so
 * that the mount needs no privilege and goes away with the child, which
 * reports through its exit status; a host without user namespaces skips
 * it (77). */
static void openat_oracle_ignores_a_mount_for_the_open(void)
{
	char d[sizeof(oracle_template) + 2], da[sizeof(d) + 2], ids[64];
	int status, fd;
	pid_t pid;

	oracle_files();
	snprintf(d, sizeof(d), "%s/d", oracle_dir);
	snprintf(da, sizeof(da), "%s/a", d);
	if (mkdir(d, 0700) != 0 || (fd = open(da, O_CREAT | O_WRONLY, 0600)) < 0)
		BUG("fd pool: cannot make the O_PATH oracle's directory");
	close(fd);

	pid = fork();
	if (pid == 0) {
		uid_t uid = getuid();
		gid_t gid = getgid();
		unsigned long inconclusive;
		int afd;

		if (unshare(CLONE_NEWUSER | CLONE_NEWNS) != 0)
			_exit(77);
		snprintf(ids, sizeof(ids), "%u %u 1", uid, uid);
		if (!write_proc_self("/proc/self/setgroups", "deny") ||
		    !write_proc_self("/proc/self/uid_map", ids))
			_exit(77);
		snprintf(ids, sizeof(ids), "%u %u 1", gid, gid);
		if (!write_proc_self("/proc/self/gid_map", ids) ||
		    mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0)
			_exit(77);

		sanitise_openat_path(da);
		if (mount("none", d, "tmpfs", 0, NULL) != 0)
			_exit(77);
		afd = open(da, O_CREAT | O_WRONLY, 0600);
		fd = open(da, O_PATH);
		if (afd < 0 || fd < 0 || umount2(d, MNT_DETACH) != 0)
			_exit(2);
		close(afd);
		inconclusive = OPENAT_INCONCLUSIVE;
		_exit(post_openat_path(fd) == 0 &&
		      OPENAT_INCONCLUSIVE == inconclusive + 1 ? 0 : 1);
	}
	if (pid < 0 || waitpid_eintr(pid, &status, 0) != pid ||
	    !WIFEXITED(status))
		BUG("fd pool: the O_PATH oracle's mount case did not run");
	if (WEXITSTATUS(status) == 77)
		fprintf(stderr, "fd pool: openat: no user namespace here, the mount case was skipped\n");
	check("a mount over the path for the open alone was reported, or the case failed",
	      "openat", WEXITSTATUS(status) == 0 || WEXITSTATUS(status) == 77);

	unlink(da);
	rmdir(d);
	oracle_files_remove();
}

/* A call the oracle has no lookup for is not judged: one the sanitiser
 * never saw, one a chain substitution or a RedQueen pin rewrote after it,
 * and one relative to a directory fd, a shape it never looks at.  Each is
 * handed an fd the path does not name. */
static void openat_oracle_needs_the_lookup_of_its_call(void)
{
	unsigned long inconclusive = OPENAT_INCONCLUSIVE;
	int dfd, fd;

	oracle_files();
	memset(&open_rec, 0, sizeof(open_rec));
	open_rec.a1 = (unsigned long) AT_FDCWD;
	open_rec.a2 = (unsigned long) oracle_a;
	open_rec.a3 = O_PATH;
	fd = open_o_path(oracle_b);
	check("a call the sanitiser did not look at was judged", "openat",
	      post_openat_path(fd) == 0);
	close(fd);

	sanitise_openat_path(oracle_a);
	open_rec.a2 = (unsigned long) oracle_b;
	fd = open_o_path(oracle_b);
	check("a call whose path changed after the lookup was judged",
	      "openat", post_openat_path(fd) == 0);
	close(fd);

	sanitise_openat_path(oracle_a);
	open_rec.a3 ^= O_CLOEXEC;
	fd = open_o_path(oracle_b);
	check("a call whose flags changed after the lookup was judged",
	      "openat", post_openat_path(fd) == 0);
	close(fd);

	dfd = open_o_path(oracle_dir);
	memset(&open_rec, 0, sizeof(open_rec));
	open_rec.a1 = (unsigned long) dfd;
	open_rec.a2 = (unsigned long) oracle_a;
	open_rec.a3 = O_PATH;
	sanitise_openat_rec();
	fd = open_o_path(oracle_b);
	check("a call relative to a directory fd was judged", "openat",
	      post_openat_path(fd) == 0);
	close(fd);
	close(dfd);
	check("a call with no lookup was counted as inconclusive", "openat",
	      OPENAT_INCONCLUSIVE == inconclusive);
	oracle_files_remove();
}

/*
 * openat (AT_FDCWD, @path, O_PATH) through the sanitiser and the post
 * handler as a call that returned an fd on @fd_path, HELD_TRIES times, each
 * of which has to be counted inconclusive.  Returns the anomalies counted:
 * a case that leaves the call unjudged when its lookups agree has to keep
 * them at 0, which calls whose binding held, as most do, would not.
 */
static unsigned long unjudged_openat_path(const char *path,
					  const char *fd_path)
{
	unsigned long anomalies = 0;
	unsigned int tries;

	for (tries = 0; tries < HELD_TRIES; tries++) {
		unsigned long inconclusive = OPENAT_INCONCLUSIVE;
		int fd;

		sanitise_openat_path(path);
		fd = open_o_path(fd_path);
		anomalies += post_openat_path(fd);
		check("an unjudged call was not counted as inconclusive once",
		      "openat", OPENAT_INCONCLUSIVE == inconclusive + 1);
		close(fd);
	}
	return anomalies;
}

/*
 * Lookups that agree say the binding held only as far as the ctimes they
 * compare would show a change: a mismatch is not judged when the rule fails
 * for the file's ctime, nor when it fails only for a directory the path
 * walks through, nor on a path whose mount is not known, which the fd's
 * mount cannot then be held to.
 */
static void openat_oracle_needs_ctimes_that_mark_change(void)
{
	struct stat st;

	oracle_files();
	fake_ctime_rule = FAKE_CTIME_FAILS;
	check("a mismatch the ctimes could not vouch for was reported",
	      "openat", unjudged_openat_path(oracle_a, oracle_b) == 0);
	fake_ctime_rule = FAKE_CTIME_HOLDS;

	/* The file changes a tick after its directory last did, so only the
	 * directories' ctimes are refused. */
	nanosleep(&(const struct timespec) { 0, 20 * 1000 * 1000 }, NULL);
	if (chmod(oracle_a, 0640) != 0 || lstat(oracle_dir, &st) != 0)
		BUG("fd pool: cannot age the O_PATH oracle's directory");
	fake_ctime_refuse_upto = st.st_ctim;
	check("a mismatch a directory's ctime could not vouch for was reported",
	      "openat", unjudged_openat_path(oracle_a, oracle_b) == 0);
	fake_ctime_refuse_upto = (struct timespec) { 0, 0 };

	fake_no_mnt_id = true;
	check("a mismatch on a path with no mount id was reported", "openat",
	      unjudged_openat_path(oracle_a, oracle_b) == 0);
	fake_no_mnt_id = false;
	oracle_files_remove();
}

/* The lookup the sanitiser keeps is released by the post handler on every
 * path through it, and by .cleanup when .post never ran, and a call that
 * failed the fstat oracle is still counted by it. */
static void openat_releases_the_lookup_it_took(void)
{
	oracle_files();

	sanitise_openat_path(oracle_a);
	check("the sanitiser kept no lookup of a path the oracle judges",
	      "openat", open_rec.post_state != 0);
	post_openat_path(-1);
	check("a failed call left the lookup in the record", "openat",
	      open_rec.post_state == 0);

	sanitise_openat_path(oracle_a);
	check("the fstat oracle did not fire on a call that was looked up",
	      "openat", post_openat_path(NEW) == 1);
	check("a call the fstat oracle flagged left the lookup in the record",
	      "openat", open_rec.post_state == 0);

	sanitise_openat_path(oracle_a);
	check("the sanitiser kept no lookup of a path the oracle judges",
	      "openat", open_rec.post_state != 0);
	check("openat has no cleanup for a lookup its post handler never saw",
	      "openat", syscall_openat.cleanup != NULL);
	if (syscall_openat.cleanup != NULL) {
		syscall_openat.cleanup(&open_rec);
		check("the cleanup left the lookup in the record", "openat",
		      open_rec.post_state == 0);
	}
	oracle_files_remove();
}

/* A typed producer's fd joins the pool of its own type, alone at its
 * number, and stays open. */
static void typed_fd_is_pooled_under_its_type(void)
{
	struct pool_entry *e;
	struct object *obj;
	int fd;

	reset();
	fd = eventfd(0, 0);
	if (fd < 0)
		BUG("fd pool: cannot make a descriptor to pool");
	pool_add(true, fd, OBJ_FD_TESTFILE);
	forget_calls();
	obj = pool_typed_fd(OBJ_FD_MOUNT, fd);
	e = pool_find(fd, OBJ_FD_MOUNT);
	check("the fd was not pooled under its type", "pool_typed_fd",
	      obj != NULL && e != NULL && obj == &e->obj && published == 1);
	check("the object the number held was not retired", "pool_typed_fd",
	      retires == 1 && retired_fd == fd && pool_count(fd) == 1);
	check("a pooled fd was closed", "pool_typed_fd",
	      fcntl(fd, F_GETFD) != -1);
	close(fd);
}

/* Each type's pool holds POOLED_FD_MAX at most; a full one destroys its
 * oldest object, and no other type's pool is touched. */
static void typed_fd_pool_is_capped_per_type(void)
{
	int fds[POOLED_FD_MAX];
	int other, fd, peer;
	unsigned int i;

	reset();
	for (i = 0; i < POOLED_FD_MAX; i++) {
		fds[i] = open_kind(FILE_REG, &peer);
		pool_add(true, fds[i], OBJ_FD_MOUNT);
		pool_find(fds[i], OBJ_FD_MOUNT)->obj.slot_version = 1000 - i;
	}
	other = open_kind(FILE_REG, &peer);
	pool_add(true, other, OBJ_FD_FS_CTX);
	fd = open_kind(FILE_REG, &peer);
	forget_calls();

	check("a full typed pool refused a new fd", "pool_typed_fd",
	      pool_typed_fd(OBJ_FD_MOUNT, fd) != NULL && published == 1);
	check("a full typed pool did not destroy exactly one object",
	      "pool_typed_fd", destroys == 1);
	check("the newest object was destroyed", "pool_typed_fd",
	      destroyed_fds[0] == fds[POOLED_FD_MAX - 1] &&
	      pool_find(fds[0], OBJ_FD_MOUNT) != NULL);
	check("the destroy was not of the local mount pool", "pool_typed_fd",
	      destroyed_scope == OBJ_LOCAL && destroyed_type == OBJ_FD_MOUNT);
	check("the pool is not at its cap", "pool_typed_fd",
	      pool_local_count(OBJ_FD_MOUNT) == POOLED_FD_MAX);
	check("another type's pool lost an object", "pool_typed_fd",
	      pool_find(other, OBJ_FD_FS_CTX) != NULL);

	for (i = 0; i < POOLED_FD_MAX; i++)
		close(fds[i]);
	close(other);
	close(fd);
}

/* A stdio or protected number is no new fd: neither pooled, retired nor
 * closed. */
static void typed_fd_leaves_stdio_and_protected_numbers_alone(void)
{
	int n, fd;

	for (n = 0; n <= 2; n++) {
		reset();
		pool_add(true, n, OBJ_FD_PIPE);
		forget_calls();
		check("a stdio number was pooled", "pool_typed_fd",
		      pool_typed_fd(OBJ_FD_MOUNT, n) == NULL);
		check("a stdio number was retired or published",
		      "pool_typed_fd", published == 0 && retires == 0 &&
		      pool_find(n, OBJ_FD_PIPE) != NULL);
	}

	reset();
	fd = eventfd(0, 0);
	if (fd < 0)
		BUG("fd pool: cannot make a descriptor to protect");
	fake_child.kcov.fd = fd;
	forget_calls();
	check("the kcov fd's number was pooled", "pool_typed_fd",
	      pool_typed_fd(OBJ_FD_FS_CTX, fd) == NULL);
	check("a protected number was retired or published", "pool_typed_fd",
	      published == 0 && retires == 0);
	check("a protected number was closed", "pool_typed_fd",
	      fcntl(fd, F_GETFD) != -1);
	fake_child.kcov.fd = KCOV_FD;
	close(fd);
}

/* An fd the pool cannot own, with no destructor to close it through or
 * a type publish_resource() does not route, is closed, not leaked. */
static void typed_fd_the_pool_cannot_own_is_closed(void)
{
	int fd;

	reset();
	no_destructor = true;
	fd = eventfd(0, 0);
	if (fd < 0)
		BUG("fd pool: cannot make a descriptor to pool");
	forget_calls();
	check("an fd was pooled where nothing can close it", "pool_typed_fd",
	      pool_typed_fd(OBJ_FD_EPOLL, fd) == NULL &&
	      published == 0 && pool_count(fd) == 0);
	check("an fd nothing owns was left open", "pool_typed_fd",
	      fcntl(fd, F_GETFD) == -1);

	reset();
	unrouted = OBJ_FD_MOUNT;
	fd = eventfd(0, 0);
	if (fd < 0)
		BUG("fd pool: cannot make a descriptor to pool");
	forget_calls();
	check("an unrouted type was pooled", "pool_typed_fd",
	      pool_typed_fd(OBJ_FD_MOUNT, fd) == NULL && pool_count(fd) == 0);
	check("an fd of an unrouted type was left open", "pool_typed_fd",
	      fcntl(fd, F_GETFD) == -1);
}

/* Run @entry's post handler on a return of @retval; what it leaves in
 * the return. */
static unsigned long run_post(const struct syscallentry *entry,
			      unsigned long retval)
{
	static struct syscallrecord rec;

	memset(&rec, 0, sizeof(rec));
	rec.retval = retval;

	forget_calls();
	entry->post(&rec);
	return rec.retval;
}

/* open_tree pools a mount fd under its type.  OPEN_TREE_NAMESPACE returns
 * the nsfs fd of a new mount namespace instead, which no mount call takes:
 * it is pooled as a file, and its return coerced so the RET_FD registrar
 * does not pool it as a mount after all. */
static void open_tree_pools_a_namespace_fd_as_a_file(void)
{
	unsigned long ret;
	int peer, fd;

	reset();
	fd = eventfd(0, 0);
	if (fd < 0)
		BUG("fd pool: cannot make a descriptor to pool");
	ret = run_post(&syscall_open_tree, (unsigned long) fd);
	check("a mount fd was not pooled as a mount", "open_tree",
	      pool_find(fd, OBJ_FD_MOUNT) != NULL &&
	      ret == (unsigned long) fd);
	close(fd);

	reset();
	fd = open_kind(FILE_NSFS, &peer);
	if (fd < 0)
		BUG("fd pool: cannot open a namespace file");
	ret = run_post(&syscall_open_tree, (unsigned long) fd);
	check("a namespace fd was pooled as a mount", "open_tree",
	      pool_find(fd, OBJ_FD_MOUNT) == NULL);
	check("a namespace fd was not pooled as a file", "open_tree",
	      pool_find(fd, OBJ_FD_TESTFILE) != NULL);
	check("a namespace fd's return was not coerced", "open_tree",
	      ret == (unsigned long) -1L);
	check("a pooled namespace fd was closed", "open_tree",
	      fcntl(fd, F_GETFD) != -1);
	close(fd);
}

/* Run @entry's post handler, as the current call, on a return of @retval
 * with @flags in a1 and its snapshot. */
static unsigned long run_epoll_create(struct syscallentry *entry,
				      unsigned long flags,
				      unsigned long retval)
{
	static struct syscallrecord rec;

	memset(&rec, 0, sizeof(rec));
	rec.a1 = flags;
	rec.arg_shadow[0] = flags;
	rec.arg_snapshot_mask = entry->arg_snapshot_mask;
	rec.retval = retval;
	rec.errno_post = (retval == (unsigned long) -1L) ? EINVAL : 0;

	fake_child.syscall.entry = entry;
	forget_calls();
	entry->post(&rec);
	fake_child.syscall.entry = NULL;
	return rec.retval;
}

/* Run @entry's post handler on a call that named @a1 and returned
 * @retval. */
static unsigned long run_post_a1(const struct syscallentry *entry,
				 unsigned long a1, unsigned long retval)
{
	static struct syscallrecord rec;

	memset(&rec, 0, sizeof(rec));
	rec.a1 = a1;
	rec.retval = retval;

	forget_calls();
	entry->post(&rec);
	return rec.retval;
}

/* fsopen pools its context as fspick does, and records the filesystem
 * type a1 named, cut to the field, so fsconfig can draw keys that type
 * parses; fspick, whose a1 is a directory fd, records none. */
static void fsopen_records_the_type_it_named(void)
{
	static char overlay[] = "overlay";
	static char longname[] = "a-filesystem-type-name-past-the-field";
	struct pool_entry *e;
	unsigned long ret;
	size_t cap;
	int fd;

	reset();
	fd = eventfd(0, 0);
	if (fd < 0)
		BUG("fd pool: cannot make a descriptor to pool");
	ret = run_post_a1(&syscall_fsopen, (unsigned long) overlay,
			  (unsigned long) fd);
	e = pool_find(fd, OBJ_FD_FS_CTX);
	check("the context was not pooled", "fsopen",
	      e != NULL && e->local && ret == (unsigned long) fd);
	check("the context does not name its type", "fsopen",
	      e != NULL && strcmp(e->obj.fsctxobj.fstype, "overlay") == 0);

	reset();
	run_post_a1(&syscall_fsopen, (unsigned long) longname,
		    (unsigned long) fd);
	e = pool_find(fd, OBJ_FD_FS_CTX);
	cap = sizeof(e->obj.fsctxobj.fstype) - 1;
	check("a long type name was not cut to the field", "fsopen",
	      e != NULL && strlen(e->obj.fsctxobj.fstype) == cap &&
	      strncmp(e->obj.fsctxobj.fstype, longname, cap) == 0);

	reset();
	run_post_a1(&syscall_fspick, (unsigned long) overlay,
		    (unsigned long) fd);
	e = pool_find(fd, OBJ_FD_FS_CTX);
	check("fspick's context names a type", "fspick",
	      e != NULL && e->obj.fsctxobj.fstype[0] == '\0');
	close(fd);
}

/* epoll_create and epoll_create1 pool their fd as a local epoll object
 * that says which call made it, with what flags. */
static void epoll_create_pools_an_epoll_object(void)
{
	struct syscallentry *entries[] = {
		&syscall_epoll_create, &syscall_epoll_create1,
	};
	unsigned int i;

	syscall_epoll_create1.is_epoll_create1 = true;
	for (i = 0; i < ARRAY_SIZE(entries); i++) {
		const char *name = entries[i]->name;
		bool create1 = entries[i] == &syscall_epoll_create1;
		struct pool_entry *e;
		unsigned long ret;
		int fd;

		reset();
		fd = eventfd(0, 0);
		if (fd < 0)
			BUG("fd pool: cannot make a descriptor to pool");
		pool_add(true, fd, OBJ_FD_TESTFILE);
		ret = run_epoll_create(entries[i], create1 ? EPOLL_CLOEXEC : 7,
				       (unsigned long) fd);
		e = pool_find(fd, OBJ_FD_EPOLL);
		check("the fd was not pooled as an epoll object", name,
		      e != NULL && e->local && pool_count(fd) == 1 &&
		      published == 1 && retires == 1);
		check("the object does not say which call made it", name,
		      e != NULL && e->obj.epollobj.create1 == create1 &&
		      e->obj.epollobj.flags ==
				(create1 ? EPOLL_CLOEXEC : 0));
		check("a pooled fd's return was coerced", name,
		      ret == (unsigned long) fd);
		check("a pooled fd was closed", name,
		      fcntl(fd, F_GETFD) != -1);
		close(fd);

		/* A failed call pools nothing. */
		reset();
		ret = run_epoll_create(entries[i], 0, (unsigned long) -1L);
		check("a failed call pooled or retired something", name,
		      published == 0 && retires == 0 &&
		      ret == (unsigned long) -1L);

		/* A refused fd is closed, and its return coerced so the
		 * generic registrar does not pool the number. */
		reset();
		no_destructor = true;
		fd = eventfd(0, 0);
		if (fd < 0)
			BUG("fd pool: cannot make a descriptor to pool");
		ret = run_epoll_create(entries[i], 0, (unsigned long) fd);
		check("a refused fd was pooled or left open", name,
		      published == 0 && fcntl(fd, F_GETFD) == -1);
		check("a refused fd's return was not coerced", name,
		      ret == (unsigned long) -1L);
	}
	syscall_epoll_create1.is_epoll_create1 = false;
}

/* io_uring_setup, pidfd_open and perf_event_open pool their fd under its
 * type, whose pool holds POOLED_FD_MAX at most, a full one destroying its
 * oldest object.  A refused fd is closed, and its return coerced so the
 * generic registrar does not pool the number. */
static void typed_producers_pools_are_capped(void)
{
	static const struct {
		const struct syscallentry *entry;
		enum objecttype type;
	} producers[] = {
		{ &syscall_io_uring_setup, OBJ_FD_IO_URING },
		{ &syscall_pidfd_open, OBJ_FD_PIDFD },
		{ &syscall_perf_event_open, OBJ_FD_PERF },
	};
	unsigned int i, k;

	for (i = 0; i < ARRAY_SIZE(producers); i++) {
		const char *name = producers[i].entry->name;
		enum objecttype type = producers[i].type;
		unsigned long ret;
		int fd;

		reset();
		for (k = 0; k < POOLED_FD_MAX; k++) {
			pool_add(true, 91000 + k, type);
			pool_find(91000 + k, type)->obj.slot_version = 1000 - k;
		}
		fd = eventfd(0, 0);
		if (fd < 0)
			BUG("fd pool: cannot make a descriptor to pool");
		pool_add(true, fd, OBJ_FD_TESTFILE);
		ret = run_post(producers[i].entry, (unsigned long) fd);
		check("the fd was not pooled under its type", name,
		      pool_find(fd, type) != NULL && pool_count(fd) == 1 &&
		      published == 1 && retires == 1);
		check("a full pool did not destroy its oldest object", name,
		      destroys == 1 &&
		      destroyed_fds[0] == 91000 + POOLED_FD_MAX - 1 &&
		      destroyed_scope == OBJ_LOCAL && destroyed_type == type);
		check("a pooled fd's return was coerced", name,
		      ret == (unsigned long) fd);
		check("a pooled fd was closed", name,
		      fcntl(fd, F_GETFD) != -1);
		close(fd);

		reset();
		ret = run_post(producers[i].entry, (unsigned long) -1L);
		check("a failed call pooled or retired something", name,
		      published == 0 && retires == 0 &&
		      ret == (unsigned long) -1L);

		reset();
		no_destructor = true;
		fd = eventfd(0, 0);
		if (fd < 0)
			BUG("fd pool: cannot make a descriptor to pool");
		ret = run_post(producers[i].entry, (unsigned long) fd);
		check("a refused fd was pooled or left open", name,
		      published == 0 && fcntl(fd, F_GETFD) == -1);
		check("a refused fd's return was not coerced", name,
		      ret == (unsigned long) -1L);
	}
}

/* Run @entry's post handler, as the current call, on a return of @retval
 * from a call the kernel ran on @ufd, with @live in a1. */
static void run_signalfd(struct syscallentry *entry, int ufd, int live,
			 unsigned long retval)
{
	static struct syscallrecord rec;

	memset(&rec, 0, sizeof(rec));
	rec.a1 = (unsigned long) live;
	rec.arg_shadow[0] = (unsigned long) ufd;
	rec.arg_snapshot_mask = entry->arg_snapshot_mask;
	rec.retval = retval;

	fake_child.syscall.entry = entry;
	forget_calls();
	entry->post(&rec);
	fake_child.syscall.entry = NULL;
}

/* signalfd and signalfd4 publish the fd a call on ufd -1 made.  A call on
 * a signalfd sets its mask and returns the same number, pooled already,
 * which is neither published again nor closed. */
static void signalfd_publishes_only_a_new_fd(void)
{
	struct syscallentry *entries[] = {
		&syscall_signalfd, &syscall_signalfd4,
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(entries); i++) {
		const char *name = entries[i]->name;
		int fd = eventfd(0, 0);

		if (fd < 0)
			BUG("fd pool: cannot make a descriptor to pool");

		reset();
		run_signalfd(entries[i], -1, -1, (unsigned long) fd);
		check("a new fd was not published", name,
		      published == 1 && pool_find(fd, OBJ_FD_SIGNALFD) != NULL);

		reset();
		run_signalfd(entries[i], fd, fd, (unsigned long) fd);
		check("a mask update published its fd again", name,
		      published == 0);
		check("a mask update closed its fd", name,
		      fcntl(fd, F_GETFD) != -1);

		/* What the kernel ran on decides, not a1 as a write after
		 * the dispatch left it. */
		reset();
		stomps_expected = true;
		run_signalfd(entries[i], -1, fd, (unsigned long) fd);
		stomps_expected = false;
		check("a new fd under a rewritten a1 was not published", name,
		      published == 1);
		close(fd);
	}
}

/* keyctl draws its keys from the pool, REVOKE, CLEAR and INVALIDATE
 * among the cmds, so it pools only the keyrings a child owns:
 * GET_KEYRING_ID's thread and process keyrings, never the session, user
 * or requestor keyrings it shares, nor the kernel's own .bpf, .dm-verity
 * and .fs-verity keyrings, nor the user's persistent keyring
 * GET_PERSISTENT links in.  SEARCH pools the key it finds unless it
 * searched a keyring it shares or one of the kernel's.  The kernel reads
 * the id as a key_serial_t, so bits above the low 32 do not hide it. */
static void keyctl_pools_only_owned_keyrings(void)
{
	static const struct {
		const char *name;
		unsigned long cmd;
		unsigned long id;
		bool pooled;
	} cases[] = {
		{ "GET_KEYRING_ID(thread)", KEYCTL_GET_KEYRING_ID,
		  (unsigned long) KEY_SPEC_THREAD_KEYRING, true },
		{ "GET_KEYRING_ID(process)", KEYCTL_GET_KEYRING_ID,
		  (unsigned long) KEY_SPEC_PROCESS_KEYRING, true },
		{ "GET_KEYRING_ID(session)", KEYCTL_GET_KEYRING_ID,
		  (unsigned long) KEY_SPEC_SESSION_KEYRING, false },
		{ "GET_KEYRING_ID(user)", KEYCTL_GET_KEYRING_ID,
		  (unsigned long) KEY_SPEC_USER_KEYRING, false },
		{ "GET_KEYRING_ID(user session)", KEYCTL_GET_KEYRING_ID,
		  (unsigned long) KEY_SPEC_USER_SESSION_KEYRING, false },
		{ "GET_KEYRING_ID(requestor)", KEYCTL_GET_KEYRING_ID,
		  (unsigned long) KEY_SPEC_REQUESTOR_KEYRING, false },
		{ "GET_KEYRING_ID(bpf)", KEYCTL_GET_KEYRING_ID,
		  (unsigned long) KEY_SPEC_BPF_KEYRING, false },
		{ "GET_KEYRING_ID(dm-verity)", KEYCTL_GET_KEYRING_ID,
		  (unsigned long) KEY_SPEC_DM_VERITY_KEYRING, false },
		{ "GET_KEYRING_ID(fs-verity)", KEYCTL_GET_KEYRING_ID,
		  (unsigned long) KEY_SPEC_FS_VERITY_KEYRING, false },
		{ "GET_KEYRING_ID(process), high bits", KEYCTL_GET_KEYRING_ID,
		  0x1fffffffeUL, true },
		{ "SEARCH(thread)", KEYCTL_SEARCH,
		  (unsigned long) KEY_SPEC_THREAD_KEYRING, true },
		{ "SEARCH(user)", KEYCTL_SEARCH,
		  (unsigned long) KEY_SPEC_USER_KEYRING, false },
		{ "SEARCH(bpf)", KEYCTL_SEARCH,
		  (unsigned long) KEY_SPEC_BPF_KEYRING, false },
		{ "SEARCH(bpf), high bits", KEYCTL_SEARCH,
		  0x1fffffff7UL, false },
		{ "SEARCH(dm-verity)", KEYCTL_SEARCH,
		  (unsigned long) KEY_SPEC_DM_VERITY_KEYRING, false },
		{ "SEARCH(fs-verity)", KEYCTL_SEARCH,
		  (unsigned long) KEY_SPEC_FS_VERITY_KEYRING, false },
		{ "GET_PERSISTENT(own)", KEYCTL_GET_PERSISTENT,
		  (unsigned long) -1, false },
	};
	const int serial = 4242;
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		struct syscallrecord rec;

		reset();
		memset(&rec, 0, sizeof(rec));
		rec.a1 = cases[i].cmd;
		rec.a2 = cases[i].id;
		rec.arg_shadow[0] = cases[i].cmd;
		rec.arg_shadow[1] = cases[i].id;
		rec.arg_snapshot_mask = syscall_keyctl.arg_snapshot_mask;
		rec.retval = (unsigned long) serial;
		syscall_keyctl.post(&rec);
		check(cases[i].pooled ? "the serial was not pooled" :
					"a keyring the child does not own was pooled",
		      cases[i].name,
		      (pool_find(serial, OBJ_KEY_SERIAL) != NULL) == cases[i].pooled);
	}
}

#define NS_GETTERS_MAX	16

/* The requests of the namespace getters: the pidfd group's, every PIDFD_GET_
 * cmd of its table but the info one, and the four of the nsfs group's that
 * return an fd.  Returns how many. */
static unsigned int ns_getters(unsigned long cmds[NS_GETTERS_MAX])
{
	static const char *const nsfs_getters[] = {
		"NS_GET_USERNS", "NS_GET_PARENT",
		"NS_MNT_GET_NEXT", "NS_MNT_GET_PREV",
	};
	const struct ioctl_group *pidfd = fake_ioctl_group("pidfd");
	const struct ioctl_group *nsfs = fake_ioctl_group("nsfs");
	unsigned int n = 0, k;
	size_t i;

	if (pidfd == NULL)
		BUG("fd pool: the pidfd ioctl group is not linked");
	if (nsfs == NULL)
		BUG("fd pool: the nsfs ioctl group is not linked");
	for (i = 0; i < pidfd->ioctls_cnt; i++) {
		const char *name = pidfd->ioctls[i].name;

		if (strncmp(name, "PIDFD_GET_", 10) != 0 ||
		    strcmp(name, "PIDFD_GET_INFO") == 0)
			continue;
		if (n == NS_GETTERS_MAX)
			BUG("fd pool: more namespace getters than the cases expect");
		cmds[n++] = pidfd->ioctls[i].request;
	}
	for (i = 0; i < nsfs->ioctls_cnt; i++) {
		for (k = 0; k < ARRAY_SIZE(nsfs_getters); k++) {
			if (strcmp(nsfs->ioctls[i].name, nsfs_getters[k]) != 0)
				continue;
			if (n == NS_GETTERS_MAX)
				BUG("fd pool: more namespace getters than the cases expect");
			cmds[n++] = nsfs->ioctls[i].request;
		}
	}
	if (n != 14)
		BUG("fd pool: the pidfd and nsfs groups do not have fourteen namespace getters");
	return n;
}

/* A cmd that is not a getter, and was not what the sanitiser drew. */
#define OTHER_CMD	0x541bUL	/* FIONREAD: returns 0, or a count */

/* The type the call's record carries when the handler runs.  RET_FD is
 * what a group publishes for a getter; RET_NONE is what the sanitiser
 * leaves for an fd no group claimed, and what a rewrite of any slot after
 * it (a RedQueen pin, a chain substitution) falls back to, ioctl having no
 * static type.  The handler does not read it, so every case runs under
 * both. */
static const int ioctl_rettypes[] = { RET_FD, RET_NONE };
static int ioctl_rettype;

/* Run the ioctl post handler on a call of @cmd that returned @retval. */
static void run_ioctl(unsigned long cmd, unsigned long retval)
{
	static struct syscallrecord rec;

	memset(&rec, 0, sizeof(rec));
	rec.rettype = ioctl_rettype;
	rec.a2 = cmd;
	rec.retval = retval;
	rec.errno_post = (retval == (unsigned long) -1L) ? EACCES : 0;

	forget_calls();
	syscall_ioctl.post(&rec);
}

/* Copies of stdio, above every number the cases open, for a case that
 * hands the handler 0, 1 or 2 and has to put them back. */
static int saved_stdio[3];

static void save_stdio(unsigned int n)
{
	saved_stdio[n] = fcntl((int) n, F_DUPFD_CLOEXEC, 200);
	if (saved_stdio[n] < 0)
		BUG("fd pool: cannot save a stdio descriptor");
}

static void restore_stdio(unsigned int n)
{
	if (dup2(saved_stdio[n], (int) n) < 0)
		BUG("fd pool: cannot restore a stdio descriptor");
	close(saved_stdio[n]);
}

/* The call returned @retval under @cmd, which is not a new fd, and @fd is
 * the descriptor it could be mistaken for: the handler has nothing to pool
 * and nothing to close, and touches no pool.  @what names the return. */
static void ioctl_leaves_alone_ret(const char *what, unsigned long cmd,
				   unsigned long retval, int fd)
{
	char msg[128];
	bool open_after;

	run_ioctl(cmd, retval);
	open_after = fcntl(fd, F_GETFD) != -1;
	snprintf(msg, sizeof(msg), "%s was pooled or retired", what);
	check(msg, "ioctl", published == 0 && retires == 0 &&
	      destroys == 0 && pool_count(fd) == 0);
	snprintf(msg, sizeof(msg), "%s was closed", what);
	check(msg, "ioctl", open_after);
}

/* The common case: the return is the number of @fd. */
static void ioctl_leaves_alone(const char *what, unsigned long cmd, int fd)
{
	ioctl_leaves_alone_ret(what, cmd, (unsigned long) fd, fd);
}

/* The fd a getter returned is pooled like an open result, and stays open;
 * the number's old object is retired first. */
static void ioctl_pools_the_ns_fd_a_getter_returned(void)
{
	unsigned long cmds[NS_GETTERS_MAX];
	unsigned int i, n;

	if (syscall_ioctl.post == NULL) {
		check("ioctl has no post handler to own the fd it returned",
		      "ioctl", false);
		return;
	}

	n = ns_getters(cmds);
	for (i = 0; i < n; i++) {
		struct pool_entry *e;
		int peer, fd;

		reset();
		fd = open_kind(FILE_NSFS, &peer);
		if (fd < 0)
			BUG("fd pool: cannot open a namespace file");
		pool_add(true, fd, OBJ_FD_SOCKET);
		run_ioctl(cmds[i], (unsigned long) fd);
		e = pool_find(fd, OBJ_FD_TESTFILE);
		check("the fd a getter returned was not pooled", "ioctl",
		      e != NULL && e->local && published == 1);
		check("the object the number held is still pooled", "ioctl",
		      pool_find(fd, OBJ_FD_SOCKET) == NULL &&
		      pool_count(fd) == 1);
		check("the old object was not retired once", "ioctl",
		      retires == 1 && retired_fd == fd);
		check("a pooled fd was closed", "ioctl",
		      fcntl(fd, F_GETFD) != -1);
		close(fd);
	}
}

/* A call that failed, or that returned what no fd table holds, owns
 * nothing: what it returned is a value, not a number to close. */
static void ioctl_that_returned_no_fd_owns_nothing(void)
{
	unsigned long cmds[NS_GETTERS_MAX];
	static const unsigned long bad[] = {
		(unsigned long) -1L, FD_NR_MAX, (unsigned long) -4096L,
	};
	unsigned int i;
	int peer, fd;

	if (syscall_ioctl.post == NULL)
		return;

	ns_getters(cmds);
	for (i = 0; i < ARRAY_SIZE(bad); i++) {
		reset();
		pool_add(true, NEW, OBJ_FD_PIPE);
		run_ioctl(cmds[0], bad[i]);
		check("a call that returned no fd changed the pool", "ioctl",
		      published == 0 && retires == 0 && destroys == 0 &&
		      pool_count(NEW) == 1 &&
		      pool_find(NEW, OBJ_FD_PIPE) != NULL);
	}

	/* A value wider than an fd, whose low half names a namespace file:
	 * truncated to an int it would pass for one. */
	reset();
	fd = open_kind(FILE_NSFS, &peer);
	ioctl_leaves_alone_ret("a return wider than an fd", cmds[0],
			       (1UL << 32) | (unsigned long) fd, fd);
	close(fd);
}

/* The cmd slot is rewritten after the sanitiser drew it (a RedQueen pin, a
 * chain substitution), and the record's type says nothing of what ran:
 * the kernel may have run any other ioctl, and returned a plain number, 0
 * for most.  None of it is a new fd, so none of it is pooled or closed,
 * whatever number it names: not a file, not stdio, not a protected fd. */
static void ioctl_leaves_a_desynced_return_alone(void)
{
	unsigned long cmds[NS_GETTERS_MAX];
	unsigned long other[3];
	unsigned int c, n, k;
	int peer, fd;

	if (syscall_ioctl.post == NULL)
		return;

	n = ns_getters(cmds);
	other[0] = OTHER_CMD;
	other[1] = fake_ioctl_group("pidfd")->ioctls_cnt != 0 ?
		   fake_ioctl_group("pidfd")->ioctls[
			   fake_ioctl_group("pidfd")->ioctls_cnt - 1].request :
		   OTHER_CMD;
	other[2] = NS_GET_NSTYPE;	/* returns a CLONE_NEW* value */

	/* A cmd that is no getter, returned under a number that really is
	 * a namespace file, a plain file, a directory, a device. */
	for (c = 0; c < ARRAY_SIZE(other); c++) {
		static const enum file_kind kinds[] = {
			FILE_NSFS, FILE_REG, FILE_DIR, FILE_CHR,
		};

		for (k = 0; k < ARRAY_SIZE(kinds); k++) {
			reset();
			fd = open_kind(kinds[k], &peer);
			ioctl_leaves_alone("a return under a cmd that is no getter",
					   other[c], fd);
			close(fd);
		}
	}

	/* A getter's cmd, but the number is not a namespace file: the call
	 * went to some other fd's driver, or returned a count. */
	for (c = 0; c < n; c++) {
		static const enum file_kind kinds[] = {
			FILE_REG, FILE_DIR, FILE_CHR, FILE_FIFO, FILE_SOCK,
		};

		for (k = 0; k < ARRAY_SIZE(kinds); k++) {
			reset();
			fd = open_kind(kinds[k], &peer);
			ioctl_leaves_alone("a return that is not a namespace file",
					   cmds[c], fd);
			close(fd);
			if (peer >= 0)
				close(peer);
		}
	}

	/* The plain 0, 1 and 2 that most ioctls return, which name stdio. */
	for (k = 0; k < 3; k++) {
		bool open_after[2];

		for (c = 0; c < 2; c++) {
			reset();
			save_stdio(k);
			run_ioctl(c == 0 ? OTHER_CMD : cmds[0], k);
			open_after[c] = fcntl((int) k, F_GETFD) != -1;
			restore_stdio(k);
			check("a plain return that names stdio was pooled",
			      "ioctl", published == 0 && retires == 0);
			check("a plain return closed stdio", "ioctl",
			      open_after[c]);
		}
	}

	/* A plain return that names a protected fd. */
	for (c = 0; c < 2; c++) {
		reset();
		fd = open_kind(FILE_REG, &peer);
		fake_child.fail_nth_fd = fd;
		ioctl_leaves_alone("a plain return that names a protected fd",
				   c == 0 ? OTHER_CMD : cmds[0], fd);
		fake_child.fail_nth_fd = -1;
		close(fd);
	}
}

/* The cmds of the gpio group that make a line, by table name.  The fd of the
 * line comes back in the request, and the call returns 0. */
static const char *const gpio_line_requests[] = {
	"GPIO_V2_GET_LINE_IOCTL", "GPIO_GET_LINEHANDLE_IOCTL",
	"GPIO_GET_LINEEVENT_IOCTL",
};

static unsigned long gpio_request_cmd(const char *name)
{
	const struct ioctl_group *grp = fake_ioctl_group("gpio");
	size_t i;

	if (grp == NULL)
		BUG("fd pool: the gpio ioctl group is not linked");
	for (i = 0; i < grp->ioctls_cnt; i++)
		if (strcmp(grp->ioctls[i].name, name) == 0)
			return grp->ioctls[i].request;
	BUG("fd pool: the gpio group has no such line request");
}

/* The kernel's write of the line's fd into the request. */
static void gpio_request_returns(unsigned long cmd, unsigned long req, int fd)
{
	switch ((unsigned int) cmd) {
	case GPIO_V2_GET_LINE_IOCTL:
		((struct gpio_v2_line_request *) req)->fd = fd;
		break;
	case GPIO_GET_LINEHANDLE_IOCTL:
		((struct gpiohandle_request *) req)->fd = fd;
		break;
	case GPIO_GET_LINEEVENT_IOCTL:
		((struct gpioevent_request *) req)->fd = fd;
		break;
	}
}

/*
 * Run the gpio group's sanitiser for @cmd, as sanitise_ioctl() does, then
 * the post handler on a call that returned @retval with @fd in the request;
 * @snapshot false is a call whose snapshot is gone.
 */
static void run_gpio_request(unsigned long cmd, unsigned long retval, int fd,
			     bool snapshot)
{
	static struct syscallrecord rec;
	int tries;

	fake_linked_ioctl_group = fake_ioctl_group("gpio");
	fake_ioctl_request = cmd;
	for (tries = 0; tries < 64; tries++) {
		memset(&rec, 0, sizeof(rec));
		rec.entry = &syscall_ioctl;
		syscall_ioctl.sanitise(&rec);
		/* One call in a hundred draws a group at random instead. */
		if (rec.a2 == cmd)
			break;
		syscall_ioctl.cleanup(&rec);
	}
	fake_linked_ioctl_group = NULL;
	if (rec.a2 != cmd)
		BUG("fd pool: the gpio line request was never drawn");

	gpio_request_returns(cmd, rec.a3, fd);
	rec.retval = retval;
	rec.errno_post = (retval == (unsigned long) -1L) ? EBUSY : 0;
	if (!snapshot) {
		syscall_ioctl.cleanup(&rec);
		rec.post_state = 0;
	}

	forget_calls();
	syscall_ioctl.post(&rec);
	syscall_ioctl.cleanup(&rec);
}

/* The line fd a gpio request wrote into its request is owned by nothing
 * else: it is pooled like what a namespace getter returns, and stays open;
 * the number's old object is retired first. */
static void ioctl_pools_the_line_fd_a_gpio_request_made(void)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(gpio_line_requests); i++) {
		unsigned long cmd = gpio_request_cmd(gpio_line_requests[i]);
		struct pool_entry *e;
		int peer, fd;

		reset();
		fd = open_kind(FILE_REG, &peer);
		pool_add(true, fd, OBJ_FD_SOCKET);
		run_gpio_request(cmd, 0, fd, true);
		e = pool_find(fd, OBJ_FD_TESTFILE);
		check("the line fd a request made was not pooled",
		      gpio_line_requests[i],
		      e != NULL && e->local && published == 1);
		check("the object the number held is still pooled",
		      gpio_line_requests[i],
		      pool_find(fd, OBJ_FD_SOCKET) == NULL &&
		      pool_count(fd) == 1);
		check("a pooled line fd was closed", gpio_line_requests[i],
		      fcntl(fd, F_GETFD) != -1);

		/* The pool refuses it: nothing else will close it. */
		reset();
		no_destructor = true;
		run_gpio_request(cmd, 0, fd, true);
		check("a line fd the pool refused was left open",
		      gpio_line_requests[i], fcntl(fd, F_GETFD) == -1);
		no_destructor = false;
	}
}

/* A call that failed made no line, and one that left no snapshot, or no
 * number a fd table holds, is no request this handler can read: whatever
 * the request holds is a value, not a number to pool or close. */
static void ioctl_owns_no_line_fd_a_gpio_request_did_not_make(void)
{
	unsigned long cmd = gpio_request_cmd("GPIO_V2_GET_LINE_IOCTL");
	int peer, fd, i;

	for (i = 0; i < 3; i++) {
		reset();
		fd = open_kind(FILE_REG, &peer);
		switch (i) {
		case 0:	/* the call failed */
			run_gpio_request(cmd, (unsigned long) -1L, fd, true);
			break;
		case 1:	/* the snapshot is gone */
			run_gpio_request(cmd, 0, fd, false);
			break;
		case 2:	/* the request still holds the sanitiser's -1 */
			close(fd);
			fd = -1;
			run_gpio_request(cmd, 0, -1, true);
			break;
		}
		check("a call that made no line changed the pool",
		      "ioctl", published == 0 && retires == 0 &&
		      destroys == 0 && (fd < 0 || pool_count(fd) == 0));
		check("a call that made no line closed an fd", "ioctl",
		      fd < 0 || fcntl(fd, F_GETFD) != -1);
		if (fd >= 0)
			close(fd);
	}

	/* The number is stdio, or a protected fd. */
	for (i = 0; i < 2; i++) {
		reset();
		fd = open_kind(FILE_REG, &peer);
		if (i == 0) {
			save_stdio(1);
			close(fd);
			fd = STDOUT_FILENO;
		} else {
			fake_child.fail_nth_fd = fd;
		}
		run_gpio_request(cmd, 0, fd, true);
		check("a line fd on a stdio or protected number was pooled",
		      "ioctl", published == 0 && retires == 0 &&
		      destroys == 0);
		check("a line fd on a stdio or protected number was closed",
		      "ioctl", fcntl(fd, F_GETFD) != -1);
		if (i == 0)
			restore_stdio(1);
		else
			fake_child.fail_nth_fd = -1;
		if (i != 0)
			close(fd);
	}

	/* No request: the cmd is not one, or the pointer is not scratch. */
	check("a cmd that is no line request named a fd", "ioctl",
	      gpio_line_request_fd(OTHER_CMD, (unsigned long) &fd) == -1);
	check("a request outside the writable pool named a fd", "ioctl",
	      gpio_line_request_fd(cmd, (unsigned long) &fd) == -1);
}

/* A namespace file that sits on a stdio or a protected number is not a new
 * fd either: the kernel only hands out a free number, so it names
 * somebody's descriptor.  It is left alone, open and unpooled. */
static void ioctl_leaves_a_ns_fd_on_a_number_that_is_not_free(void)
{
	unsigned long cmds[NS_GETTERS_MAX];
	unsigned int n, k;
	int peer, fd;

	if (syscall_ioctl.post == NULL)
		return;

	n = ns_getters(cmds);
	(void) n;

	reset();
	fd = open_kind(FILE_NSFS, &peer);
	fake_child.fail_nth_fd = fd;
	ioctl_leaves_alone("a namespace file on a protected number", cmds[0],
			   fd);
	fake_child.fail_nth_fd = -1;
	close(fd);

	for (k = 0; k < 3; k++) {
		bool open_after;

		reset();
		save_stdio(k);
		close((int) k);
		fd = open_kind(FILE_NSFS, &peer);
		if (fd != (int) k)
			BUG("fd pool: the namespace file did not take the stdio number");
		run_ioctl(cmds[0], k);
		open_after = fcntl((int) k, F_GETFD) != -1;
		restore_stdio(k);
		check("a namespace file on a stdio number was pooled", "ioctl",
		      published == 0 && retires == 0);
		check("a namespace file on a stdio number was closed", "ioctl",
		      open_after);
	}
}

/* A namespace file the getter made that the pool cannot take, because its
 * head has no destructor, is nobody's: it is closed rather than leaked. */
static void ioctl_closes_a_ns_fd_the_pool_cannot_take(void)
{
	unsigned long cmds[NS_GETTERS_MAX];
	int peer, fd;

	if (syscall_ioctl.post == NULL)
		return;

	ns_getters(cmds);
	reset();
	no_destructor = true;
	fd = open_kind(FILE_NSFS, &peer);
	run_ioctl(cmds[0], (unsigned long) fd);
	check("an fd was pooled where nothing can close it", "ioctl",
	      published == 0 && pool_count(fd) == 0);
	check("an fd nothing owns was left open", "ioctl",
	      fcntl(fd, F_GETFD) == -1);
}

/* Every namespace file a run of successful getters returns is owned:
 * pooled and open, or closed by the pool's cap, and never more than
 * POOLED_FD_MAX of them.  The destructor closes what it is handed, so a
 * leak shows as an open fd the pool does not hold.  Numbers repeat as the
 * cap closes them. */
static void ioctl_fds_are_all_pooled_or_closed(void)
{
	enum { RUNS = 3 * POOLED_FD_MAX };
	unsigned long cmds[NS_GETTERS_MAX];
	bool seen[POOL_MAX + 3 * POOLED_FD_MAX + 64] = { false };
	int peer, fd, highest = 0;
	unsigned int i, n, leaked = 0, pooled = 0, destroyed = 0;

	if (syscall_ioctl.post == NULL)
		return;

	n = ns_getters(cmds);
	reset();
	destroy_closes = true;
	for (i = 0; i < RUNS; i++) {
		fd = open_kind(FILE_NSFS, &peer);
		if (fd < 0 || fd >= (int) ARRAY_SIZE(seen))
			BUG("fd pool: the fd table is not what the ioctl cases expect");
		seen[fd] = true;
		if (fd > highest)
			highest = fd;
		run_ioctl(cmds[i % n], (unsigned long) fd);
		destroyed += destroys;
	}

	for (fd = 0; fd <= highest; fd++) {
		bool open_now = seen[fd] && fcntl(fd, F_GETFD) != -1;

		if (pool_find(fd, OBJ_FD_TESTFILE) != NULL)
			pooled++;
		if (open_now && pool_find(fd, OBJ_FD_TESTFILE) == NULL)
			leaked++;
		if (!open_now && pool_find(fd, OBJ_FD_TESTFILE) != NULL)
			BUG("fd pool: the pool holds an fd that is closed");
	}
	check("getters leaked an fd the pool does not hold", "ioctl",
	      leaked == 0);
	check("the pool is not exactly at its cap after many getters", "ioctl",
	      pooled == POOLED_FD_MAX);
	check("the pool destroyed too few or too many objects", "ioctl",
	      destroyed == RUNS - POOLED_FD_MAX);

	for (fd = 0; fd <= highest; fd++) {
		if (pool_find(fd, OBJ_FD_TESTFILE) != NULL)
			close(fd);
	}
}

#ifdef USE_BPF
/* Bits ORed into the command run_bpf_stream_open() hands the sanitiser. */
static unsigned long bpf_cmd_flags;

/* Run bpf's sanitiser, which makes the post handler's snapshot, and its
 * post handler on a BPF_PROG_STREAM_OPEN that returned @retval.  The
 * handler hands the attr to deferred free, which refuses what the fake
 * allocator never tracked, so the attr is the case's to free. */
static void run_bpf_stream_open(unsigned long retval)
{
	static struct syscallrecord rec;
	void *attr;

	memset(&rec, 0, sizeof(rec));
	rec.a1 = BPF_PROG_STREAM_OPEN | bpf_cmd_flags;
	syscall_bpf.sanitise(&rec);
	attr = (void *) rec.a2;
	rec.retval = retval;
	rec.errno_post = (retval == (unsigned long) -1L) ? EBADF : 0;

	forget_calls();
	syscall_bpf.post(&rec);
	free(attr);
}

/* The call returns the stream fd it made: no provider owns it, so it is
 * pooled like an open result, and stays open. */
static void bpf_stream_open_pools_the_fd_it_returned(void)
{
	struct pool_entry *e;
	int peer, fd;

	reset();
	fd = open_kind(FILE_REG, &peer);
	run_bpf_stream_open((unsigned long) fd);
	e = pool_find(fd, OBJ_FD_TESTFILE);
	check("the stream fd was not pooled", "bpf",
	      e != NULL && e->local && published == 1 && pool_count(fd) == 1);
	check("a pooled stream fd was closed", "bpf",
	      fcntl(fd, F_GETFD) != -1);
	close(fd);
}

/* The kernel strips BPF_COMMON_ATTRS before it looks at the command, so the
 * sanitiser builds, and the post handler finishes, the command the flag came
 * on: a stream open that carries it still has its fd pooled. */
static void bpf_stream_open_with_the_common_attrs_flag_is_still_pooled(void)
{
	struct pool_entry *e;
	int peer, fd;

	reset();
	fd = open_kind(FILE_REG, &peer);
	bpf_cmd_flags = BPF_COMMON_ATTRS;
	run_bpf_stream_open((unsigned long) fd);
	bpf_cmd_flags = 0;
	e = pool_find(fd, OBJ_FD_TESTFILE);
	check("the stream fd of a call that carried the flag was not pooled",
	      "bpf", e != NULL && e->local && published == 1 &&
	      pool_count(fd) == 1);
	close(fd);
}

/* A call that failed owns nothing: -1 is an errno, not a number to
 * close, and no object under it is retired. */
static void bpf_stream_open_that_failed_owns_nothing(void)
{
	int peer, fd;

	reset();
	fd = open_kind(FILE_REG, &peer);
	pool_add(true, fd, OBJ_FD_PIPE);
	run_bpf_stream_open((unsigned long) -1L);
	check("a failed stream open changed the pool", "bpf",
	      published == 0 && retires == 0 && destroys == 0 &&
	      pool_count(fd) == 1 && pool_find(fd, OBJ_FD_PIPE) != NULL);
	check("a failed stream open closed an fd", "bpf",
	      fcntl(fd, F_GETFD) != -1);
	close(fd);
}

/* The kernel only hands out a free number, so one that names stdio or a
 * protected fd is somebody's descriptor and not the stream the call made
 * (the record's cmd can be stale when a slot was rewritten after the
 * sanitiser drew it): it is left alone, open and unpooled. */
static void bpf_stream_open_leaves_a_number_that_is_not_free_alone(void)
{
	unsigned int k;
	int peer, fd;

	for (k = 0; k < 3; k++) {
		bool open_after;

		reset();
		save_stdio(k);
		run_bpf_stream_open(k);
		open_after = fcntl((int) k, F_GETFD) != -1;
		restore_stdio(k);
		check("a stream open that returned a stdio number pooled it",
		      "bpf", published == 0 && retires == 0);
		check("a stream open that returned a stdio number closed it",
		      "bpf", open_after);
	}

	reset();
	fd = open_kind(FILE_REG, &peer);
	fake_child.fail_nth_fd = fd;
	run_bpf_stream_open((unsigned long) fd);
	fake_child.fail_nth_fd = -1;
	check("a stream open that returned a protected number pooled it",
	      "bpf", published == 0 && retires == 0);
	check("a stream open that returned a protected number closed it",
	      "bpf", fcntl(fd, F_GETFD) != -1);
	close(fd);
}

/* The element commands size their buffers by the key and value size of the
 * map they draw, so a map the sanitiser created reaches the pool with both
 * in the object the post handler publishes. */
static void bpf_map_create_records_the_map_sizes(void)
{
	enum { ROUNDS = 16 };
	static struct syscallrecord rec;
	unsigned int round;

	for (round = 0; round < ROUNDS; round++) {
		struct pool_entry *e;
		union bpf_attr attr;
		void *made;
		int peer, fd;

		reset();
		fd = open_kind(FILE_REG, &peer);
		memset(&rec, 0, sizeof(rec));
		rec.a1 = BPF_MAP_CREATE;
		syscall_bpf.sanitise(&rec);
		made = (void *) rec.a2;
		memcpy(&attr, made, sizeof(attr));
		rec.retval = (unsigned long) fd;

		forget_calls();
		syscall_bpf.post(&rec);
		e = pool_find(fd, OBJ_FD_BPF_MAP);
		check("the created map was not pooled", "bpf", e != NULL);
		check("the pooled map lost its key or value size", "bpf",
		      e != NULL && e->obj.bpfobj.key_size == attr.key_size &&
		      e->obj.bpfobj.value_size == attr.value_size);
		free(made);
		close(fd);
	}
}

/*
 * The map the model kernel holds, behind the fd a case made for it.  The kernel
 * answers a BPF_OBJ_GET_INFO_BY_FD on a map fd in bpf_map_get_info_by_fd()
 * (kernel/bpf/syscall.c), which fills struct bpf_map_info from the map: its
 * type, id, and the sizes of its key and value come first.
 */
static struct {
	int fd;
	unsigned int type, key_size, value_size;
} kernel_map = { .fd = -1 };

static int info_errno;		/* the errno every info query is answered with */

/* What the post handler asked of the model. */
static struct {
	unsigned int calls, cmd, size, info_len;
	int fd;
} info_seen;

/* struct bpf_map_info is 104 bytes in include/uapi/linux/bpf.h, and
 * bpf_map_get_info_by_fd() takes its last field, hash_size, to end at 100. */
#define KERNEL_MAP_INFO_SIZE		104
#define KERNEL_MAP_INFO_FIELDS_END	100

#define ATTR_INFO_END	(offsetof(union bpf_attr, info) + sizeof(((union bpf_attr *) NULL)->info))
#define ATTR_INFO_LEN	offsetof(union bpf_attr, info.info_len)

/*
 * __sys_bpf() and bpf_obj_get_info_by_fd() for the one command the post
 * handler may issue.  The attr is copied in for its size and zero-extended,
 * and nothing may be set past info.info (CHECK_ATTR()).  A fd that is no map
 * is -EINVAL.  The info buffer must be a pointer, and past what the kernel
 * knows of the struct it must be zero (bpf_check_uarg_tail_zero(), a page at
 * most); the map's fields come back in its first info_len bytes, and
 * info_len itself is stored back into the attr.  Every refusal but -EFAULT
 * comes before the info is written; -EFAULT is the one a copy_to_user() that
 * landed can be followed by, when the store of info_len faults, so the info is
 * written and the call fails.
 */
static bool fake_bpf_info(long number, const unsigned long a[6], long *ret)
{
	unsigned char kinfo[KERNEL_MAP_INFO_SIZE] = { 0 };
	unsigned char *uinfo;
	unsigned int size, info_len, i;
	uint32_t fields[4];
	union bpf_attr attr;

	if (number != __NR_bpf)
		return false;
	info_seen.calls++;
	info_seen.cmd = a[0];
	if (a[0] != BPF_OBJ_GET_INFO_BY_FD)
		BUG("fd pool: bpf() was called with a command the model has no answer to");

	size = a[2];
	info_seen.size = size;
	memset(&attr, 0, sizeof(attr));
	memcpy(&attr, (const void *) a[1], size < sizeof(attr) ? size : sizeof(attr));
	for (i = ATTR_INFO_END; i < sizeof(attr); i++) {
		if (((const unsigned char *) &attr)[i] != 0) {
			*ret = -EINVAL;
			return true;
		}
	}

	info_seen.fd = attr.info.bpf_fd;
	info_seen.info_len = attr.info.info_len;
	if (info_errno != 0 && info_errno != EFAULT) {
		*ret = -info_errno;
		return true;
	}
	if (kernel_map.fd != (int) attr.info.bpf_fd) {
		*ret = -EINVAL;
		return true;
	}

	uinfo = (unsigned char *)(uintptr_t) attr.info.info;
	info_len = attr.info.info_len;
	if (info_len > 4096) {
		*ret = -E2BIG;
		return true;
	}
	if (info_len > 0 && uinfo == NULL) {
		*ret = -EFAULT;
		return true;
	}
	for (i = KERNEL_MAP_INFO_FIELDS_END; i < info_len; i++) {
		if (uinfo[i] != 0) {
			*ret = -E2BIG;
			return true;
		}
	}
	if (info_len > KERNEL_MAP_INFO_SIZE)
		info_len = KERNEL_MAP_INFO_SIZE;

	fields[0] = kernel_map.type;
	fields[1] = 1;			/* the id */
	fields[2] = kernel_map.key_size;
	fields[3] = kernel_map.value_size;
	memcpy(kinfo, fields, sizeof(fields));
	if (info_len > 0)
		memcpy(uinfo, kinfo, info_len);
	if (info_errno == EFAULT) {
		*ret = -EFAULT;
		return true;
	}
	memcpy((unsigned char *) a[1] + ATTR_INFO_LEN, &info_len, sizeof(info_len));
	*ret = 0;
	return true;
}

/* The post handler of a BPF_MAP_GET_FD_BY_ID that returned @retval, with the
 * model standing in for the kernel's answer to what it asks of the fd. */
static void run_bpf_map_get_fd_by_id(unsigned long retval)
{
	static struct syscallrecord rec;
	void *attr;

	memset(&rec, 0, sizeof(rec));
	rec.a1 = BPF_MAP_GET_FD_BY_ID;
	syscall_bpf.sanitise(&rec);
	attr = (void *) rec.a2;
	rec.retval = retval;
	rec.errno_post = (retval == (unsigned long) -1L) ? ENOENT : 0;

	forget_calls();
	memset(&info_seen, 0, sizeof(info_seen));
	fake_syscall = fake_bpf_info;
	syscall_bpf.post(&rec);
	fake_syscall = NULL;
	free(attr);
}

/*
 * A map the child met only by id would be drawn by the element commands as one
 * the pool knows nothing of, with buffers made for any map.  The kernel
 * reports its type and sizes for the fd the call returned, and the post
 * handler asks, so the object it pools carries them.
 */
static void bpf_map_get_fd_by_id_records_what_the_kernel_reports(void)
{
	static const struct {
		unsigned int type, key_size, value_size;
	} maps[] = {
		{ BPF_MAP_TYPE_HASH, 8, 8 },
		{ BPF_MAP_TYPE_PERCPU_ARRAY, 4, 1016 },
		{ BPF_MAP_TYPE_RINGBUF, 0, 0 },
		{ BPF_MAP_TYPE_LPM_TRIE, 12, 4 },
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(maps); i++) {
		struct pool_entry *e;
		int peer, fd;

		reset();
		fd = open_kind(FILE_REG, &peer);
		kernel_map.fd = fd;
		kernel_map.type = maps[i].type;
		kernel_map.key_size = maps[i].key_size;
		kernel_map.value_size = maps[i].value_size;
		info_errno = 0;

		run_bpf_map_get_fd_by_id((unsigned long) fd);
		e = pool_find(fd, OBJ_FD_BPF_MAP);
		check("the map was not pooled", "bpf",
		      e != NULL && e->local && published == 1);
		check("the pooled map lost the type the kernel reported", "bpf",
		      e != NULL && e->obj.bpfobj.map_type == maps[i].type);
		check("the pooled map lost the key size the kernel reported",
		      "bpf", e != NULL &&
		      e->obj.bpfobj.key_size == maps[i].key_size);
		check("the pooled map lost the value size the kernel reported",
		      "bpf", e != NULL &&
		      e->obj.bpfobj.value_size == maps[i].value_size);
		check("the map's fd was not asked about, once", "bpf",
		      info_seen.calls == 1 && info_seen.fd == fd &&
		      info_seen.cmd == BPF_OBJ_GET_INFO_BY_FD);
		check("the info buffer stops short of the value size", "bpf",
		      info_seen.info_len >=
		      offsetof(struct bpf_map_info, value_size) + sizeof(__u32));
		check("the attr does not reach the info pointer", "bpf",
		      info_seen.size >= ATTR_INFO_END);
		close(fd);
	}
	kernel_map.fd = -1;
}

/* A map the kernel will not describe, or an fd that is no map, is pooled all
 * the same, as one of unknown type, which the element commands give buffers
 * made for any map. */
static void bpf_map_get_fd_by_id_pools_a_map_the_kernel_will_not_describe(void)
{
	/* The last case has the model refuse nothing: it holds no map behind
	 * the fd, which the kernel answers -EINVAL. */
	static const int errnos[] = { EPERM, EINVAL, E2BIG, EFAULT, 0 };
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(errnos); i++) {
		struct pool_entry *e;
		int peer, fd;

		reset();
		fd = open_kind(FILE_REG, &peer);
		kernel_map.fd = errnos[i] != 0 ? fd : -1;
		kernel_map.type = BPF_MAP_TYPE_HASH;
		kernel_map.key_size = 8;
		kernel_map.value_size = 8;
		info_errno = errnos[i];

		run_bpf_map_get_fd_by_id((unsigned long) fd);
		e = pool_find(fd, OBJ_FD_BPF_MAP);
		check("a map the kernel would not describe was not pooled", "bpf",
		      e != NULL && e->local && published == 1);
		check("a map the kernel would not describe has a type or sizes",
		      "bpf", e != NULL &&
		      e->obj.bpfobj.map_type == BPF_MAP_TYPE_UNSPEC &&
		      e->obj.bpfobj.key_size == 0 && e->obj.bpfobj.value_size == 0);
		close(fd);
	}
	kernel_map.fd = -1;
	info_errno = 0;
}

/* A lookup by id that failed returned -1, which names no map: nothing is
 * asked of it and nothing pooled. */
static void bpf_map_get_fd_by_id_that_failed_asks_nothing(void)
{
	reset();
	run_bpf_map_get_fd_by_id((unsigned long) -1L);
	check("a failed lookup was asked about", "bpf", info_seen.calls == 0);
	check("a failed lookup pooled a map", "bpf", published == 0);
}

/*
 * A loaded program is pooled with its type and the attach type the kernel
 * holds it to, which link_create() pairs an attach type with: the one the
 * load named, or for a cgroup sock or reuseport program that named none, the
 * one bpf_prog_load_fixup_attach_type() stands in.
 */
static void bpf_prog_load_records_the_attach_type_it_was_loaded_for(void)
{
	static const struct {
		unsigned int prog_type, requested, held;
	} loads[] = {
		{ BPF_PROG_TYPE_CGROUP_SOCK, 0, BPF_CGROUP_INET_SOCK_CREATE },
		{ BPF_PROG_TYPE_CGROUP_SOCK, BPF_CGROUP_INET4_POST_BIND,
		  BPF_CGROUP_INET4_POST_BIND },
		{ BPF_PROG_TYPE_SK_REUSEPORT, 0, BPF_SK_REUSEPORT_SELECT },
		{ BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_MULTI,
		  BPF_TRACE_KPROBE_MULTI },
		{ BPF_PROG_TYPE_KPROBE, 0, 0 },
		{ BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY, BPF_TRACE_FENTRY },
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(loads); i++) {
		union bpf_attr attr;
		struct pool_entry *e;
		int peer, fd;

		reset();
		fd = open_kind(FILE_REG, &peer);
		memset(&attr, 0, sizeof(attr));
		attr.prog_type = loads[i].prog_type;
		attr.expected_attach_type = loads[i].requested;
		post_bpf_prog_load(fd, true, &attr, 0);
		e = pool_find(fd, OBJ_FD_BPF_PROG);
		check("the loaded program was not pooled", "bpf", e != NULL);
		check("the pooled program lost its type", "bpf", e != NULL &&
		      e->obj.bpfprogobj.prog_type == loads[i].prog_type);
		check("the pooled program does not hold the attach type the kernel does",
		      "bpf", e != NULL &&
		      e->obj.bpfprogobj.expected_attach_type == loads[i].held);
		close(fd);
	}
}

/* A stream fd the pool cannot take, its head having no destructor to close
 * it through, is nobody's: closed rather than leaked. */
static void bpf_stream_open_closes_an_fd_the_pool_cannot_take(void)
{
	int peer, fd;

	reset();
	no_destructor = true;
	fd = open_kind(FILE_REG, &peer);
	run_bpf_stream_open((unsigned long) fd);
	check("a stream fd was pooled where nothing can close it", "bpf",
	      published == 0 && pool_count(fd) == 0);
	check("a stream fd nothing owns was left open", "bpf",
	      fcntl(fd, F_GETFD) == -1);
}
#endif /* USE_BPF */

void dup_pool_self_check(void);
void dup_pool_self_check(void)
{
	bool sandbox_was_open[SANDBOX_SLOTS];
	unsigned int i;

	fake_child.kcov.fd = KCOV_FD;
	fake_child.kcov.cmp_fd = KCOV_CMP_FD;
	fake_child.tainted_fd = -1;
	fake_child.fail_nth_fd = -1;
	fake_this_child = &fake_child;
	fake_find_object_by_fd = fake_lookup;
	fake_find_local_object_by_fd = fake_find_local;
	fake_get_objhead = fake_pool_head;
	fake_publish_resource = pool_publish_resource;

	copy_joins_the_sources_pool();
	old_object_is_retired();
	same_fd_is_a_no_op();
	failed_call_pools_nothing();
	stdio_is_not_pooled();
	protected_fds_are_not_pooled();
	untracked_copy_is_capped_or_closed();
	oracle_judges_a_copy_the_pool_refuses();
	unrouted_type_stays_open();
	fcntl_dupfd_pools_the_copy();
	fcntl_other_cmds_pool_nothing();
	fcntl_dupfd_of_an_unrouted_type_stays_open();
	getfd_pools_a_socket_or_pipe();
	getfd_closes_what_it_cannot_classify();
	getfd_retires_the_old_object();
	getfd_pools_nothing_it_should_not();
	close_retires_the_fds_objects();
	a_failed_close_retires_only_what_it_freed();
	close_range_retires_the_range();
	close_range_except_retires_the_complement();
	close_range_cloexec_only_retires_what_is_gone();
	close_range_that_closes_nothing();
	close_range_to_the_top_walks_the_pool();
	close_range_guards();
	close_range_offers_the_flags_it_handles();

	/* The sanitiser opens close_range's sandbox on first use, in this
	 * process: put the fd table back once both tests are done. */
	for (i = 0; i < SANDBOX_SLOTS; i++)
		sandbox_was_open[i] =
			fcntl(SANDBOX_BASE + (int) i, F_GETFD) != -1;
	close_range_sanitiser_spares_protected_fds();
	close_range_validator_holds_the_vetted_range();
	for (i = 0; i < SANDBOX_SLOTS; i++) {
		if (!sandbox_was_open[i])
			close(SANDBOX_BASE + (int) i);
	}
	socket_publishes_a_local_socket();
	socketpair_publishes_each_end();
	accept_inherits_the_listeners_triplet();
	socketcall_publishes_like_the_calls_it_carries();
	open_pools_a_file_or_directory();
	open_closes_what_is_neither_a_file_nor_a_directory();
	open_that_failed_pools_nothing();
	open_retires_the_old_object();
	open_never_pools_a_protected_number();
	open_pool_is_capped_and_evicts_the_oldest();
	open_closing_a_device_does_not_evict();
	open_without_a_destructor_closes();
	open_oracle_reports_a_dead_fd();
	openat2_sets_a_mode_only_for_an_open_that_creates();
	opens_that_create_seldom_name_a_directory();

	/* The O_PATH oracle's cases run alike on any host: the ctime rule
	 * holds unless a case says otherwise, and a kernel without unique
	 * mount ids answers as one with them. */
	fake_ctime_rule = FAKE_CTIME_HOLDS;
	fake_mnt_ids = true;
	openat_oracle_compares_the_inode();
	openat_oracle_ignores_a_path_that_moved();
	openat_oracle_holds_the_directories();
	openat_oracle_ignores_a_mount_for_the_open();
	openat_oracle_needs_the_lookup_of_its_call();
	openat_oracle_needs_ctimes_that_mark_change();
	openat_releases_the_lookup_it_took();
	fake_ctime_rule = FAKE_CTIME_REAL;
	fake_mnt_ids = false;
	open_result_is_pooled_by_kind();
	pool_leaves_stdio_and_protected_numbers_alone();
	retfd_registration_skips_protected_numbers();
	open_result_naming_a_protected_file_is_refused();
	typed_fd_is_pooled_under_its_type();
	typed_fd_leaves_stdio_and_protected_numbers_alone();
	typed_fd_pool_is_capped_per_type();
	typed_fd_the_pool_cannot_own_is_closed();
	open_tree_pools_a_namespace_fd_as_a_file();
	epoll_create_pools_an_epoll_object();
	fsopen_records_the_type_it_named();
	typed_producers_pools_are_capped();
	signalfd_publishes_only_a_new_fd();
	keyctl_pools_only_owned_keyrings();
#ifdef USE_BPF
	bpf_stream_open_pools_the_fd_it_returned();
	bpf_stream_open_with_the_common_attrs_flag_is_still_pooled();
	bpf_stream_open_that_failed_owns_nothing();
	bpf_stream_open_leaves_a_number_that_is_not_free_alone();
	bpf_stream_open_closes_an_fd_the_pool_cannot_take();
	bpf_map_create_records_the_map_sizes();
	bpf_prog_load_records_the_attach_type_it_was_loaded_for();
	bpf_map_get_fd_by_id_records_what_the_kernel_reports();
	bpf_map_get_fd_by_id_pools_a_map_the_kernel_will_not_describe();
	bpf_map_get_fd_by_id_that_failed_asks_nothing();
#endif
	for (i = 0; i < ARRAY_SIZE(ioctl_rettypes); i++) {
		ioctl_rettype = ioctl_rettypes[i];
		ioctl_pools_the_ns_fd_a_getter_returned();
		ioctl_that_returned_no_fd_owns_nothing();
		ioctl_leaves_a_desynced_return_alone();
		ioctl_leaves_a_ns_fd_on_a_number_that_is_not_free();
		ioctl_pools_the_line_fd_a_gpio_request_made();
		ioctl_owns_no_line_fd_a_gpio_request_did_not_make();
		ioctl_closes_a_ns_fd_the_pool_cannot_take();
		ioctl_fds_are_all_pooled_or_closed();
	}

	fake_publish_resource = NULL;
	fake_get_objhead = NULL;
	fake_find_local_object_by_fd = NULL;
	fake_find_object_by_fd = NULL;
	fake_this_child = NULL;

	if (failed != 0)
		BUG("an fd handler pooled or retired the wrong objects");
}
