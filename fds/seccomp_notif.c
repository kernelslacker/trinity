/* seccomp notification FDs */

#ifdef USE_SECCOMP

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <linux/filter.h>
#include <linux/seccomp.h>

#include "arch.h"
#include "fd.h"
#include "fds/fds-internal.h"
#include "pids.h"
#include "syscall-gate.h"
#include "objects.h"
#include "random.h"
#include "sanitise.h"
#include "shm.h"
#include "trinity.h"
#include "utils.h"

#include "kernel/audit.h"
#include "kernel/seccomp.h"

/*
 * Build a minimal BPF program that returns SECCOMP_RET_USER_NOTIF for
 * an obsolete syscall and SECCOMP_RET_ALLOW for everything else.  This
 * gives us a notification fd without interfering with normal operation.
 *
 * The filter target MUST be a syscall trinity does not invoke (directly
 * or via libc) AND that the random picker does not select; otherwise
 * the seccomp filter — which is inherited across fork and is permanent
 * — wedges the task that carries it and every task it forks until
 * somebody services the listener fd, and nothing in the codebase
 * services it as part of normal scheduling.  __NR_query_module fits: the
 * in-kernel slot is sys_ni_syscall, trinity's table entry for it is
 * syscall_ni_syscall, and validate_specific_syscall_silent() skips
 * NI_SYSCALL entries at activation time so the random picker never
 * reaches it.
 *
 * The number names that call in the native table alone.  A biarch
 * kernel's compat table puts another call under it (on x86-64, i386's
 * 178 is rt_sigqueueinfo), so the filter lets a call made under any
 * other arch through before it looks at the number.
 */
#ifdef __NR_query_module
#define SECCOMP_NOTIF_TARGET_NR	__NR_query_module
#else
/*
 * aarch64 and other new arches never had query_module.  Any number no
 * live syscall uses works: the filter only needs a target trinity never
 * issues, so the listener fd exists (fuzzable) without ever firing.
 */
#define SECCOMP_NOTIF_TARGET_NR	0x7fffffff
#endif

int create_seccomp_notif_fd(void)
{
	struct sock_filter filter[] = {
		/* A = arch */
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			 offsetof(struct seccomp_data, arch)),
		/* if (A != the native arch) goto allow */
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, NATIVE_AUDIT_ARCH, 0, 3),
		/* A = syscall number */
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			 offsetof(struct seccomp_data, nr)),
		/* if (A == the obsolete/never-issued target) goto notify */
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SECCOMP_NOTIF_TARGET_NR, 0, 1),
		/* notify: return USER_NOTIF */
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
		/* allow: return ALLOW */
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};
	struct sock_fprog prog = {
		.len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
		.filter = filter,
	};

	return trinity_raw_syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER,
		       SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog);
}

/*
 * Each listener's filter goes on a helper process of its own, not on the
 * parent.  A seccomp filter is inherited across fork, and
 * has_duplicate_listener() (kernel/seccomp.c) allows one listener per
 * filter chain, so a filter on the parent would sit on every child and
 * every later seccomp(NEW_LISTENER) would fail with EBUSY: the provider's
 * second open, the syscall's and the race op's.  Without CAP_SYS_ADMIN the
 * install fails with EACCES, for want of no_new_privs, which the parent
 * must not take on either, as it would reach every child's exec.  The
 * helper sets it on itself, installs the filter, sends the listener back
 * over a socketpair, and sleeps for as long as the listener is pooled: a
 * filter with no task left makes the listener report POLLHUP.
 */
#define SECCOMP_NOTIF_POOL	2

/*
 * The parent's own record of which helper stands behind which pooled
 * object.  It is not a field of the shared object: a child's stray write
 * to a pid kept there would pick the process the destructor signals.
 */
static struct {
	struct object *obj;
	pid_t pid;
} helpers[SECCOMP_NOTIF_POOL];

/*
 * The helper keeps no fd it inherited: a pipe end or a file held open here
 * would outlive its close in the parent for as long as the listener is
 * pooled.  Stdio stays, the socket to the parent being the only other one.
 */
static void close_inherited_fds(int keep)
{
	long max = sysconf(_SC_OPEN_MAX);
	int fd;

#ifdef __NR_close_range
	if ((keep == STDERR_FILENO + 1 ||
	     syscall(__NR_close_range, STDERR_FILENO + 1, keep - 1, 0) == 0) &&
	    syscall(__NR_close_range, keep + 1, ~0U, 0) == 0)
		return;
#endif
	for (fd = STDERR_FILENO + 1; fd < max; fd++)
		if (fd != keep)
			close(fd);
}

/*
 * Answer the parent with an errno, and with the listener when there is one.
 * Never returns; every exit goes through _exit() so the atexit handlers the
 * parent registered do not run a second time.
 */
static void __attribute__((noreturn)) listener_helper(int sock)
{
	union {
		char buf[CMSG_SPACE(sizeof(int))];
		struct cmsghdr align;
	} ctl;
	struct msghdr msg = { 0 };
	struct iovec iov;
	sigset_t all;
	int fd, err;

	/* No handler the parent installed runs in this copy of it. */
	sigfillset(&all);
	(void)sigprocmask(SIG_SETMASK, &all, NULL);

	/* A parent that died before the prctl() took its helpers with it
	 * unnoticed: reparented, this one would sleep on for good. */
	(void)prctl(PR_SET_PDEATHSIG, SIGKILL);
	if (getppid() != mainpid)
		_exit(0);

	close_inherited_fds(sock);

	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
		fd = -1;
	else
		fd = create_seccomp_notif_fd();
	err = fd < 0 ? errno : 0;

	iov.iov_base = &err;
	iov.iov_len = sizeof(err);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	if (fd >= 0) {
		struct cmsghdr *cmsg;

		memset(&ctl, 0, sizeof(ctl));
		msg.msg_control = ctl.buf;
		msg.msg_controllen = sizeof(ctl.buf);
		cmsg = CMSG_FIRSTHDR(&msg);
		cmsg->cmsg_level = SOL_SOCKET;
		cmsg->cmsg_type = SCM_RIGHTS;
		cmsg->cmsg_len = CMSG_LEN(sizeof(fd));
		memcpy(CMSG_DATA(cmsg), &fd, sizeof(fd));
	}
	if (sendmsg(sock, &msg, MSG_NOSIGNAL) != (ssize_t)sizeof(err))
		_exit(1);
	if (fd < 0)
		_exit(0);

	close(fd);
	for (;;)
		pause();
}

/*
 * Stop a helper.  One that something else already reaped has left its pid
 * free to be reused, so it is signalled only while waitpid() still shows it
 * as a child of ours.
 */
static void stop_helper(pid_t pid)
{
	if (waitpid_eintr(pid, NULL, WNOHANG) != 0)
		return;
	kill(pid, SIGKILL);
	(void)waitpid_eintr(pid, NULL, 0);
}

/*
 * Start a helper and take the listener it installs a filter for.  Returns
 * the fd, or -1 with the errno the helper's install failed with in *err
 * (EPIPE when it died without answering).
 */
static int spawn_listener_helper(pid_t *helper, int *err)
{
	union {
		char buf[CMSG_SPACE(sizeof(int))];
		struct cmsghdr align;
	} ctl;
	struct msghdr msg = { 0 };
	struct iovec iov;
	struct cmsghdr *cmsg;
	int sv[2], answer = 0, fd = -1;
	pid_t pid;
	ssize_t n;

	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) < 0) {
		*err = errno;
		return -1;
	}

	pid = fork();
	if (pid < 0) {
		*err = errno;
		close(sv[0]);
		close(sv[1]);
		return -1;
	}
	if (pid == 0) {
		close(sv[0]);
		listener_helper(sv[1]);
	}
	close(sv[1]);

	memset(&ctl, 0, sizeof(ctl));
	iov.iov_base = &answer;
	iov.iov_len = sizeof(answer);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = ctl.buf;
	msg.msg_controllen = sizeof(ctl.buf);
	do {
		n = recvmsg(sv[0], &msg, MSG_CMSG_CLOEXEC);
	} while (n < 0 && errno == EINTR);
	close(sv[0]);

	if (n != (ssize_t)sizeof(answer)) {
		*err = EPIPE;
	} else if (answer != 0) {
		*err = answer;
	} else {
		*err = EPROTO;
		cmsg = CMSG_FIRSTHDR(&msg);
		if (cmsg != NULL && cmsg->cmsg_level == SOL_SOCKET &&
		    cmsg->cmsg_type == SCM_RIGHTS &&
		    cmsg->cmsg_len == CMSG_LEN(sizeof(fd))) {
			memcpy(&fd, CMSG_DATA(cmsg), sizeof(fd));
			*err = 0;
		}
	}

	if (fd < 0) {
		stop_helper(pid);
		return -1;
	}
	*helper = pid;
	return fd;
}

static int open_seccomp_notif(unsigned int slot)
{
	struct object *obj;
	pid_t helper;
	int fd, err;

	fd = spawn_listener_helper(&helper, &err);
	if (fd < 0) {
		enum fd_init_reason reason = (err == ENOSYS) ?
				FD_INIT_REASON_CONFIG_ABSENT :
				(err == EACCES || err == EPERM) ?
				FD_INIT_REASON_CAP_MISSING :
				FD_INIT_REASON_ERRNO;
		outputerr("open_seccomp_notif: seccomp(SET_MODE_FILTER, NEW_LISTENER) failed: %s\n",
			strerror(err));
		fd_provider_init_fail(reason, err,
				      "seccomp(SET_MODE_FILTER, NEW_LISTENER)");
		return false;
	}

	obj = alloc_object();
	if (obj == NULL) {
		outputerr("open_seccomp_notif: alloc_object failed\n");
		fd_provider_init_fail(FD_INIT_REASON_RESOURCE, 0, "alloc_object");
		close(fd);
		stop_helper(helper);
		return false;
	}
	obj->seccomp_notifobj.fd = fd;
	helpers[slot].obj = obj;
	helpers[slot].pid = helper;
	add_object(obj, OBJ_GLOBAL, OBJ_FD_SECCOMP_NOTIF);
	return true;
}

static void seccomp_notif_destructor(struct object *obj)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(helpers); i++) {
		if (helpers[i].obj != obj)
			continue;
		stop_helper(helpers[i].pid);
		helpers[i].obj = NULL;
	}
	close_fd_destructor(obj);
}

static int init_seccomp_notif_fds(void)
{
	struct objhead *head;
	unsigned int i;
	int ret = false;

	head = get_objhead(OBJ_GLOBAL, OBJ_FD_SECCOMP_NOTIF);
	head->destroy = &seccomp_notif_destructor;
	head->dump = &generic_fd_dump;
	/*
	 * seccomp_notifobj is {int fd;} with no pointer members, so the
	 * OBJ_GLOBAL pool's scalars stay valid across fork/COW and
	 * cross-process reads are safe.
	 */

	/* Create a small pool.  Each entry is a process of its own. */
	for (i = 0; i < SECCOMP_NOTIF_POOL; i++)
		if (open_seccomp_notif(i))
			ret = true;

	return ret;
}

static int get_rand_seccomp_notif_fd(void)
{
	if (objects_empty(OBJ_FD_SECCOMP_NOTIF) == true)
		return -1;

	/*
	 * Versioned slot pick + objpool_check() before the
	 * obj->seccomp_notifobj.fd deref.  A version-validated object-slot
	 * read guards the lockless reader against a recycled object
	 * (cf. get_rand_socketinfo in fds/sockets.c).  Same OBJ_GLOBAL
	 * lockless-reader UAF window:
	 * between the lockless slot pick and the consumer's read of
	 * the seccomp notif fd handed to ioctl(SECCOMP_IOCTL_NOTIF_*) via the fd_provider .get callback,
	 * the parent can destroy the obj; release_obj() zeroes the chunk
	 * and routes it through deferred-free, so the stale slot pointer
	 * can read a zeroed or recycled chunk.
	 */
	for (int i = 0; i < 1000; i++) {
		struct object *obj;
		int fd;

		obj = get_random_object(OBJ_FD_SECCOMP_NOTIF, OBJ_GLOBAL);
		if (!objpool_check(obj, OBJ_FD_SECCOMP_NOTIF))
			continue;

		fd = obj->seccomp_notifobj.fd;
		if (fd < 0)
			continue;

		return fd;
	}

	return -1;
}

static const struct fd_provider seccomp_notif_fd_provider = {
	.name = "seccomp-notif",
	.objtype = OBJ_FD_SECCOMP_NOTIF,
	.enabled = true,
	.init = &init_seccomp_notif_fds,
	.get = &get_rand_seccomp_notif_fd,
	.poll_can_block = true,
};

REG_FD_PROV(seccomp_notif_fd_provider);

#endif /* USE_SECCOMP */
