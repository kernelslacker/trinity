#pragma once

enum objecttype {
	/*
	 * Sentinel placed at slot 0 so a default-initialised
	 * ret_objtype field (zero) reads as "no fd to track".
	 * All real types follow; the cost is one unused objhead
	 * slot in every per-scope array.
	 */
	OBJ_NONE,
	OBJ_MMAP_ANON,
	OBJ_MMAP_FILE,
	OBJ_MMAP_TESTFILE,
	OBJ_FD_PIPE,
	OBJ_FD_DEVFILE,
	OBJ_FD_DEV_TEMPLATE,
	OBJ_FD_PROCFILE,
	OBJ_FD_SYSFILE,
	OBJ_FD_PERF,
	OBJ_FD_EPOLL,
	OBJ_FD_EVENTFD,
	OBJ_FD_TIMERFD,
	OBJ_FD_TESTFILE,
	OBJ_FD_MEMFD,
	OBJ_FD_MEMFD_SECRET,
	OBJ_FD_DRM,
	OBJ_FD_INOTIFY,
	OBJ_FD_SOCKET,
	OBJ_FD_USERFAULTFD,
	OBJ_FD_FANOTIFY,
	OBJ_FD_BPF_MAP,
	OBJ_FD_BPF_PROG,
	OBJ_FD_BPF_LINK,
	OBJ_FD_BPF_BTF,
	OBJ_FD_BPF_TOKEN,
	OBJ_FD_IO_URING,
	OBJ_FD_LANDLOCK,
	OBJ_FD_PIDFD,
	OBJ_FD_MQ,
	OBJ_FD_SPARSE_FILE,
	OBJ_FD_SECCOMP_NOTIF,
	OBJ_FD_IOMMUFD,
	OBJ_FD_FS_CTX,
	OBJ_FD_PAGECACHE,
	OBJ_FD_WRITEABLE_PAGECACHE,
	OBJ_FD_CANARY,
	OBJ_FD_SIGNALFD,
	OBJ_FD_MOUNT,
	OBJ_FD_CGROUP,
	OBJ_FD_WATCH_QUEUE,
	OBJ_FD_DMABUF,
	OBJ_FD_SCRATCH_BLOCK,
	OBJ_AIO_CTX,
	OBJ_AIO_IOCB,
	OBJ_KEY_SERIAL,
	OBJ_PKEY,
	OBJ_TIMERID,
	OBJ_PID,
	OBJ_FUTEX,
	OBJ_FUTEX_SHARED,
	OBJ_SYSV_SHM,
	OBJ_SYSV_SEM,
	OBJ_SYSV_MSG,
	MAX_OBJECT_TYPES,
};

/*
 * The fd-typed pool types are one run of the enum.  The pool walks that
 * retire a closed fd's objects (objects/local.c) and add_object()'s fd
 * check (objects/registry-lifecycle.c) take a type inside it for an fd's
 * and one outside it for not, so a new OBJ_FD_* goes inside the run.  The
 * asserts fail the build for a type that lands at either end of it.
 */
#define OBJ_FD_FIRST	OBJ_FD_PIPE
#define OBJ_FD_LAST	OBJ_FD_SCRATCH_BLOCK

_Static_assert(OBJ_FD_FIRST == OBJ_MMAP_TESTFILE + 1,
	       "a type sits before OBJ_FD_FIRST: if it is an fd type, make it OBJ_FD_FIRST");
_Static_assert(OBJ_FD_LAST + 1 == OBJ_AIO_CTX,
	       "a type sits after OBJ_FD_LAST: if it is an fd type, make it OBJ_FD_LAST");

enum obj_scope {
	OBJ_LOCAL,
	OBJ_GLOBAL,
};
