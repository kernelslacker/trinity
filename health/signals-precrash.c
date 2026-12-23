/*
 * health/signals-precrash.c — pre-crash stderr capture and bug-log setup:
 * the glibc __abort_msg capture, the per-child stderr memfd that buffers
 * pre-fault glibc output, and open_buglog_and_drain_stderr(), which
 * child_fault_handler() calls to flush both into the per-pid bug log.
 * See Documentation/signals.md.
 */
#include <dlfcn.h>
#include <limits.h>	/* PATH_MAX */
#include <stdio.h>	/* snprintf */
#include <string.h>	/* strnlen */
#include <sys/syscall.h>	/* SYS_write (raw syscall, bypassing libc stdio) */
#include <unistd.h>	/* dup2, lseek, read, write, close, getpid */
#include <fcntl.h>	/* O_WRONLY, O_CREAT, O_APPEND, O_CLOEXEC */
#include <sys/mman.h>	/* memfd_create() */
#include <sys/stat.h>	/* fstat, S_ISREG */

#include "fd.h"		/* fd_relocate_high() */
#include "tmpdir.h"	/* trinity_tmpdir_abs() */
#include "signals.h"
#include "signals-internal.h"

#include "kernel/memfd.h"

/*
 * Cached pointer to glibc's __abort_msg.  Resolved once at child init
 * so there is no link-time GLIBC_PRIVATE dependency: a glibc upgrade
 * that drops the symbol leaves this NULL and the SIGABRT handler
 * silently skips the capture.  This mirrors gdb's pattern for reading
 * the same symbol.  Neither dlvsym() nor dlsym() is async-signal-safe;
 * both are called only from init_abort_msg_capture() below.
 *
 * __abort_msg points at a glibc-internal struct whose layout has been
 * stable since 2.34: a 4-byte size field followed by a NUL-terminated
 * message in a flexible array.  The struct is mirrored locally rather
 * than pulled from a private glibc header.
 */
static struct abort_msg_s {
	unsigned int size;
	char msg[];
} **glibc_abort_msg_p;

void init_abort_msg_capture(void)
{
	/*
	 * Most distros export __abort_msg only under @GLIBC_PRIVATE
	 * with no default-version alias, so a bare dlsym() returns
	 * NULL.  Bind the private version explicitly via dlvsym(), and
	 * fall back to dlsym() for libcs that do expose an unversioned
	 * alias.
	 */
	glibc_abort_msg_p = dlvsym(RTLD_DEFAULT, "__abort_msg", "GLIBC_PRIVATE");
	if (glibc_abort_msg_p == NULL)
		glibc_abort_msg_p = dlsym(RTLD_DEFAULT, "__abort_msg");
}

/*
 * Capture glibc's __abort_msg directly into the per-pid bug log via
 * raw syscall.  The copy glibc wrote to fd 2 sits in the stderr memfd,
 * which the child's fuzzed calls can reach and its extra-fork
 * grandchildren share; __abort_msg is in the abort()ing process's own
 * address space, out of reach of both.  See Documentation/signals.md.
 *
 * Async-signal-safe: raw SYS_write and strnlen only, no allocation,
 * no locale, no lock.  m->size is treated as advisory and capped at
 * ABORT_MSG_MAX because it lives in the same glibc allocation we're
 * salvaging post-corruption and may itself be scribbled.
 *
 * The m->msg[0] == '\0' early-out catches the rare path where glibc
 * allocated the buffer but bailed before formatting; don't emit a
 * bare "abort_msg: \n".
 */
static void capture_abort_msg_to_buglog(int bug_fd)
{
	/*
	 * Hard upper bound on how many bytes we'll trust m->size to
	 * authorise reading.  m and m->size both live in the same glibc
	 * abort allocation we're salvaging post-corruption -- if the
	 * upstream bug is "heap got scribbled", m->size is just another
	 * scribbled field.  Real __abort_msg payloads are short single
	 * lines (a few hundred bytes); 16 KiB is far above anything glibc
	 * produces and far below any value that would let a corrupt
	 * size_t run strnlen() off a mapping.
	 */
	static const size_t ABORT_MSG_MAX = 16384;
	struct abort_msg_s *m;
	size_t cap, len;
	static const char prefix[] = "abort_msg: ";

	if (glibc_abort_msg_p == NULL)
		return;
	m = *glibc_abort_msg_p;
	if (m == NULL)
		return;
	cap = m->size;
	if (cap > ABORT_MSG_MAX)
		cap = ABORT_MSG_MAX;
	if (cap == 0 || m->msg[0] == '\0')
		return;

	len = strnlen(m->msg, cap);
	(void)syscall(SYS_write, bug_fd, prefix, sizeof(prefix) - 1);
	(void)syscall(SYS_write, bug_fd, m->msg, len);
	if (len == 0 || m->msg[len - 1] != '\n')
		(void)syscall(SYS_write, bug_fd, "\n", 1);
}

/*
 * In-process anonymous file that backs the child's stderr after
 * init_stderr_memfd() runs.  The fd is kept open past the dup2 so
 * child_fault_handler() can lseek+read the buffered text back into
 * the on-disk bug log when the child actually crashes.  Parked above
 * PROTECTED_FD_HIGH_BASE with the other fds the registry names.  -1 means
 * the memfd_create() failed (e.g. CONFIG_MEMFD_CREATE=n on a
 * stripped kernel) and stderr stays at its previous /dev/null
 * baseline -- the handler then skips the drain and produces only
 * the in-handler backtrace + siginfo, same as before this feature
 * existed.
 */
static int stderr_memfd = -1;

/*
 * Bug-log path pre-formatted at init time so the signal handler
 * never has to call snprintf() (not async-signal-safe per POSIX
 * 2024 §2.4.3).  Sized like the existing on-stack PATH_MAX + 64
 * buffer in child_fault_handler so a long trinity_tmpdir_abs() plus
 * "/trinity-bug-<pid>.log" cannot truncate.
 */
static char buglog_path[PATH_MAX + 64];

/* An O_PATH handle on the trinity tmp dir, opened in
 * init_stderr_memfd() before the sandbox drops caps and before the
 * userns-admin lane unshares, so it names the pre-lane namespace's
 * mount of the tmp dir.  The bug-log open in the fault handler goes
 * through it with openat(), so a fuzzed chroot() into the tmp dir
 * or a mount_setattr() making the lane's "/" read-only cannot move
 * the log off the dir the parent watches.  -1 when the open failed.
 * The handler falls back to open()ing buglog_path[] then, and when
 * the openat fails: a close the registry cannot see (an io_uring or
 * BPF one) frees the number.  The fd is parked above
 * PROTECTED_FD_HIGH_BASE, out of the numbers fuzzed fd args reach,
 * and registered with the protected fds (see fds-protected.c).
 * buglog_name[] is the same file's basename, pre-formatted with
 * buglog_path[] for the same async-signal-safety reason. */
static int buglog_dir_fd = -1;
static char buglog_name[64];

/*
 * Buffer the child's stderr writes in an anonymous in-memory file
 * so pre-fault glibc text (malloc_printerr / __libc_message /
 * __fortify_fail / __stack_chk_fail) survives long enough for the
 * fault handler to flush it into the on-disk bug log on a real
 * crash.  Clean exits discard the memfd with the process.  Paired
 * with the drain block at the top of child_fault_handler.
 * See Documentation/signals.md.
 *
 * snprintf() is NOT async-signal-safe, so buglog_path[] is
 * pre-formatted here under the inherited non-fuzzed locale.
 * trinity_tmpdir_abs() guards against a fuzzed chdir(); getpid()
 * is used instead of mypid() because cached_pid isn't populated
 * until set_child_cache runs later in init_child_rendezvous_parent.
 * This runs before init_child_setup_sandbox(), so before the
 * userns-admin lane unshares: the O_PATH handle on the tmp dir
 * opened here names the pre-lane namespace's mount, which the
 * fault handler's openat() needs.
 *
 * The fd is intentionally NOT closed after dup2 onto STDERR_FILENO
 * -- the handler reads it back from the same fd.
 */
void init_stderr_memfd(void)
{
	int fd;

	snprintf(buglog_path, sizeof(buglog_path),
		 "%s/trinity-bug-%d.log",
		 trinity_tmpdir_abs(), (int)getpid());
	snprintf(buglog_name, sizeof(buglog_name),
		 "trinity-bug-%d.log", (int)getpid());
	buglog_dir_fd = fd_relocate_high(open(trinity_tmpdir_abs(),
					      O_PATH | O_DIRECTORY | O_CLOEXEC));

	fd = fd_relocate_high(memfd_create("trinity-stderr", MFD_CLOEXEC));
	if (fd < 0)
		return;
	dup2(fd, STDERR_FILENO);
	stderr_memfd = fd;
}

int trinity_stderr_memfd(void)
{
	return stderr_memfd;
}

int trinity_buglog_dir_fd(void)
{
	return buglog_dir_fd;
}

#define BUGLOG_OPEN_FLAGS \
	(O_WRONLY | O_CREAT | O_APPEND | O_NONBLOCK | O_NOFOLLOW)

/*
 * Open the per-pid bug log, drain any buffered pre-crash stderr text
 * into it, then dup2 it onto STDERR_FILENO so the in-handler
 * backtrace + siginfo writes below land in the same on-disk file.
 *
 * The log sits in the tmp dir, which anyone may write, under a name
 * anyone can work out from a pid.  A FIFO planted there would make a
 * plain open wait for a reader that never comes, and a symlink would send
 * the report wherever it points, so the open is O_NONBLOCK (a FIFO
 * with no reader fails ENXIO) and O_NOFOLLOW, and what it opened has to
 * be a regular file: a FIFO somebody does hold the other end of is no
 * log.  fstat is on the async-signal-safe list.
 *
 * Returns 0, or the errno of the failed open: the caller notes that on
 * the fault beacon, the one place the parent will read it.
 *
 * Carries no_sanitize for parity with child_fault_handler -- not
 * strictly required (no childdata deref here), but matches the
 * attribute every other extracted helper carries so ASAN behaviour
 * is uniform across the post-extraction handler.
 */
__attribute__((no_sanitize("address")))
int open_buglog_and_drain_stderr(int sig)
{
	int bug_fd = -1;
	struct stat st;

	if (buglog_dir_fd >= 0)
		bug_fd = openat(buglog_dir_fd, buglog_name, BUGLOG_OPEN_FLAGS,
				0644);
	if (bug_fd < 0)
		bug_fd = open(buglog_path, BUGLOG_OPEN_FLAGS, 0644);
	if (bug_fd >= 0 && (fstat(bug_fd, &st) != 0 || !S_ISREG(st.st_mode))) {
		close(bug_fd);
		bug_fd = -1;
		errno = ENOTSUP;
	}
	if (bug_fd >= 0) {
		/*
		 * Capture __abort_msg directly into the per-pid bug
		 * log BEFORE the memfd drain: what glibc's
		 * __libc_message wrote to STDERR_FILENO may not have
		 * survived there, while __abort_msg lives in this
		 * process's own address space.  See
		 * capture_abort_msg_to_buglog() above for the full
		 * rationale and the raw-syscall justification.
		 */
		if (sig == SIGABRT)
			capture_abort_msg_to_buglog(bug_fd);

		if (stderr_memfd >= 0) {
			char drain_buf[4096];
			ssize_t n, w;
			size_t drained = 0;
			static const size_t STDERR_DRAIN_MAX = 1u << 20;	/* 1 MiB */

			/*
			 * Cap the drain.  A fuzzed child can extend the
			 * stderr memfd to a huge sparse size; an
			 * uncapped read/write loop materialises the NUL
			 * holes as real bytes on tmpfs and can produce
			 * multi-GB bug logs (log-DoS).  Bound the copy
			 * at 1 MiB -- well past any plausible real
			 * diagnostic payload.
			 */
			(void)lseek(stderr_memfd, 0, SEEK_SET);
			while (drained < STDERR_DRAIN_MAX &&
			       (n = read(stderr_memfd, drain_buf,
					 sizeof(drain_buf))) > 0) {
				size_t want = (size_t)n;
				if (want > STDERR_DRAIN_MAX - drained)
					want = STDERR_DRAIN_MAX - drained;
				w = write(bug_fd, drain_buf, want);
				(void)w;	/* dying anyway; short write irrelevant */
				drained += want;
			}
		}
		dup2(bug_fd, STDERR_FILENO);
		close(bug_fd);
		return 0;
	}
	/*
	 * Buglog open failed (e.g. /tmp full, or a namespace fault on the
	 * path).  STDERR_FILENO stays the child's own stderr memfd, which
	 * nothing outside the child reads, so a marker written there would
	 * die with it: hand the errno back for the beacon instead.
	 */
	return errno != 0 ? errno : -1;
}
