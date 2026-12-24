/*
 * Self-check for the rotation-events sink fd, which the parent opens
 * and every child keeps: a fuzzed syscall on its number would tear the
 * one file they all append to, and an exec'd image must not inherit it.
 * Runs the real stats_rotation_event_*() entry points against the
 * protected-fd registry; its other inputs (stderr memfd, taint fd, the
 * bug-log directory handle, a child's own fds) are settable stubs, stubbed
 * as not open unless a case sets them, so the registry's consultation of
 * each is checked too.
 */

#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>

#include "child.h"		/* struct childdata */
#include "debug.h"		/* BUG */
#include "fd.h"
#include "params.h"		/* show_stats */
#include "pids.h"		/* cached_pid */
#include "rotation_event.h"
#include "signals.h"		/* trinity_stderr_memfd, trinity_buglog_dir_fd */
#include "taint.h"		/* trinity_tainted_fd_cached */

/* Owned by dispatch/pids.c in production. */
pid_t cached_pid;

extern struct childdata *fake_this_child;	/* fake_shm.c */

/* Live only in a running fuzzer: the registry sees them as not open unless
 * check_every_source() sets them.  The real ones, of
 * health/signals-precrash.c, answer for the memfd and the tmp dir handle
 * that buglog_open_test.c's own child makes. */
static int stderr_memfd_stub = -1;
static int tainted_fd_cached_stub = -1;

int __wrap_trinity_stderr_memfd(void);
int __wrap_trinity_stderr_memfd(void)
{
	return stderr_memfd_stub;
}

int trinity_tainted_fd_cached(void)
{
	return tainted_fd_cached_stub;
}

/* Set by check_buglog_dir_fd(): the handle init_stderr_memfd() opens
 * on the tmp dir in production, through which the fault handler
 * opens the per-pid bug log.  -1 when the open failed and the
 * handler falls back to the absolute path. */
static int buglog_dir_fd_stub = -1;

int __wrap_trinity_buglog_dir_fd(void);
int __wrap_trinity_buglog_dir_fd(void)
{
	return buglog_dir_fd_stub;
}

/* The registry must name @sink for single-fd and for range queries, and
 * keep its verdict on stderr and on the unrelated fd @other. */
static void check_registry(int sink, int other)
{
	if (!fd_is_protected(STDERR_FILENO))
		BUG("fd protected: stderr is not protected");
	if (fd_is_protected(other))
		BUG("fd protected: an unrelated fd counted as protected");
	if (!fd_is_protected(sink))
		BUG("fd protected: the rotation sink fd is not protected");

	/* A close_range walk starting past stderr must stop at the sink. */
	if (lowest_protected_fd_in_range(STDERR_FILENO + 1, UINT_MAX) != sink)
		BUG("fd protected: a range over the sink did not report it");
	if (lowest_protected_fd_in_range(0, UINT_MAX) != STDERR_FILENO)
		BUG("fd protected: the sink displaced a lower protected fd");
	if (lowest_protected_fd_in_range((unsigned int)sink + 1, UINT_MAX) != -1)
		BUG("fd protected: a range above the sink reported a fd");
	if (sink > STDERR_FILENO + 1 &&
	    lowest_protected_fd_in_range(STDERR_FILENO + 1,
					 (unsigned int)sink - 1) != -1)
		BUG("fd protected: a range below the sink reported a fd");
}

/* The registry must consult trinity_buglog_dir_fd() the same way it
 * consults the stderr memfd: while the stub names an open directory
 * fd it is protected and stops a range walk, and once the stub is
 * back to -1 the number is not. */
static void check_buglog_dir_fd(int other)
{
	int dirfd = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);

	if (dirfd < 0)
		BUG("fd protected: cannot open the scratch dir");
	if (fd_is_protected(dirfd))
		BUG("fd protected: a bug-log dir fd counted before the stub named it");
	buglog_dir_fd_stub = dirfd;
	if (!fd_is_protected(dirfd))
		BUG("fd protected: the bug-log dir fd is not protected");
	if (lowest_protected_fd_in_range((unsigned int)dirfd,
					 (unsigned int)dirfd) != dirfd)
		BUG("fd protected: a range over the bug-log dir fd did not report it");
	if (lowest_protected_fd_in_range((unsigned int)other,
					 (unsigned int)dirfd) != dirfd)
		BUG("fd protected: a range over an unrelated fd stopped early");
	if (lowest_protected_fd_in_range((unsigned int)dirfd + 1,
					 UINT_MAX) != -1)
		BUG("fd protected: a range above the bug-log dir fd reported a fd");
	close(dirfd);
	buglog_dir_fd_stub = -1;
	if (fd_is_protected(dirfd))
		BUG("fd protected: a bug-log dir fd stayed protected after the stub cleared");
}

/*
 * Every source the registry reads, set to a number of its own, is named by
 * both predicates: fd_is_protected() and the range walk agree on every
 * number, and the walk finds the protected ones in order.  A source dropped
 * from the registry, or a bound a predicate gets wrong, shows here.  The
 * canary pool's directory and the --writer-watch breakpoint are opened only
 * by their own code, and stay out.
 */
static void check_every_source(int sink)
{
	static struct childdata child;
	int expected[2 + 7];	/* stderr, the sink, the stubs from 40 to 46 */
	unsigned int i, n = 0;
	int fd, prev = -1;

	stderr_memfd_stub = 40;
	buglog_dir_fd_stub = 41;
	tainted_fd_cached_stub = 42;
	child.kcov.fd = 43;
	child.kcov.cmp_fd = 44;
	child.tainted_fd = 45;
	child.fail_nth_fd = 46;
	fake_this_child = &child;

	expected[n++] = STDERR_FILENO;
	expected[n++] = sink;
	for (fd = 40; fd <= 46; fd++)
		expected[n++] = fd;

	for (fd = 0; fd < 64; fd++) {
		bool named = false;

		for (i = 0; i < n; i++)
			named |= expected[i] == fd;
		if (fd_is_protected(fd) != named ||
		    lowest_protected_fd_in_range((unsigned int) fd,
						 (unsigned int) fd) !=
			    (named ? fd : -1)) {
			fprintf(stderr, "fd protected: fd %d is %sprotected\n",
				fd, named ? "not " : "");
			BUG("fd protected: a source is named by one predicate and not the other");
		}
	}
	for (i = 0, fd = lowest_protected_fd_in_range(0, UINT_MAX); fd >= 0;
	     fd = lowest_protected_fd_in_range((unsigned int) fd + 1, UINT_MAX), i++) {
		if (fd <= prev)
			BUG("fd protected: the range walk went backwards");
		prev = fd;
	}
	if (i != n)
		BUG("fd protected: the range walk missed a protected fd");

	fake_this_child = NULL;
	stderr_memfd_stub = -1;
	buglog_dir_fd_stub = -1;
	tainted_fd_cached_stub = -1;
	memset(&child, 0, sizeof(child));
}

void fd_protected_self_check(void);
void fd_protected_self_check(void)
{
	char dir[] = "/tmp/trinity-fd-protected-test.XXXXXX";
	char cwd[PATH_MAX];
	char line[64];
	struct rlimit orig, lim;
	glob_t sinkfiles;
	FILE *f;
	bool can_park;
	int sink, moved, other;

	if (getcwd(cwd, sizeof(cwd)) == NULL)
		BUG("fd protected: getcwd failed");
	if (mkdtemp(dir) == NULL)
		BUG("fd protected: mkdtemp failed");
	/* The sink lands in the launch CWD; keep it out of the tree. */
	if (chdir(dir) != 0)
		BUG("fd protected: cannot enter the scratch directory");

	cached_pid = getpid();
	show_stats = true;
	stats_rotation_event_open();
	show_stats = false;
	sink = stats_rotation_event_fd();
	if (sink < 0)
		BUG("fd protected: the rotation sink did not open");
	/* The descriptor the parent opens is judged here; the child's move
	 * makes its own. */
	if (!(fcntl(sink, F_GETFD) & FD_CLOEXEC))
		BUG("fd protected: the sink is not close-on-exec at open");
	/* The parent keeps the number it opened: it fuzzes nothing, and a
	 * high fd there would make every fork copy a 60k-slot fd table. */
	if ((unsigned int)sink >= PROTECTED_FD_HIGH_BASE)
		BUG("fd protected: the parent moved the sink above the picker range");

	other = open("/dev/null", O_RDONLY);
	if (other < 0)
		BUG("fd protected: cannot open a second fd");

	/* With the soft RLIMIT_NOFILE at the base, F_DUPFD cannot reach a
	 * slot there.  The child keeps the number it inherited, and the
	 * registry still has to name it. */
	if (getrlimit(RLIMIT_NOFILE, &orig) != 0)
		BUG("fd protected: getrlimit failed");
	lim = orig;
	if (lim.rlim_cur == RLIM_INFINITY ||
	    lim.rlim_cur > PROTECTED_FD_HIGH_BASE)
		lim.rlim_cur = PROTECTED_FD_HIGH_BASE;
	if (setrlimit(RLIMIT_NOFILE, &lim) != 0)
		BUG("fd protected: cannot lower RLIMIT_NOFILE");
	stats_rotation_event_relocate_in_child();
	if (stats_rotation_event_fd() != sink)
		BUG("fd protected: a failed move changed the sink fd");
	if (fcntl(sink, F_GETFD) == -1)
		BUG("fd protected: a failed move closed the sink");
	check_registry(sink, other);
	check_buglog_dir_fd(other);
	check_every_source(sink);

	/* Moving the sink up needs a soft limit above the base, and a login
	 * shell's 1024 is not.  Ask for as much as the hard limit allows. */
	lim = orig;
	if (lim.rlim_cur != RLIM_INFINITY &&
	    lim.rlim_cur <= PROTECTED_FD_HIGH_BASE)
		lim.rlim_cur = lim.rlim_max < 65536 ? lim.rlim_max : 65536;
	can_park = lim.rlim_cur == RLIM_INFINITY ||
		   lim.rlim_cur > PROTECTED_FD_HIGH_BASE;

	moved = sink;
	if (!can_park) {
		fprintf(stderr, "fd protected: RLIMIT_NOFILE hard limit %lu is "
			"not above %u, sink relocation not checked\n",
			(unsigned long)orig.rlim_max,
			PROTECTED_FD_HIGH_BASE);
	} else {
		if (setrlimit(RLIMIT_NOFILE, &lim) != 0)
			BUG("fd protected: cannot raise RLIMIT_NOFILE");
		stats_rotation_event_relocate_in_child();
		moved = stats_rotation_event_fd();

		if ((unsigned int)moved < PROTECTED_FD_HIGH_BASE)
			BUG("fd protected: a child did not move the sink above the picker range");
		/* The inherited number is free for the child to reuse. */
		if (fcntl(sink, F_GETFD) != -1 || errno != EBADF)
			BUG("fd protected: the inherited low number is still open");
		/* A fuzzed execve in a grandchild must not inherit the sink. */
		if (!(fcntl(moved, F_GETFD) & FD_CLOEXEC))
			BUG("fd protected: the moved sink is not close-on-exec");
		check_registry(moved, other);
		/* Already above the base: a second call has nothing to do
		 * and must not walk the sink up another slot. */
		stats_rotation_event_relocate_in_child();
		if (stats_rotation_event_fd() != moved)
			BUG("fd protected: a second move changed the sink fd");
	}
	if (setrlimit(RLIMIT_NOFILE, &orig) != 0)
		BUG("fd protected: cannot restore RLIMIT_NOFILE");

	/* Once closed the number is free to be reused, so it must not
	 * stay protected. */
	stats_rotation_event_close();
	if (fd_is_protected(moved))
		BUG("fd protected: a closed sink fd is still protected");
	close(other);

	if (glob("rotation-events-*.jsonl", 0, NULL, &sinkfiles) != 0 ||
	    sinkfiles.gl_pathc != 1)
		BUG("fd protected: expected exactly one sink file");
	/* The close above writes the terminal record through whichever fd
	 * the sink ended up on; a whole line must land in the file the open
	 * created.  Its shape is pinned by stats-rotation-jsonl-schema. */
	f = fopen(sinkfiles.gl_pathv[0], "r");
	if (f == NULL || fgets(line, sizeof(line), f) == NULL ||
	    line[strlen(line) - 1] != '\n')
		BUG("fd protected: the sink file has no complete record");
	fclose(f);
	if (unlink(sinkfiles.gl_pathv[0]) != 0)
		BUG("fd protected: cannot remove the sink file");
	globfree(&sinkfiles);

	if (chdir(cwd) != 0 || rmdir(dir) != 0)
		BUG("fd protected: cleanup failed");
}
