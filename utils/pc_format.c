/*
 * pc_to_string(): render a captured code pointer as "binary+0xOFFSET", an
 * offset addr2line accepts as is for both EXEC and PIE builds; the load-bias
 * rule that makes that so is documented at pc_resolve().
 */

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "pc_format.h"
#include "utils.h"		/* waitpid_eintr() */

/*
 * Cap a single addr2line invocation.  GNU binutils addr2line on a
 * binary with damaged DWARF has been observed to stall indefinitely
 * mid-section; without a cap the symbolization path becomes a
 * unkillable hang and a periodic stats dump never returns.  Five
 * seconds is comfortable for a healthy resolve (sub-100ms in
 * practice) and short enough that a wedged invocation is reaped
 * before the next periodic dump fires.
 */
#define ADDR2LINE_TIMEOUT_MS	5000

/*
 * The answers addr2line gave this run, so the PCs the periodic dump asks
 * for every window cost a fork and an exec the first time only.  One it
 * could not place is kept as well: that does not change while the binary
 * runs.  When the table is full the oldest answer goes.
 */
#define PC_SRC_CACHE_SLOTS	128

static struct pc_src_answer {
	void *pc;
	bool resolved;
	char line[192];
} pc_src_cache[PC_SRC_CACHE_SLOTS];
static unsigned int pc_src_cache_next;

static void pc_src_cache_put(void *pc, bool resolved, const char *line)
{
	struct pc_src_answer *a = &pc_src_cache[pc_src_cache_next];

	a->pc = pc;
	a->resolved = resolved;
	snprintf(a->line, sizeof(a->line), "%s", line);
	pc_src_cache_next = (pc_src_cache_next + 1) % PC_SRC_CACHE_SLOTS;
}

/*
 * Resolve a PC to its containing object and that object's load bias.  The
 * bias is link_map->l_addr, not dli_fbase: for an EXEC (non-PIE) binary
 * glibc's dladdr() sets dli_fbase to the first LOAD segment's mapping address
 * (0x400000 on x86-64), so pc - dli_fbase is a file-relative offset that
 * addr2line cannot resolve, since it wants the raw VMA for EXEC objects.
 * l_addr is 0 for EXEC and the random load base for PIE/DYN, so pc - l_addr
 * is the VMA addr2line wants in both cases.  Prefers dladdr1(RTLD_DL_LINKMAP)
 * to get l_addr; falls back to dli_fbase if the link_map isn't available,
 * which preserves prior behavior for PIE builds.
 * Returns 1 on success, 0 if the PC can't be attributed to an object.
 */
static int pc_resolve(void *pc, Dl_info *info, uintptr_t *bias)
{
	struct link_map *lm = NULL;

	if (dladdr1(pc, info, (void **)&lm, RTLD_DL_LINKMAP) == 0 ||
	    info->dli_fname == NULL)
		return 0;

	if (lm != NULL)
		*bias = (uintptr_t)lm->l_addr;
	else if (info->dli_fbase != NULL)
		*bias = (uintptr_t)info->dli_fbase;
	else
		return 0;
	return 1;
}

const char *pc_to_string(void *pc, char *buf, size_t buflen)
{
	Dl_info info;
	uintptr_t bias;
	const char *base;

	if (buf == NULL || buflen == 0)
		return buf;

	if (!pc_resolve(pc, &info, &bias)) {
		snprintf(buf, buflen, "%p", pc);
		return buf;
	}

	base = strrchr(info.dli_fname, '/');
	base = (base != NULL) ? base + 1 : info.dli_fname;

	snprintf(buf, buflen, "%s+0x%lx", base,
		 (unsigned long)((uintptr_t)pc - bias));
	return buf;
}

/*
 * poll() @pfd for POLLIN until it is ready or @deadline passes: poll()'s
 * return, 0 for the deadline.  The wait is recomputed from the deadline
 * before every poll(), the retries after EINTR included, so a signal the
 * parent takes while addr2line is wedged does not give the wait a fresh
 * start.
 */
static int poll_until(struct pollfd *pfd, const struct timespec *deadline)
{
	for (;;) {
		struct timespec now;
		long remaining_ms;
		int pr;

		clock_gettime(CLOCK_MONOTONIC, &now);
		remaining_ms =
			(deadline->tv_sec  - now.tv_sec)  * 1000L +
			(deadline->tv_nsec - now.tv_nsec) / 1000000L;
		if (remaining_ms < 0)
			remaining_ms = 0;

		pfd->revents = 0;
		pr = poll(pfd, 1, (int)remaining_ms);
		if (pr < 0 && errno == EINTR)
			continue;
		return pr;
	}
}

/*
 * Drain the pipe until addr2line closes its stdout (read() == 0)
 * or the buffer is full.  A single read() can return a short count
 * and leave the "file:line" tail of a long symbolized line behind
 * in the pipe, producing a truncated render.  Each iteration is
 * gated by poll() against the remaining deadline budget, so a
 * mid-stream stall still triggers the SIGKILL path rather than
 * blocking indefinitely.
 *
 * Returns the byte count drained (>= 0) on clean EOF / buffer-full
 * exit, -1 if read() failed mid-drain, or -2 if the deadline expired
 * -- in which case fd has already been closed and the child has been
 * SIGKILLed and reaped, so the caller must propagate failure without
 * re-cleaning the same fd / pid.
 */
static ssize_t addr2line_drain(int fd, pid_t pid,
			       const struct timespec *deadline,
			       char *buf, size_t buflen)
{
	struct pollfd pfd;
	int pr;
	int status;
	ssize_t n = 0;

	pfd.fd = fd;
	pfd.events = POLLIN;

	for (;;) {
		ssize_t r;

		pr = poll_until(&pfd, deadline);
		if (pr <= 0) {
			close(fd);
			(void)kill(pid, SIGKILL);
			(void)waitpid_eintr(pid, &status, 0);
			return -2;
		}

		r = read(fd, buf + n,
			 buflen - 1 - (size_t)n);
		if (r > 0) {
			n += r;
			if ((size_t)n >= buflen - 1)
				break;
			continue;
		}
		if (r == 0)
			break;
		if (errno == EINTR || errno == EAGAIN)
			continue;
		n = -1;
		break;
	}
	return n;
}

/*
 * pc_to_source_line(): best-effort source-file:line resolution for a
 * captured PC by shelling out to addr2line(1).  Returns a pointer into
 * buf on success, NULL on any failure (no addr2line on PATH, dladdr
 * miss, fork/pipe error, addr2line unable to resolve).
 *
 * The offset fed to addr2line is computed exactly as pc_to_string()
 * does (via link_map->l_addr), so the rendered "binary+0xOFFSET" and
 * the resolved file:line refer to the same byte for both EXEC and PIE
 * builds.  Uses fork+execlp rather than popen() so the loaded-binary
 * path never traverses a shell -- a trinity invocation with a path
 * containing shell metacharacters would otherwise mis-quote.
 *
 * Exists because pc_to_string() can only render an offset, and
 * operators reading the per-PC ring dumps need file:line to
 * disambiguate LTO-inlined-helper PCs from the non-static symbols
 * addr2line rounds DOWN to.  Without source coordinates a row whose
 * captured PC lives inside an inlined wrapper body appears under
 * whichever adjacent global symbol happens to precede it -- misleading
 * for triage, since the actual source site is in a different file
 * entirely.
 *
 * Cost: one fork+exec per PC the first time it is asked, and none after.
 * Acceptable for the periodic defense-counter dump that consumes this --
 * not for hot paths.
 */
const char *pc_to_source_line(void *pc, char *buf, size_t buflen)
{
	static int resolver_disabled;
	Dl_info info;
	uintptr_t bias;
	char addr_arg[32];
	int pipefd[2];
	pid_t pid;
	int status;
	ssize_t n;
	char *nl;
	unsigned int i;

	if (buf == NULL || buflen == 0)
		return NULL;
	buf[0] = '\0';

	for (i = 0; i < PC_SRC_CACHE_SLOTS; i++) {
		const struct pc_src_answer *a = &pc_src_cache[i];

		if (a->pc != pc)
			continue;
		if (!a->resolved)
			return NULL;
		snprintf(buf, buflen, "%s", a->line);
		return buf;
	}

	/* Latched off after a prior timeout or abnormal exit -- see the
	 * waitpid() below. */
	if (__atomic_load_n(&resolver_disabled, __ATOMIC_RELAXED))
		return NULL;

	if (!pc_resolve(pc, &info, &bias))
		return NULL;

	snprintf(addr_arg, sizeof(addr_arg), "0x%lx",
		 (unsigned long)((uintptr_t)pc - bias));

	if (pipe(pipefd) < 0)
		return NULL;

	pid = fork();
	if (pid < 0) {
		close(pipefd[0]);
		close(pipefd[1]);
		return NULL;
	}

	if (pid == 0) {
		struct rlimit no_core = { 0, 0 };
		int devnull;

		/*
		 * Suppress core dumps from the helper.  GNU binutils
		 * addr2line has been observed to SEGV mid-DWARF-resolution
		 * on some installs (binutils version + binary's DWARF shape
		 * interaction); the parent already treats abnormal exit as
		 * a resolve miss via the n <= 0 read check below, but the
		 * kernel still drops a per-spawn core that says nothing
		 * about trinity itself and fills the spool with addr2line
		 * dumps -- one per top-N PC per periodic stats dump.
		 */
		(void)setrlimit(RLIMIT_CORE, &no_core);

		close(pipefd[0]);
		dup2(pipefd[1], STDOUT_FILENO);
		close(pipefd[1]);
		devnull = open("/dev/null", O_WRONLY);
		if (devnull >= 0) {
			dup2(devnull, STDERR_FILENO);
			close(devnull);
		}
		execlp("addr2line", "addr2line", "-e",
		       (char *)info.dli_fname, addr_arg, (char *)NULL);
		_exit(127);
	}

	close(pipefd[1]);

	/*
	 * Anchor a wall-clock deadline for the whole symbolize: the
	 * poll() gate below bounds the wait for the FIRST byte against it,
	 * and the subsequent drain loop reuses the same deadline so a
	 * live-but-stalled addr2line still gets SIGKILLed within
	 * ADDR2LINE_TIMEOUT_MS of entry rather than per-iteration.
	 */
	struct timespec deadline;
	clock_gettime(CLOCK_MONOTONIC, &deadline);
	deadline.tv_sec  += ADDR2LINE_TIMEOUT_MS / 1000;
	deadline.tv_nsec += (long)(ADDR2LINE_TIMEOUT_MS % 1000) * 1000000L;
	if (deadline.tv_nsec >= 1000000000L) {
		deadline.tv_sec  += 1;
		deadline.tv_nsec -= 1000000000L;
	}

	/*
	 * Wait for output (or timeout) on the read end before issuing the
	 * blocking read().  poll() keeps the cap local to this code path
	 * rather than reusing alarm(), which would race against any other
	 * caller in the same process that arms an alarm.  On timeout we
	 * SIGKILL the child and reap; the caller treats NULL as a miss
	 * and falls back to the bare "binary+0xOFFSET" rendering.
	 */
	{
		struct pollfd pfd;
		int pr;

		pfd.fd = pipefd[0];
		pfd.events = POLLIN;
		pr = poll_until(&pfd, &deadline);

		if (pr <= 0) {
			close(pipefd[0]);
			(void)kill(pid, SIGKILL);
			(void)waitpid_eintr(pid, &status, 0);
			__atomic_store_n(&resolver_disabled, 1,
					 __ATOMIC_RELAXED);
			return NULL;
		}
	}

	n = addr2line_drain(pipefd[0], pid, &deadline, buf, buflen);
	if (n == -2) {
		__atomic_store_n(&resolver_disabled, 1, __ATOMIC_RELAXED);
		return NULL;
	}
	close(pipefd[0]);
	{
		pid_t w;

		w = waitpid_eintr(pid, &status, 0);
		if (w > 0 && WIFSIGNALED(status)) {
			/*
			 * addr2line died by signal (SEGV etc).  If
			 * binutils is broken on this binary, every
			 * subsequent invocation will hit the same wall --
			 * latch the resolver off for the rest of the run
			 * rather than re-fork()ing per top-N PC across
			 * every periodic stats dump.  A timeout above
			 * latches it for the same reason, and each repeat
			 * would cost the parent tick the full timeout.
			 * Resets naturally on parent restart.
			 */
			__atomic_store_n(&resolver_disabled, 1,
					 __ATOMIC_RELAXED);
		}
	}

	if (n <= 0)
		return NULL;
	buf[n] = '\0';

	nl = strchr(buf, '\n');
	if (nl != NULL)
		*nl = '\0';

	/* addr2line emits "??:0" or "??:?" when it can't resolve.  Treat
	 * those as misses so the dump falls back to the bare offset
	 * rather than printing a placeholder that looks like a real
	 * source coordinate. */
	if (buf[0] == '?' || buf[0] == '\0') {
		pc_src_cache_put(pc, false, "");
		return NULL;
	}

	pc_src_cache_put(pc, true, buf);
	return buf;
}
