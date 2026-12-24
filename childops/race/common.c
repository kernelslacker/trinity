/* The fault guard the mm and userfaultfd customers share: a toucher
 * expects the mapping under it to go away, and only that fault is
 * its to take.  Per-thread jump buffers, since the touchers fault
 * at once. */

#include <errno.h>
#include <setjmp.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "race-internal.h"

#define RACE_FAULT_RANGES	4

static struct race_range fault_ranges[RACE_FAULT_RANGES];
static unsigned int nr_fault_ranges;
/* Built at install, never in the handler: neither memset nor
 * sigemptyset is on the POSIX async-signal-safe list, sigaction is. */
static struct sigaction fault_default;
static __thread sigjmp_buf fault_jump;
static __thread volatile sig_atomic_t fault_armed;

/* Uninstrumented, as child_fault_handler is: siglongjmp is noreturn,
 * and __asan_handle_no_return CHECK-fails on a fork whose stack
 * bounds libasan never registered (main/spawn.c). */
static __attribute__((no_sanitize("address")))
void fault_handler(int signo, siginfo_t *info, void *uctx)
{
	uintptr_t addr = (uintptr_t)info->si_addr;
	unsigned int i;

	(void)uctx;
	/* A sibling can queue a SIGSEGV with any si_addr it likes; a
	 * kernel fault carries a positive si_code. */
	if (info->si_code <= 0)
		return;
	if (fault_armed) {
		for (i = 0; i < nr_fault_ranges; i++) {
			if (addr >= fault_ranges[i].lo &&
			    addr < fault_ranges[i].hi)
				siglongjmp(fault_jump, 1);
		}
	}
	/* Real, and not ours: default and return, so the faulting
	 * instruction runs again and the child counts the signal. */
	(void)sigaction(signo, &fault_default, NULL);
}

bool race_fault_guard_install(const struct race_range *ranges,
			      unsigned int n)
{
	struct sigaction sa;
	unsigned int i;

	if (n == 0 || n > RACE_FAULT_RANGES) {
		errno = EINVAL;
		return false;
	}
	for (i = 0; i < n; i++) {
		if (ranges[i].lo >= ranges[i].hi) {
			errno = EINVAL;
			return false;
		}
	}
	memcpy(fault_ranges, ranges, n * sizeof(*ranges));
	nr_fault_ranges = n;
	memset(&fault_default, 0, sizeof(fault_default));
	fault_default.sa_handler = SIG_DFL;
	sigemptyset(&fault_default.sa_mask);
	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = fault_handler;
	/* Nothing blocked in the handler, its own signal included: the
	 * jump out of it restores no mask (race_touch() saves none), so
	 * whatever it blocked would stay blocked past the touch. */
	sa.sa_flags = SA_SIGINFO | SA_NODEFER;
	sigemptyset(&sa.sa_mask);
	return sigaction(SIGSEGV, &sa, NULL) == 0 &&
		sigaction(SIGBUS, &sa, NULL) == 0;
}

/* Uninstrumented: ASAN's shadow check would abort on the unmapped
 * slot before the kernel ever faulted, which is the path under test. */
static __attribute__((no_sanitize("address")))
void touch_byte(volatile unsigned char *addr, bool write)
{
	if (write)
		*addr = (unsigned char)(*addr + 1);
	else
		(void)*addr;
}

bool race_touch(volatile unsigned char *addr, bool write)
{
	/* No saved mask: saving one is an rt_sigprocmask a touch, up to
	 * 1536 a round in the mm customer, on the faults that race the
	 * mmap_lock writer. */
	if (sigsetjmp(fault_jump, 0) != 0) {
		fault_armed = 0;
		return true;
	}
	fault_armed = 1;
	touch_byte(addr, write);
	fault_armed = 0;
	return false;
}

int race_memfd(const char *name, size_t len)
{
	int fd = memfd_create(name, MFD_CLOEXEC);

	if (fd < 0)
		return -1;
	if (ftruncate(fd, (off_t)len) != 0) {
		int saved = errno;

		close(fd);
		errno = saved;
		return -1;
	}
	return fd;
}

bool race_host_refusal(int err)
{
	switch (err) {
	case ENOMEM:
	case ENOSPC:
	case EPERM:
	case EACCES:
	case ENOSYS:
	case EMFILE:
	case ENFILE:
	case EAGAIN:	/* RLIMIT_NPROC, vm.max_map_count under pressure */
	case ETIMEDOUT:
		return true;
	default:
		return false;
	}
}

/*
 * The waits clip to the hard deadline in whole milliseconds, so a prologue
 * can give up, and fail, a little short of it: the last millisecond is past
 * it as far as a failure goes.
 */
#define RACE_DEADLINE_SLACK_MS	1

enum race_body_result race_prologue_failed(struct race_ctx *ctx, int err)
{
	if (ctx->hard_deadline_ns != 0 &&
	    race_hard_remaining_ms(ctx) <= RACE_DEADLINE_SLACK_MS)
		return race_setup_failed(ctx, ETIMEDOUT);
	return race_host_refusal(err) ? race_setup_failed(ctx, err)
				      : RACE_BODY_PROLOGUE_FAILED;
}
