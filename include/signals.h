#pragma once

#include <setjmp.h>
#include <signal.h>
#include <unistd.h>

#include "exit.h"
#include "uid.h"

extern volatile sig_atomic_t sigalrm_pending;
extern volatile sig_atomic_t xcpu_pending;
extern volatile sig_atomic_t in_do_syscall;

/*
 * Per-child recovery point for asb_relocate()'s best-effort source copy.
 *
 * range_readable_user() proves the source range from cached state
 * (tracked shared regions + heap snapshots), but a sibling syscall can
 * tear a MAP_SHARED region down via raw munmap/mremap without calling
 * untrack_shared_region(), leaving the cache stale.  The next
 * asb_relocate() that copies from that region faults inside memcpy with
 * SIGSEGV/SEGV_MAPERR -- a sanitiser fault, not a kernel bug -- and the
 * child dies, masking whatever real syscall behaviour we were trying to
 * fuzz on that op.
 *
 * The flag/buffer pair lets the asb_relocate() memcpy install a
 * sigsetjmp recovery point around the copy: child_fault_handler checks
 * asb_copy_active on entry, and on a real kernel SIGSEGV/SIGBUS
 * (si_code > 0) while the flag is set, siglongjmp's back to the
 * sanitiser, which falls through to the no-copy redirect path.
 *
 * Scope is intentionally narrow: the flag is set ONLY across the
 * memcpy itself, cleared immediately after, and the recovery edge
 * applies only to SIGSEGV / SIGBUS.  All other signals, and the
 * default (flag-clear) state, fall through to the existing crash-log
 * path so a real kernel-fuzzed bug still produces a bug log.
 */
extern sigjmp_buf asb_copy_recover;
extern volatile sig_atomic_t asb_copy_active;

/*
 * Per-child recovery point for cmp_hints_collect()'s field-scoped
 * RedQueen deref of an ARG_TIMESPEC saved pointer.
 *
 * The field-scoped fallback in cmp_hints_collect() reads ts->tv_sec /
 * ts->tv_nsec out of the dispatch-time buffer to match the runtime
 * operand.  The deref is already gated on range_readable_user(), which
 * proves readability from cached state (tracked shared regions + heap
 * snapshots) -- but a sibling syscall can tear down a MAP_SHARED
 * region via raw munmap/mremap without calling
 * untrack_shared_region(), leaving the cache stale.  The next
 * tv_sec/tv_nsec load then faults inside the harvest with
 * SIGSEGV/SEGV_MAPERR -- a sanitiser fault, not a kernel bug -- and
 * the whole child dies, masking whatever real syscall behaviour the
 * dispatched op was about to expose.
 *
 * The flag/buffer pair lets the field reads install a sigsetjmp
 * recovery point around the two compares: child_fault_handler checks
 * cmp_field_read_active on entry, and on a real kernel SIGSEGV/SIGBUS
 * (si_code > 0) while the flag is set, siglongjmp's back to the
 * harvest, which counts the skip and falls through to the next field.
 *
 * Scope is intentionally narrow: the flag is set ONLY across the two
 * field reads, cleared immediately after on BOTH the normal and the
 * fault-return path, and the recovery edge applies only to SIGSEGV /
 * SIGBUS with si_code > 0.  All other signals, and the default
 * (flag-clear) state, fall through to the existing crash-log path so
 * a real kernel-fuzzed bug still produces a bug log.
 */
extern sigjmp_buf cmp_field_recover;
extern volatile sig_atomic_t cmp_field_read_active;

#ifdef CONFIG_GUARD_SHARED
/*
 * Per-child recovery point for the kcov_enable_trace() trace_buf[0]=0
 * reset write.  Investigation-only: the kcov PC buffer is registered
 * in the shared-region tracker (see track_shared_region_tagged
 * "kcov-pc") yet some run path is intermittently stripping its
 * PROT_WRITE, turning the reset store into SEGV_ACCERR/SIGBUS.  The
 * existing sanitiser gates point fingers at each other and the
 * register-time prot log says the buffer was writable at setup time,
 * so this recovery flag/buffer pair lets the store run under a
 * sigsetjmp and, on fault, dump a full diagnostic (live VMA prot from
 * /proc/self/maps, shared_regions registration status, recent audit-
 * ring history) before _exit()ing with a distinct exit code so the
 * fault is visible in the reap statistics without crash-looping the
 * worker.
 *
 * Scope is intentionally narrow: the flag is set ONLY across the
 * single trace_buf[0] store and cleared immediately after.  Any other
 * SIGSEGV/SIGBUS the child takes sees the flag clear and falls
 * through to the existing crash-log path.  Gated on CONFIG_GUARD_-
 * SHARED so the normal build is byte-unaffected.
 */
extern sigjmp_buf kcov_protect_recover;
extern volatile sig_atomic_t kcov_protect_active;
#endif

void mask_signals_child(void);
void setup_main_signals(void);
void init_abort_msg_capture(void);
void init_stderr_memfd(void);
int open_buglog_and_drain_stderr(int sig);

/*
 * What a SIGINT or SIGTERM delivered to the parent asks for, or
 * STILL_RUNNING to ignore it.  Children fuzz kill() and friends at the
 * parent, so only two senders are believed:
 *   - a terminal's ctrl-c: SIGINT with si_code SI_KERNEL, which is what
 *     n_tty's kill_pgrp(..., 1) sends.  Not any si_code > 0: F_SETOWN
 *     plus F_SETSIG(SIGINT) on an O_ASYNC fd makes the kernel deliver
 *     SIGINT with a POLL_* code, and a same-uid child can arrange that;
 *   - SI_USER from a uid no child can send as.  The kernel stamps si_uid
 *     itself and refuses a userspace siginfo with a non-negative si_code
 *     aimed at another process, so neither field can be forged.
 *     Children run as nobody under a root parent and as the parent's uid
 *     otherwise; one inside a user namespace with no uid mapping can
 *     arrive as overflowuid.
 * The stop never relabels a shutdown already under way for a failure
 * (@cur): that would exit 0 and run the warm-start saves on a shm the
 * failure may have poisoned.
 */
static inline enum exit_reasons parent_stop_reason(int sig, const siginfo_t *info,
						   enum exit_reasons cur)
{
	uid_t child_uid = (orig_uid == 0) ? nobody_uid : orig_uid;

	if (cur != STILL_RUNNING && !exit_reason_is_clean(cur))
		return STILL_RUNNING;
	if (info->si_code == SI_KERNEL)
		return sig == SIGINT ? EXIT_SIGINT : STILL_RUNNING;
	if (info->si_code == SI_USER &&
	    info->si_uid != child_uid && info->si_uid != overflowuid)
		return EXIT_USER_REQUEST;
	return STILL_RUNNING;
}

/*
 * Whether a signal a fault handler received is a real fault or a crash
 * of the receiver's own making, rather than a fuzzing child's doing.
 * main_fault_handler() asks it for the parent, and child_fault_handler()
 * and the guards around a walk of a mapping for a child, @self being the
 * receiver's pid.  F_SETOWN plus F_SETSIG lets a child have the kernel
 * send the parent or a sibling a SIGIO as any signal.  That siginfo holds
 * si_band, the poll mask, where a sender's si_pid would be (POLL_IN reads
 * as pid 65).  Its si_code depends on the signal: SIGILL, SIGFPE,
 * SIGSEGV, SIGBUS, SIGTRAP and SIGSYS have signal specific si_codes, so
 * send_sigio_to_task() stores SI_SIGIO for them, while any other signal,
 * SIGABRT and SIGQUIT here, keeps a POLL_* code, which is positive
 * without being a fault.  And rt_sigqueueinfo() lets a child write any
 * si_pid under a negative code but SI_TKILL.  So:
 *   - SI_KERNEL is real, as a terminal's ctrl-\ is;
 *   - a positive code is real on a signal with signal specific si_codes;
 *   - @self is real under SI_USER and SI_TKILL, which the kernel stamps
 *     itself and refuses in a userspace siginfo aimed at another
 *     process, and which kill(getpid()), raise() and abort() use; under
 *     no other code.
 */
static inline bool fault_signal_is_real(int sig, const siginfo_t *info, pid_t self)
{
	switch (info->si_code) {
	case SI_KERNEL:
		return true;
	case SI_USER:
	case SI_TKILL:
		return info->si_pid == self;
	}
	if (info->si_code < 0)
		return false;

	switch (sig) {
	case SIGILL:
	case SIGFPE:
	case SIGSEGV:
	case SIGBUS:
	case SIGTRAP:
	case SIGSYS:
		return true;
	}
	return false;
}

/*
 * The SIGSEGV and SIGBUS dispositions a scoped fault guard displaces,
 * captured once before its first install so a fault the guard does not
 * own can still reach child_fault_handler(), which stamps the shm fault
 * beacon and logs the bug.
 */
struct saved_fault_handlers {
	struct sigaction segv;
	struct sigaction bus;
	bool saved;
};

/*
 * Pass @sig on to the disposition @h saved for it: call it directly when
 * it takes siginfo, else reinstall it and re-raise.  Only sigaction()
 * and raise(), so a guard's signal handler can call it.
 */
static inline void chain_saved_fault_handler(int sig, siginfo_t *info,
					     void *ctx,
					     const struct saved_fault_handlers *h)
{
	const struct sigaction *saved = sig == SIGBUS ? &h->bus : &h->segv;

	if (h->saved && (saved->sa_flags & SA_SIGINFO))
		saved->sa_sigaction(sig, info, ctx);
	else {
		sigaction(sig, saved, NULL);
		raise(sig);
	}
}

/*
 * Restore the default disposition through sigaction(), the form a signal
 * handler may call (signal() is not async-signal-safe).  Callers re-raise
 * next, so the process dies of the signal itself.
 */
static inline void restore_default_disposition(int sig)
{
	struct sigaction sa;

	sigemptyset(&sa.sa_mask);
	sa.sa_flags = 0;
	sa.sa_handler = SIG_DFL;
	(void)sigaction(sig, &sa, NULL);
}

/*
 * Whether a SIGIO that F_SETSIG routes to @sig leaves the parent alone,
 * for the F_SETSIG sanitiser and for validate_arg_coupling(), which asks
 * again at dispatch.  A child can make the parent the owner, so @sig has
 * to be a signal the parent ignores: SIG_IGN in setup_main_signals() for
 * SIGHUP, SIGUSR1, SIGUSR2, SIGPIPE, SIGALRM, SIGXCPU, SIGXFSZ,
 * SIGVTALRM, SIGPROF, SIGIO and SIGRTMIN..SIGRTMAX, a default that
 * ignores or continues for SIGCHLD, SIGCONT, SIGURG and SIGWINCH.  0, a
 * plain SIGIO, is one of them, and the kernel rejects a value above 64.
 * The rest are refused: the signals the parent answers with a handler,
 * which it survives only as far as the handler judges them, the ones
 * whose default action ends or stops it, and the ones from 32 up to
 * SIGRTMIN, which are libc's to dispose of.  tests/parent_stop_test.c
 * checks every signal this allows against setup_main_signals().
 */
static inline bool parent_ignores_sigio_as(unsigned long sig)
{
	switch (sig) {
	/* handled, so safe only as far as the handler judges it */
	case SIGINT:
	case SIGTERM:
	case SIGQUIT:
	case SIGILL:
	case SIGTRAP:
	case SIGABRT:
	case SIGBUS:
	case SIGFPE:
	case SIGSEGV:
	case SIGSYS:
	/* neither handled nor ignored, so the default action */
	case SIGKILL:
#ifdef SIGSTKFLT
	case SIGSTKFLT:
#endif
	case SIGSTOP:
	case SIGTSTP:
	case SIGTTIN:
	case SIGTTOU:
	case SIGPWR:
		return false;
	}

	/* The kernel's RT signals start at 32 and libc keeps the ones below
	 * its SIGRTMIN, with dispositions of its own. */
	return sig < 32 || sig >= (unsigned long) SIGRTMIN;
}

/*
 * The internal-watchdog handlers installed once by mask_signals_child().
 * Exposed only so an arm site (alarm(1) or RLIMIT_CPU) can read back
 * the live sa_handler with sigaction(_, NULL, &cur) and detect that a
 * fuzzed rt_sigaction call has overwritten the watchdog disposition
 * before the alarm fires.  SIGALRM/SIGXCPU appear in settable_signals[]
 * and a child fuzzing rt_sigaction(SIGALRM, ...) can disarm the
 * 1-second inner watchdog -- subsequent blocking ops then ride the
 * ~30-second outer watchdog instead, accounting for most of the
 * tail-latency in the late-run childop wedge.
 *
 * No caller should ever invoke these handlers directly or take their
 * address for anything other than the sa_handler equality check
 * performed by watchdog_signals_rearm().
 */
void sigalrm_handler(int sig);
void sigxcpu_handler(int sig);

/*
 * Called from every alarm(1) arm site immediately before arming --
 * the syscall dispatcher's NEED_ALARM branch and the childop alt-op
 * path.  Probes the live SIGALRM and SIGXCPU dispositions and, on a
 * mismatch against sigalrm_handler / sigxcpu_handler, restores the
 * expected handler in place (matching the sa_flags=0, empty mask
 * install in mask_signals_child()) so the child cannot ride only the
 * ~30-second outer watchdog after a fuzzed rt_sigaction.  Restricted
 * to the two watchdog signals; nothing else is touched.  Every
 * repair bumps both the watchdog_sig*_clobbered incidence counter
 * and the paired watchdog_sig*_reinstalled repair counter.
 */
void watchdog_signals_rearm(void);

/*
 * The numeric fd returned by memfd_create() inside init_stderr_memfd(),
 * parked above PROTECTED_FD_HIGH_BASE.
 * The fd is kept open past the dup2(STDERR_FILENO) so child_fault_handler
 * can lseek+read the buffered pre-crash text into the bug log; until that
 * drain happens it MUST be steered away from close / dup2 / dup3 /
 * close_range targets, otherwise a fuzz syscall closes the memfd before
 * the SIGABRT handler can read it and the glibc malloc_printerr line is
 * lost.  Returns -1 in parent context and in children where the
 * memfd_create() call failed (no CONFIG_MEMFD_CREATE, sandbox refusal).
 */
int trinity_stderr_memfd(void);

/*
 * The O_PATH handle on the trinity tmp dir opened by
 * init_stderr_memfd(), through which the fault handler opens the
 * per-pid bug log with openat().  Parked above PROTECTED_FD_HIGH_BASE
 * and registered with the protected fds, so a fuzz-induced close is
 * unlikely to drop it before the handler runs.  Returns -1 when the
 * open failed; the handler then, and when the openat fails, falls
 * back to open()ing the pre-formatted absolute bug-log path.
 */
int trinity_buglog_dir_fd(void);
