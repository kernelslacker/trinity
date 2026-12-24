/*
 * Seccomp user notification (kernel/seccomp.c): a worker filters
 * itself alone, the unfiltered supervisor answers CONTINUE, an
 * errno, a value or an added memfd, a third thread rewrites the
 * pathname between check and send, and a fourth interrupts both
 * waits.  The check-to-send TOCTOU is the surface.
 */

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#include "arch.h"
#include "race-internal.h"
#include "utils-macros.h"

#include "kernel/audit.h"
#include "kernel/seccomp.h"

#ifdef USE_SECCOMP
#include <linux/filter.h>

enum seccomp_arm {
	SECCOMP_ARM_CONTINUE,
	SECCOMP_ARM_ERRNO,
	SECCOMP_ARM_VALUE,
	SECCOMP_ARM_ADDFD,
};

/* Looks at the listener, a millisecond apart, that a prologue out of
 * budget takes to release its worker: within the join's grace. */
#define SECCOMP_RELEASE_TRIES	20

/* What the prologue worker itself observed, a bit a forced answer
 * only it can confirm. */
#define SECCOMP_PROOF_CONTINUE	(1U << 0)
#define SECCOMP_PROOF_ERRNO	(1U << 1)
#define SECCOMP_PROOF_VALUE	(1U << 2)
#define SECCOMP_PROOF_ADDFD	(1U << 3)

struct seccomp_state {
	/* Relaxed atomic bytes: the rewriter stores, the supervisor
	 * loads, and the worker never reads them in C at all, it only
	 * hands the pointer to the kernel.  A torn pathname is the
	 * point; a C data race is not. */
	uint8_t pathname[64];
	uint64_t supervisor_rnd;
	int32_t listener;
	int memfds[2];
	char paths[2][64];
	pid_t supervisor_tid;
	pid_t worker_tid;
	uint32_t worker_rounds;
	uint32_t prologue_done;
	int install_errno;
	/* Supervisor alone for the first two, prologue worker alone
	 * for the proof, all read by the caller only past a join. */
	unsigned int prologue_step;
	unsigned int prologue_id_valid;
	bool prologue_bad;
	uint32_t prologue_proof;
};

static void write_pathname(struct seccomp_state *st, const char *path)
{
	size_t len = strlen(path);
	unsigned int i;

	for (i = 0; i < sizeof(st->pathname); i++)
		__atomic_store_n(&st->pathname[i],
				 i < len ? (uint8_t)path[i] : 0,
				 __ATOMIC_RELAXED);
}

static void read_pathname(struct seccomp_state *st, char *out)
{
	unsigned int i;

	for (i = 0; i < sizeof(st->pathname); i++)
		out[i] = (char)__atomic_load_n(&st->pathname[i],
					       __ATOMIC_RELAXED);
	out[sizeof(st->pathname) - 1] = '\0';
}

/* The worker alone: no TSYNC, so the supervisor stays unfiltered and
 * the filter dies with the thread that installed it. */
static int install_filter(struct race_ctx *ctx, struct seccomp_state *st)
{
	struct sock_filter filter[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			 offsetof(struct seccomp_data, arch)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, NATIVE_AUDIT_ARCH, 0, 3),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			 offsetof(struct seccomp_data, nr)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_uname, 2, 0),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_openat, 1, 0),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
	};
	struct sock_fprog prog = {
		.len = ARRAY_SIZE(filter),
		.filter = filter,
	};
	long fd;

	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
		return errno;
	race_direct_calls(ctx, 1);
	fd = syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER,
		     SECCOMP_FILTER_FLAG_NEW_LISTENER |
		     SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV, &prog);
	if (fd < 0 && errno == EINVAL) {
		/* No WAIT_KILLABLE_RECV: the worker stays
		 * interruptible past the RECV too, so a signaller
		 * hit can withdraw a notification under the reply
		 * and the SEND takes ENOENT.  Counted as nothing,
		 * which is what it is. */
		race_direct_calls(ctx, 1);
		fd = syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER,
			     SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog);
	}
	if (fd < 0)
		return errno;
	__atomic_store_n(&st->listener, (int32_t)fd, __ATOMIC_RELEASE);
	return 0;
}

static void seccomp_call(struct seccomp_state *st, bool open_arm)
{
	if (open_arm) {
		long fd = syscall(__NR_openat, AT_FDCWD,
				  (const char *)st->pathname,
				  O_RDONLY | O_CLOEXEC, 0);

		if (fd >= 0)
			close((int)fd);
	} else {
		struct utsname name;

		(void)syscall(__NR_uname, &name);
	}
}

/*
 * Answer one notification, counting only what the kernel accepted.
 * ADDFD returns the installed fd, so >= 0 is success and the
 * notification is already replied to; SEND and ADDFD both retry
 * EINTR (an interrupted notify_lock, or the addfd completion),
 * bounded by the hard deadline.  ENOENT is a withdrawal under us
 * and counts as nothing.  REWRITTEN is activity, never causal, and
 * only where a CONTINUE the kernel accepted carried a pathname
 * that changed check-to-send.
 */
static void seccomp_reply(struct race_ctx *ctx, struct seccomp_state *st,
			  int listener, struct seccomp_notif *notif,
			  enum seccomp_arm arm, int error, bool rewritten)
{
	struct seccomp_notif_resp resp;

	if (arm == SECCOMP_ARM_ADDFD) {
		struct seccomp_notif_addfd addfd;
		int ret, err;

		memset(&addfd, 0, sizeof(addfd));
		addfd.id = notif->id;
		addfd.flags = SECCOMP_ADDFD_FLAG_SEND;
		addfd.srcfd = st->memfds[0];
		addfd.newfd_flags = O_CLOEXEC;
		do {
			race_direct_calls(ctx, 1);
			ret = ioctl(listener, SECCOMP_IOCTL_NOTIF_ADDFD,
				    &addfd);
			if (ret >= 0) {
				race_count(ctx, RC_SECCOMP_ADDFD, 1);
				return;
			}
			err = errno;
			if (err == EINTR)
				race_count(ctx, RC_SECCOMP_INTERRUPTS, 1);
		} while (err == EINTR && !race_past_hard_deadline(ctx));
		if (err == ENOENT)
			return;
		/* Refused for another reason and still SENT: answer
		 * with an errno rather than leave the worker blocked. */
		arm = SECCOMP_ARM_ERRNO;
		error = -EPERM;
	}
	memset(&resp, 0, sizeof(resp));
	resp.id = notif->id;
	if (arm == SECCOMP_ARM_CONTINUE)
		resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
	else if (arm == SECCOMP_ARM_ERRNO)
		resp.error = error;
	else
		resp.val = 42;	/* uname alone; never a forged fd */
	for (;;) {
		race_direct_calls(ctx, 1);
		if (ioctl(listener, SECCOMP_IOCTL_NOTIF_SEND, &resp) == 0) {
			if (arm == SECCOMP_ARM_CONTINUE) {
				race_count(ctx, RC_SECCOMP_CONTINUES, 1);
				if (rewritten)
					race_count(ctx, RC_SECCOMP_REWRITTEN,
						   1);
			}
			return;
		}
		if (errno != EINTR || race_past_hard_deadline(ctx))
			return;
		race_count(ctx, RC_SECCOMP_INTERRUPTS, 1);
	}
}

/* The prologue is forced, in the worker's call order, so CONTINUE,
 * errno, value and ADDFD are each proved rather than seed-drawn and
 * hoped for.  One filtered thread and no signaller, so notifications
 * arrive in that order; anything else is a broken prologue, answered
 * with an errno and remembered. */
static enum seccomp_arm seccomp_pick_arm(struct seccomp_state *st,
					 bool prologue, int nr, int *error)
{
	static const struct {
		int nr;
		enum seccomp_arm arm;
		int error;
	} forced[] = {
		{ __NR_uname, SECCOMP_ARM_CONTINUE, 0 },
		{ __NR_openat, SECCOMP_ARM_CONTINUE, 0 },
		{ __NR_uname, SECCOMP_ARM_ERRNO, -EPERM },
		{ __NR_uname, SECCOMP_ARM_VALUE, 0 },
		{ __NR_openat, SECCOMP_ARM_ADDFD, 0 },
		{ __NR_uname, SECCOMP_ARM_CONTINUE, 0 },
	};
	unsigned int draw;

	*error = -EPERM;
	if (prologue) {
		unsigned int step = st->prologue_step++;

		if (step >= ARRAY_SIZE(forced) || forced[step].nr != nr) {
			st->prologue_bad = true;
			return SECCOMP_ARM_ERRNO;
		}
		*error = forced[step].error;
		return forced[step].arm;
	}
	draw = splitmix64_below(&st->supervisor_rnd, 4);
	if (draw == 0)
		return SECCOMP_ARM_CONTINUE;
	if (draw == 1)
		return SECCOMP_ARM_ERRNO;
	if (nr != __NR_openat)
		return SECCOMP_ARM_VALUE;
	if (draw == 2) {
		*error = -ENOENT;
		return SECCOMP_ARM_ERRNO;
	}
	return SECCOMP_ARM_ADDFD;
}

/*
 * One notification, if one is waiting.  RECV past a poll hit cannot
 * settle in for the next notification: the kernel's request count
 * was raised when this one was queued and a withdrawal does not
 * lower it, so recv_wait_event() passes and the empty list is
 * ENOENT.  The wait is interruptible besides, and WAIT_KILLABLE_RECV
 * governs the worker, never this side.  What no poll can bound is a
 * supervisor descheduled past the hard deadline mid-reply; the
 * harness's bounded join and the child's kill are that bound.
 * INTERRUPTS counts a call that itself returned -1 EINTR, never a
 * stale errno behind a timeout.
 */
static void seccomp_serve(struct race_ctx *ctx, struct seccomp_state *st,
			  bool prologue)
{
	int listener = __atomic_load_n(&st->listener, __ATOMIC_ACQUIRE);
	struct pollfd pfd = { .fd = listener, .events = POLLIN };
	struct seccomp_notif notif;
	enum seccomp_arm arm;
	bool rewritten = false;
	int error, ret;

	if (listener < 0) {
		race_sleep_ms(1);
		return;
	}
	ret = poll(&pfd, 1, 2);
	if (ret < 0) {
		if (errno == EINTR)
			race_count(ctx, RC_SECCOMP_INTERRUPTS, 1);
		return;
	}
	if (ret == 0 || !(pfd.revents & POLLIN))
		return;
	memset(&notif, 0, sizeof(notif));
	race_direct_calls(ctx, 1);
	if (ioctl(listener, SECCOMP_IOCTL_NOTIF_RECV, &notif) != 0) {
		if (errno == EINTR)
			race_count(ctx, RC_SECCOMP_INTERRUPTS, 1);
		return;
	}
	race_count(ctx, RC_SECCOMP_NOTIFS, 1);
	for (;;) {
		race_direct_calls(ctx, 1);
		if (ioctl(listener, SECCOMP_IOCTL_NOTIF_ID_VALID,
			  &notif.id) == 0) {
			if (prologue)
				st->prologue_id_valid++;
			break;
		}
		if (errno != EINTR || race_past_hard_deadline(ctx))
			break;
		race_count(ctx, RC_SECCOMP_INTERRUPTS, 1);
	}
	arm = seccomp_pick_arm(st, prologue, notif.data.nr, &error);
	if (arm == SECCOMP_ARM_CONTINUE && notif.data.nr == __NR_openat) {
		/* The check-to-send window the rewriter works in,
		 * opened only where the kernel will consume the
		 * pathname. */
		struct timespec ts = { 0, 200000 };
		char before[64], after[64];

		read_pathname(st, before);
		(void)nanosleep(&ts, NULL);
		read_pathname(st, after);
		rewritten = strcmp(before, after) != 0;
	}
	seccomp_reply(ctx, st, listener, &notif, arm, error, rewritten);
}

/*
 * What a supervisor does with a worker it has stopped answering, a prologue
 * out of budget or a burst at the hard deadline: closing the listener
 * answers the notification the worker is blocked in with ENOSYS, and every
 * filtered call it makes after.  Left alone, the join waits out its grace on
 * a worker no one will answer and the grandchild leaves by the timeout exit,
 * which the op counts as a bad exit where running out of budget is no fault
 * of the customer's.  The listener is taken out of the state first, so a
 * second look finds none to close.
 */
static void seccomp_release_worker(struct seccomp_state *st)
{
	int listener = __atomic_exchange_n(&st->listener, -1, __ATOMIC_ACQ_REL);

	if (listener >= 0)
		close(listener);
}

static void seccomp_supervisor(struct race_thread *t, unsigned int round)
{
	struct seccomp_state *st = t->state;

	__atomic_store_n(&st->supervisor_tid, gettid(), __ATOMIC_RELAXED);
	while (!race_workers_done(t, round) &&
	       !race_past_hard_deadline(t->ctx))
		seccomp_serve(t->ctx, st, false);
	/*
	 * Past the hard deadline with the worker's round still open, its last
	 * call may be waiting on an answer no one will send, and the signaller
	 * that would interrupt it stops at the same deadline.  No round
	 * follows.
	 */
	if (!race_workers_done(t, round))
		seccomp_release_worker(st);
}

static void seccomp_worker(struct race_thread *t, unsigned int round)
{
	struct seccomp_state *st = t->state;
	unsigned int quota = race_round_quota(t->ctx, round, 24, 48);
	unsigned int i;

	__atomic_store_n(&st->worker_tid, gettid(), __ATOMIC_RELAXED);
	if (__atomic_load_n(&st->listener, __ATOMIC_ACQUIRE) < 0 &&
	    st->install_errno == 0) {
		st->install_errno = install_filter(t->ctx, st);
		if (st->install_errno != 0)
			/* No filter can appear in a later round, so
			 * the rest of the budget would notify nobody.
			 * The caller names it a setup failure. */
			race_stop_rounds(t);
	}
	if (st->install_errno == 0) {
		for (i = 0; i < quota && !race_past_deadline(t->ctx) &&
			    !race_past_hard_deadline(t->ctx); i++)
			seccomp_call(st, (i & 1) != 0);
		race_direct_calls(t->ctx, i);
	}
	/* Always, refused filter included: the rewriter and the
	 * signaller are waiting on this round to end. */
	__atomic_add_fetch(&st->worker_rounds, 1, __ATOMIC_ACQ_REL);
}

static void seccomp_rewriter(struct race_thread *t, unsigned int round)
{
	struct seccomp_state *st = t->state;
	unsigned int i = 0;

	while (__atomic_load_n(&st->worker_rounds, __ATOMIC_ACQUIRE) <= round &&
	       !race_past_hard_deadline(t->ctx)) {
		struct timespec ts = { 0, 100000 };

		write_pathname(st, st->paths[i++ & 1]);
		(void)nanosleep(&ts, NULL);
	}
}

static void seccomp_signaller(struct race_thread *t, unsigned int round)
{
	struct seccomp_state *st = t->state;
	unsigned int i = 0;

	while (__atomic_load_n(&st->worker_rounds, __ATOMIC_ACQUIRE) <= round &&
	       !race_past_hard_deadline(t->ctx)) {
		pid_t supervisor = __atomic_load_n(&st->supervisor_tid,
						   __ATOMIC_RELAXED);
		pid_t worker = __atomic_load_n(&st->worker_tid,
					       __ATOMIC_RELAXED);

		race_sleep_ms(1);
		if (supervisor > 0) {
			race_direct_calls(t->ctx, 1);
			(void)syscall(__NR_tgkill, getpid(), supervisor,
				      SIGUSR1);
		}
		if (worker > 0 && i++ % 4 == 0) {
			race_direct_calls(t->ctx, 1);
			(void)syscall(__NR_tgkill, getpid(), worker, SIGUSR1);
		}
	}
}

static void interrupt_handler(int signo)
{
	(void)signo;
}

/* The forced sequence seccomp_pick_arm() answers, each return
 * checked against the answer it was promised.  The openat CONTINUE
 * is the one unproved return: where /proc is absent the kernel
 * honestly answers ENOENT, and the uname CONTINUE already proved
 * the syscall ran. */
static void seccomp_prologue_thread(struct race_thread *t)
{
	struct seccomp_state *st = t->state;
	struct utsname name;
	long ret;

	st->install_errno = install_filter(t->ctx, st);
	if (st->install_errno == 0) {
		memset(&name, 0, sizeof(name));
		race_direct_calls(t->ctx, 6);
		if (syscall(__NR_uname, &name) == 0 && name.sysname[0] != '\0')
			st->prologue_proof |= SECCOMP_PROOF_CONTINUE;
		seccomp_call(st, true);
		if (syscall(__NR_uname, &name) < 0 && errno == EPERM)
			st->prologue_proof |= SECCOMP_PROOF_ERRNO;
		if (syscall(__NR_uname, &name) == 42)
			st->prologue_proof |= SECCOMP_PROOF_VALUE;
		ret = syscall(__NR_openat, AT_FDCWD,
			      (const char *)st->pathname,
			      O_RDONLY | O_CLOEXEC, 0);
		if (ret >= 0) {
			/* The ADDFD fd, closed by the task it was
			 * installed into. */
			close((int)ret);
			st->prologue_proof |= SECCOMP_PROOF_ADDFD;
		}
		if (syscall(__NR_uname, &name) != 0)
			st->prologue_proof &= ~SECCOMP_PROOF_CONTINUE;
	}
	__atomic_store_n(&st->prologue_done, 1, __ATOMIC_RELEASE);
}

static enum race_body_result seccomp_run(struct race_ctx *ctx)
{
	static const struct race_role roles[] = {
		{ seccomp_supervisor, false },
		{ seccomp_worker, true },
		{ seccomp_rewriter, true },
		{ seccomp_signaller, true },
	};
	struct seccomp_state st;
	struct race_thread worker;
	struct sigaction sa;
	unsigned int tries;
	int err;

	memset(&st, 0, sizeof(st));
	st.listener = -1;
	st.supervisor_rnd = splitmix64_mix(ctx->seed ^ 0x5eccULL);
	/* Two memfds named through /proc/self/fd, so the rewritable
	 * pathname still names anonymous objects alone.  Where proc
	 * is absent a CONTINUE just takes ENOENT. */
	st.memfds[0] = race_memfd("trinity-race-seccomp", ctx->page_size);
	st.memfds[1] = race_memfd("trinity-race-seccomp", ctx->page_size);
	if (st.memfds[0] < 0 || st.memfds[1] < 0)
		return race_setup_failed(ctx, errno);
	snprintf(st.paths[0], sizeof(st.paths[0]), "/proc/self/fd/%d",
		 st.memfds[0]);
	snprintf(st.paths[1], sizeof(st.paths[1]), "/proc/self/fd/%d",
		 st.memfds[1]);
	write_pathname(&st, st.paths[0]);
	/* No SA_RESTART: the signaller's whole job is EINTR. */
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = interrupt_handler;
	sigemptyset(&sa.sa_mask);
	(void)sigaction(SIGUSR1, &sa, NULL);

	/* Prologue: a filtered thread of its own, the six forced
	 * answers.  Its filter dies with it, so the burst worker
	 * installs another.  Past the hard deadline the serve loop
	 * stops, and a worker still blocked in a notification is
	 * released, again for a filter it installs after the first
	 * look, so the join ends with the thread, not by the
	 * harness's timeout exit. */
	err = race_spawn(ctx, &worker, seccomp_prologue_thread, &st, 100);
	if (err != 0)
		return race_setup_failed(ctx, err);
	while (!__atomic_load_n(&st.prologue_done, __ATOMIC_ACQUIRE) &&
	       !race_past_hard_deadline(ctx))
		seccomp_serve(ctx, &st, true);
	for (tries = 0; tries < SECCOMP_RELEASE_TRIES &&
			!__atomic_load_n(&st.prologue_done, __ATOMIC_ACQUIRE);
	     tries++) {
		seccomp_release_worker(&st);
		race_sleep_ms(1);
	}
	race_join(&worker);
	if (st.install_errno != 0)
		return race_setup_failed(ctx, st.install_errno);
	__atomic_store_n(&ctx->report->ready, 1, __ATOMIC_RELAXED);
	if (st.prologue_bad || st.prologue_id_valid < 1 ||
	    st.prologue_proof != (SECCOMP_PROOF_CONTINUE |
				  SECCOMP_PROOF_ERRNO |
				  SECCOMP_PROOF_VALUE |
				  SECCOMP_PROOF_ADDFD) ||
	    race_counter_read(ctx, RC_SECCOMP_NOTIFS) < 6 ||
	    race_counter_read(ctx, RC_SECCOMP_CONTINUES) < 3 ||
	    race_counter_read(ctx, RC_SECCOMP_ADDFD) < 1)
		return race_prologue_failed(ctx, 0);
	close(st.listener);
	st.listener = -1;
	st.install_errno = 0;

	if (ctx->burst_ms == 0)
		return RACE_BODY_OK;
	err = race_run_roles(ctx, roles, ARRAY_SIZE(roles), &st, 128);
	if (err != 0)
		return race_setup_failed(ctx, err);
	if (st.install_errno != 0)
		return race_setup_failed(ctx, st.install_errno);
	/* Installed and still no burst notification is not dressed
	 * up as a failure of a prologue that passed: a supervisor
	 * starved while the signaller EINTRs every call is
	 * indistinguishable from a dead arm here, and the causal
	 * counter not moving is exactly the canary's evidence. */
	return RACE_BODY_OK;
}
#else
static enum race_body_result seccomp_run(struct race_ctx *ctx)
{
	return race_setup_failed(ctx, ENOSYS);
}
#endif

/* Notifications alone: each one is a worker syscall the supervisor
 * had to collect, where a rewritten pathname is activity beside it. */
static const enum race_counter seccomp_causal[] = {
	RC_SECCOMP_NOTIFS,
};
static const int seccomp_raw[] = {
	__NR_seccomp, __NR_uname, __NR_openat, __NR_tgkill,
};

const struct race_customer_ops race_seccomp_ops = {
	.id = RACE_CUSTOMER_SECCOMP,
	.name = "seccomp",
	.run = seccomp_run,
	.raw_syscalls = seccomp_raw,
	.nr_raw_syscalls = ARRAY_SIZE(seccomp_raw),
	.causal = seccomp_causal,
	.nr_causal = ARRAY_SIZE(seccomp_causal),
};
