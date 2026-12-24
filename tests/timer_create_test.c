/*
 * Self-check for the signal timer_create's sanitiser gives a timer: once
 * armed, the timer signals the child that made it, maybe over and over, so
 * the signal is one of the set a child takes without dying
 * (signals-safelist.c), but for the two its watchdogs count, or a realtime
 * one, which the child ignores.  A compat call reads its sigevent, as
 * compat mq_notify does, as a struct compat_sigevent, so that is what
 * either sanitiser builds for one.  A few timers carry a disposition the
 * kernel's good_sigevent() refuses, to reach its rejection path.  An
 * mq_notify SIGEV_THREAD notification carries the cookie do_mq_notify()
 * copies and, most of the time, a pooled netlink socket, from which the
 * post handler takes back the one message a registration leaves queued.
 */

#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "debug.h"		/* BUG */
#include "kernel/compat.h"	/* struct compat_sigevent */
#include "net.h"		/* struct socket_triplet */
#include "signals-safelist.h"
#include "syscall.h"		/* struct syscallrecord */
#include "syscalls/syscalls.h"	/* syscall_timer_create, syscall_mq_notify */

extern int fake_socket_fd;	/* fake_fds.c */
extern const struct socket_triplet *fake_socket_triplets;
extern unsigned int fake_socket_nr_triplets;

#define TIMER_CREATE_ROUNDS	4000

/* timer_create and mq_notify on i386. */
#define NR_TIMER_CREATE_I386	259
#define NR_MQ_NOTIFY_I386	281

/* A timer's signal: a realtime one, or one the child survives but for
 * the two its watchdogs count; *safe or *realtime records which. */
static void timer_signal(int signo, bool *safe, bool *realtime)
{
	unsigned int k;

	if (signo >= SIGRTMIN && signo <= SIGRTMAX) {
		*realtime = true;
		return;
	}
	if (signo == SIGALRM || signo == SIGXCPU)
		BUG("timer_create: a timer's signal sets off the child's watchdogs");
	for (k = 0; k < child_safe_signals_count; k++) {
		if ((unsigned long) signo == child_safe_signals[k])
			break;
	}
	if (k == child_safe_signals_count)
		BUG("timer_create: a timer's signal ends the child it signals");
	*safe = true;
}

/* Whether good_sigevent() (kernel/time/posix-timers.c) takes a
 * disposition.  SIGEV_SIGNAL is 0, so SIGEV_THREAD_ID alone is
 * SIGEV_SIGNAL | SIGEV_THREAD_ID, one it takes. */
static bool sigevent_accepted(int notify)
{
	switch (notify) {
	case SIGEV_NONE:
	case SIGEV_SIGNAL:
	case SIGEV_THREAD:
	case SIGEV_SIGNAL | SIGEV_THREAD_ID:
		return true;
	default:
		return false;
	}
}

/* A compat timer's sigevent as get_compat_sigevent() reads it: the
 * signal, a disposition the sanitiser draws, and the calling thread for
 * one that names a thread. */
static void compat_timer_cases(void)
{
	bool safe = false, realtime = false;
	unsigned int i;

	for (i = 0; i < TIMER_CREATE_ROUNDS; i++) {
		struct syscallrecord rec;
		const struct compat_sigevent *sev;

		memset(&rec, 0, sizeof(rec));
		rec.do32bit = true;
		rec.nr = NR_TIMER_CREATE_I386;
		syscall_timer_create.sanitise(&rec);
		free((void *) rec.post_state);
		sev = (const struct compat_sigevent *) rec.a2;
		if (sev == NULL)
			continue;

		timer_signal(sev->sigev_signo, &safe, &realtime);
		switch (sev->sigev_notify) {
		case SIGEV_NONE:
		case SIGEV_SIGNAL:
		case SIGEV_THREAD:
			break;
		case SIGEV_THREAD_ID:
		case SIGEV_THREAD | SIGEV_THREAD_ID:
			if (sev->_sigev_un._tid != gettid())
				BUG("timer_create: a compat timer names another thread than its caller");
			break;
		default:
			BUG("timer_create: a compat call's kernel reads a disposition the sanitiser never drew");
		}
	}
	if (!safe || !realtime)
		BUG("timer_create: a compat timer's signal is never a safe one, or never realtime");
}

/* A compat mq_notify's sigevent as its kernel reads it: a notification
 * do_mq_notify() takes, with the signal below 32 the sanitiser draws for
 * one that carries a signal. */
static void compat_mq_notify_cases(void)
{
	unsigned int i, built = 0;

	for (i = 0; i < TIMER_CREATE_ROUNDS; i++) {
		struct syscallrecord rec;
		const struct compat_sigevent *sev;

		memset(&rec, 0, sizeof(rec));
		rec.do32bit = true;
		rec.nr = NR_MQ_NOTIFY_I386;
		syscall_mq_notify.sanitise(&rec);
		sev = (const struct compat_sigevent *) rec.a2;
		if (sev == NULL)
			continue;

		built++;
		switch (sev->sigev_notify) {
		case SIGEV_NONE:
			break;
		case SIGEV_SIGNAL:
		case SIGEV_THREAD:
			if (sev->sigev_signo < 1 || sev->sigev_signo > 31)
				BUG("mq_notify: a compat call's kernel reads a signal the sanitiser never drew");
			break;
		default:
			BUG("mq_notify: a compat call's kernel reads a disposition the sanitiser never drew");
		}
	}
	if (built == 0)
		BUG("mq_notify: the sanitiser never built a sigevent");
}

/* The socket the netlink picker hands out here. */
#define MQ_NETLINK_FD	77

/*
 * A SIGEV_THREAD notification, native or compat: do_mq_notify() copies a
 * 32-byte cookie from sival_ptr before it looks the socket up, so the
 * cookie is always there, and most of the time sigev_signo names a socket
 * the picker found among the netlink shapes; the rest keep a signal
 * number, for netlink_getsockbyfd()'s refusals.
 */
static void mq_notify_thread_cases(bool compat)
{
	unsigned int i, j, threads = 0, sockets = 0;

	fake_socket_fd = MQ_NETLINK_FD;
	for (i = 0; i < TIMER_CREATE_ROUNDS; i++) {
		struct syscallrecord rec;
		unsigned long cookie;
		int notify, signo;

		memset(&rec, 0, sizeof(rec));
		rec.do32bit = compat;
		if (compat)
			rec.nr = NR_MQ_NOTIFY_I386;
		fake_socket_triplets = NULL;
		fake_socket_nr_triplets = 0;
		syscall_mq_notify.sanitise(&rec);
		if (rec.a2 == 0)
			continue;
		if (compat) {
			const struct compat_sigevent *sev =
				(const struct compat_sigevent *) rec.a2;

			notify = sev->sigev_notify;
			signo = sev->sigev_signo;
			cookie = sev->sigev_value;
		} else {
			const struct sigevent *sev =
				(const struct sigevent *) rec.a2;

			notify = sev->sigev_notify;
			signo = sev->sigev_signo;
			cookie = (unsigned long) sev->sigev_value.sival_ptr;
		}
		if (notify != SIGEV_THREAD)
			continue;
		threads++;
		if (cookie == 0)
			BUG("mq_notify: a SIGEV_THREAD notification carries no cookie for do_mq_notify() to copy");
		if (signo == MQ_NETLINK_FD) {
			if (fake_socket_nr_triplets == 0)
				BUG("mq_notify: a socket was picked from no shapes");
			for (j = 0; j < fake_socket_nr_triplets; j++)
				if (fake_socket_triplets[j].family != PF_NETLINK)
					BUG("mq_notify: a SIGEV_THREAD socket may be one netlink_getsockbyfd() refuses");
			sockets++;
		} else if (signo < 1 || signo > 31) {
			BUG("mq_notify: a SIGEV_THREAD notification names neither a netlink socket nor a signal");
		}
	}
	fake_socket_fd = -1;
	if (threads == 0 || sockets * 2 < threads || sockets == threads)
		BUG("mq_notify: SIGEV_THREAD names a netlink socket not most of the time, or always");
}

/* Whether a message is waiting on @fd; takes it if so. */
static bool message_waiting(int fd)
{
	char buf[64];

	return recv(fd, buf, sizeof(buf), MSG_DONTWAIT) >= 0;
}

/*
 * A SIGEV_THREAD registration that worked leaves its cookie queued on the
 * socket it named once the post handler deregisters it
 * (remove_notification() -> netlink_sendskb()), or once a message woke it,
 * so the handler takes one message back off that socket; a datagram
 * socketpair stands in for the netlink socket.  A call that failed, or
 * whose notification named no socket, leaves the socket alone.
 */
static void mq_notify_drains_thread_socket(void)
{
	static const char cookie[32];
	unsigned int i, drained = 0, kept = 0;
	int sv[2];

	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0)
		BUG("mq_notify: no socketpair to stand in for the netlink socket");
	fake_socket_fd = sv[0];
	for (i = 0; i < TIMER_CREATE_ROUNDS; i++) {
		struct syscallrecord rec;
		const struct sigevent *sev;
		bool thread;

		memset(&rec, 0, sizeof(rec));
		syscall_mq_notify.sanitise(&rec);
		sev = (const struct sigevent *) rec.a2;
		thread = sev != NULL && sev->sigev_notify == SIGEV_THREAD &&
			 sev->sigev_signo == sv[0];
		if (send(sv[1], cookie, sizeof(cookie), 0) != sizeof(cookie))
			BUG("mq_notify: cannot queue a cookie on the stand-in socket");
		/* mq_notify(sv[1], NULL) from the handler is EBADF: no queue. */
		rec.a1 = (unsigned long) sv[1];
		rec.retval = (i & 1) ? 0 : (unsigned long) -1L;
		syscall_mq_notify.post(&rec);
		if (message_waiting(sv[0]) == (thread && rec.retval == 0)) {
			fprintf(stderr, "mq_notify: retval %ld, thread %d\n",
				(long) rec.retval, thread);
			BUG("mq_notify: the post handler took a message it left no cookie for, or left the cookie");
		}
		if (thread && rec.retval == 0)
			drained++;
		else
			kept++;
		while (message_waiting(sv[0]))
			;
	}
	fake_socket_fd = -1;
	close(sv[0]);
	close(sv[1]);
	if (drained == 0 || kept == 0)
		BUG("mq_notify: the drain was never or always judged");
}

void timer_create_self_check(void);
void timer_create_self_check(void)
{
	bool safe = false, realtime = false;
	unsigned int i, refused = 0;

	for (i = 0; i < TIMER_CREATE_ROUNDS; i++) {
		struct syscallrecord rec;
		const struct sigevent *sev;

		memset(&rec, 0, sizeof(rec));
		syscall_timer_create.sanitise(&rec);
		free((void *) rec.post_state);
		sev = (const struct sigevent *) rec.a2;
		if (sev == NULL)
			continue;
		timer_signal(sev->sigev_signo, &safe, &realtime);
		if (!sigevent_accepted(sev->sigev_notify))
			refused++;
	}
	if (!safe || !realtime)
		BUG("timer_create: a timer's signal is never a safe one, or never realtime");
	if (refused == 0)
		BUG("timer_create: no timer's disposition reaches good_sigevent()'s rejection path");

	compat_timer_cases();
	compat_mq_notify_cases();
	mq_notify_thread_cases(false);
	mq_notify_thread_cases(true);
	mq_notify_drains_thread_socket();
}
