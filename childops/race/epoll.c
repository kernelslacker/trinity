/* Epoll and the fd table: a waiter collects what a producer makes
 * ready while a churn thread adds, modifies, deletes, closes and
 * reuses fd numbers onto other objects, and a blocking pipe read is
 * closed and reused under it.  eventpoll against fd teardown. */

#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <unistd.h>

#include "race-internal.h"
#include "utils-macros.h"

#include "kernel/epoll.h"
#include "kernel/eventfd.h"

#define EPOLL_EPFDS	3
#define EPOLL_CAUSAL	6	/* eventfds, ctl-churned, never closed */
#define EPOLL_CHURN	4	/* close and reuse onto other objects */
#define EPOLL_TEMP_MIN	64	/* every temporary fd, without exception */
#define EPOLL_TAG_CAUSAL 0x100
#define EPOLL_TAG_CHURN	0x200
#define EPOLL_TAG_PAIR	0x300

struct epoll_state {
	int epfds[EPOLL_EPFDS];
	int causal[EPOLL_CAUSAL];
	int churn[EPOLL_CHURN];
	int pair[2];
	int pipefd[2];		/* blocking read, nonblocking write, no epoll */
	uint32_t gen[EPOLL_CAUSAL];
	uint32_t done[4];	/* by role: last finished round, plus one */
	uint32_t prologue_armed;
	ssize_t prologue_read;
	bool pipe_write_open;	/* churn and prologue only */
};

struct epoll_calls {
	uint64_t ctl;		/* epoll_ctl calls, not iterations */
	uint64_t calls;
	uint64_t reused;	/* successful dup2 reuses */
};

/*
 * Causal generations.  The producer clears a causal slot's
 * generation, drains its eventfd, writes it ready and only then
 * publishes round+1; the waiter snapshots the generations before
 * epoll_wait and counts a slot only on EPOLLIN with that snapshot,
 * claimed by CAS so three epfds count it once.  A leftover byte was
 * drained before the write, EOF and EPOLLOUT are never EPOLLIN on a
 * causal slot, and a slot the churn deleted or one-shot is re-added
 * level-triggered at the next round's start.  The waiter drains a
 * causal slot only when it claims it, so an event delivered before
 * the generation was published still has its byte at the next wait.
 *
 * Fixed numbers are under EPOLL_TEMP_MIN and every temporary is moved
 * at or above it before any dup2 or slot close, so closing a temp
 * never closes a slot.  A creation can still land on a closed fixed
 * number inside churn's create-and-move -- churn is the only role
 * that creates or closes an fd, so a producer byte into that window
 * is activity in the new object, not an alias anyone acts on.
 * Everything in an epoll set is nonblocking whatever object its
 * number names by now; the one blocking end is the reader's pipe.
 */
static int epoll_ctl_tag(struct epoll_calls *c, int epfd, int fd, int op,
			 uint32_t events, uint32_t tag)
{
	struct epoll_event event;

	memset(&event, 0, sizeof(event));
	event.events = events;
	event.data.u32 = tag;
	c->ctl++;
	c->calls++;
	return epoll_ctl(epfd, op, fd, op == EPOLL_CTL_DEL ? NULL : &event);
}

static int epoll_move_high(struct epoll_calls *c, int fd)
{
	int moved;

	if (fd < 0 || fd >= EPOLL_TEMP_MIN)
		return fd;
	c->calls += 2;
	moved = fcntl(fd, F_DUPFD_CLOEXEC, EPOLL_TEMP_MIN);
	close(fd);
	return moved;
}

static int epoll_new_object(struct epoll_calls *c, unsigned int arm)
{
	int fds[2], kept;

	c->calls++;
	if (arm == 0)
		return epoll_move_high(c, eventfd(0, EFD_NONBLOCK |
						      EFD_CLOEXEC));
	if (arm == 1) {
		if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK |
						SOCK_CLOEXEC, 0, fds) != 0)
			return -1;
	} else if (pipe2(fds, O_NONBLOCK | O_CLOEXEC) != 0) {
		return -1;
	}
	/* One end in the slot, the other gone: a ready list entry for a
	 * peer or writer that no longer exists. */
	kept = epoll_move_high(c, fds[0]);
	c->calls++;
	close(fds[1]);
	return kept;
}

static bool epoll_reuse_churn(struct epoll_state *st, struct epoll_calls *c,
			      unsigned int slot, unsigned int arm)
{
	int temp = epoll_new_object(c, arm);

	if (temp < 0)
		return false;
	c->calls += 2;
	close(st->churn[slot]);
	if (dup2(temp, st->churn[slot]) < 0) {
		/* A hole until a later arm fills it, and only churn
		 * creates fds, so only its own next temp can land on
		 * the number, on its way high. */
		c->calls++;
		close(temp);
		return false;
	}
	c->calls++;
	close(temp);
	c->reused++;
	return true;
}

static bool epoll_set_nonblock(struct epoll_calls *c, int fd)
{
	int flags;

	c->calls += 2;
	flags = fcntl(fd, F_GETFL);
	return flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

static bool epoll_recreate_pipe(struct epoll_state *st, struct epoll_calls *c)
{
	int fds[2];

	c->calls++;
	if (pipe2(fds, O_CLOEXEC) != 0)
		return false;
	fds[0] = epoll_move_high(c, fds[0]);
	fds[1] = epoll_move_high(c, fds[1]);
	if (fds[0] < 0 || fds[1] < 0 || !epoll_set_nonblock(c, fds[1])) {
		if (fds[0] >= 0)
			close(fds[0]);
		if (fds[1] >= 0)
			close(fds[1]);
		return false;
	}
	/* dup2 over the old ends: closing the old write end is the EOF
	 * that wakes a reader still blocked on the old pipe. */
	c->calls += 2;
	if (dup2(fds[0], st->pipefd[0]) < 0 ||
	    dup2(fds[1], st->pipefd[1]) < 0) {
		close(fds[0]);
		close(fds[1]);
		st->pipe_write_open = false;
		return false;
	}
	c->calls += 2;
	close(fds[0]);
	close(fds[1]);
	st->pipe_write_open = true;
	c->reused++;
	return true;
}

static void epoll_producer(struct race_thread *t, unsigned int round)
{
	struct epoll_state *st = t->state;
	struct epoll_calls c = { 0 };
	unsigned int quota = race_round_quota(t->ctx, round, 64, 160);
	unsigned int i, slot;

	for (slot = 0; slot < EPOLL_CAUSAL; slot++) {
		uint64_t value = 1;

		__atomic_store_n(&st->gen[slot], 0, __ATOMIC_RELEASE);
		c.calls += 2;
		(void)!read(st->causal[slot], &value, sizeof(value));
		value = 1;
		if (write(st->causal[slot], &value, sizeof(value)) ==
		    (ssize_t)sizeof(value))
			__atomic_store_n(&st->gen[slot], round + 1,
					 __ATOMIC_RELEASE);
	}
	for (i = 0; i < quota && !race_past_deadline(t->ctx); i++) {
		uint64_t value = 1;
		unsigned int arm = splitmix64_below(&t->rnd, 16);

		c.calls++;
		if (arm < 4) {
			/* A second write re-queues an edge-triggered
			 * slot whose first edge went to a wait that
			 * had not snapshotted the generation yet. */
			slot = splitmix64_below(&t->rnd, EPOLL_CAUSAL);
			if (__atomic_load_n(&st->gen[slot], __ATOMIC_ACQUIRE) ==
			    round + 1)
				(void)!write(st->causal[slot], &value,
					    sizeof(value));
			else
				c.calls--;
		} else if (arm < 10) {
			(void)!write(st->churn[splitmix64_below(&t->rnd,
							       EPOLL_CHURN)],
				    &value, sizeof(value));
		} else if (arm < 13) {
			(void)!write(st->pair[1], "x", 1);
		} else if (arm == 13) {
			/* Nonblocking, and rare against a reader
			 * taking 64 bytes a round; a full pipe is an
			 * EAGAIN here and data for the reader. */
			(void)!write(st->pipefd[1], "x", 1);
		} else {
			(void)!write(st->churn[splitmix64_below(&t->rnd,
							       EPOLL_CHURN)],
				    &value, sizeof(value));
		}
	}
	race_direct_calls(t->ctx, c.calls);
	__atomic_store_n(&st->done[t->role], round + 1, __ATOMIC_RELEASE);
}

static void epoll_reader(struct race_thread *t, unsigned int round)
{
	struct epoll_state *st = t->state;
	uint64_t calls = 0, wakes = 0;
	char buf[64];

	/* One blocking read a round: data, the EOF a close under it
	 * gives, or the waiter's one rescue byte.  A quota of reads
	 * would need a rescue a read and prove the rescue, not a wake. */
	for (;;) {
		ssize_t ret;

		calls++;
		ret = read(st->pipefd[0], buf, sizeof(buf));
		if (ret >= 0) {
			wakes = 1;
			break;
		}
		if (errno != EINTR || race_past_hard_deadline(t->ctx))
			break;
	}
	race_count(t->ctx, RC_EPOLL_READ_WAKES, wakes);
	race_direct_calls(t->ctx, calls);
	__atomic_store_n(&st->done[t->role], round + 1, __ATOMIC_RELEASE);
}

struct epoll_waiter {
	struct epoll_calls c;
	uint64_t causal;
};

/* One wait, generations snapshotted before it.  True when a slot was
 * claimed or drained, which is what paces a level-triggered EPOLLOUT
 * or HUP that would otherwise be the waiter's whole round. */
static bool epoll_collect(struct race_thread *t, struct epoll_waiter *w,
			  unsigned int round, unsigned int epfd,
			  unsigned int timeout_ms)
{
	struct epoll_state *st = t->state;
	struct epoll_event events[8];
	uint32_t snapshot[EPOLL_CAUSAL];
	bool progress = false;
	unsigned int slot;
	int n, i;

	for (slot = 0; slot < EPOLL_CAUSAL; slot++)
		snapshot[slot] = __atomic_load_n(&st->gen[slot],
						 __ATOMIC_ACQUIRE);
	w->c.calls++;
	n = epoll_wait(st->epfds[epfd], events, ARRAY_SIZE(events),
		       (int)timeout_ms);
	for (i = 0; i < n; i++) {
		unsigned char buf[64];
		uint32_t tag = events[i].data.u32;

		if (tag >= EPOLL_TAG_CAUSAL &&
		    tag < EPOLL_TAG_CAUSAL + EPOLL_CAUSAL) {
			uint32_t expected = round + 1;
			uint64_t value;

			slot = tag - EPOLL_TAG_CAUSAL;
			if ((events[i].events & EPOLLIN) &&
			    snapshot[slot] == round + 1 &&
			    __atomic_compare_exchange_n(
				    &st->gen[slot], &expected, 0, false,
				    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
				w->causal++;
				progress = true;
				w->c.calls++;
				(void)!read(st->causal[slot], &value,
					   sizeof(value));
			}
		} else if (tag >= EPOLL_TAG_CHURN &&
			   tag < EPOLL_TAG_CHURN + EPOLL_CHURN) {
			slot = tag - EPOLL_TAG_CHURN;
			w->c.calls++;
			if (read(st->churn[slot], buf, sizeof(buf)) > 0)
				progress = true;
			if (events[i].events & (EPOLLHUP | EPOLLERR))
				(void)epoll_ctl_tag(&w->c, st->epfds[epfd],
						    st->churn[slot],
						    EPOLL_CTL_DEL, 0, tag);
		} else if (tag == EPOLL_TAG_PAIR) {
			w->c.calls++;
			if (read(st->pair[0], buf, sizeof(buf)) > 0)
				progress = true;
		}
	}
	return progress;
}

static void epoll_waiter(struct race_thread *t, unsigned int round)
{
	struct epoll_state *st = t->state;
	struct epoll_waiter w = { 0 };
	unsigned int turn = 0, epfd;
	bool rescued = false;

	/* Roles are waiter, producer, churn, reader, in that order. */
	while (!race_workers_done(t, round)) {
		unsigned int timeout = race_hard_remaining_ms(t->ctx);

		if (timeout == 0) {
			/* Last attempt at a reader the join would
			 * otherwise wait on: a byte if the write end
			 * is open, EOF already if it is not. */
			w.c.calls++;
			(void)!write(st->pipefd[1], "x", 1);
			break;
		}
		if (timeout > 2)
			timeout = 2;
		if (!epoll_collect(t, &w, round, turn++ % EPOLL_EPFDS,
				   timeout))
			(void)sched_yield();
		if (!rescued &&
		    __atomic_load_n(&st->done[1], __ATOMIC_ACQUIRE) > round &&
		    __atomic_load_n(&st->done[2], __ATOMIC_ACQUIRE) > round &&
		    __atomic_load_n(&st->done[3], __ATOMIC_ACQUIRE) <= round) {
			/* One byte, once, and never a close: the waiter
			 * does not own the number, and the write end is
			 * nonblocking whatever churn left in the pipe. */
			rescued = true;
			w.c.calls++;
			(void)!write(st->pipefd[1], "x", 1);
		}
	}
	/* Draining last: a slot made ready on an epfd the turn had not
	 * reached is still this round's, generations and all. */
	for (epfd = 0; epfd < EPOLL_EPFDS; epfd++)
		(void)epoll_collect(t, &w, round, epfd, 0);
	race_count(t->ctx, RC_EPOLL_EVENTS, w.causal);
	race_count(t->ctx, RC_EPOLL_CTL, w.c.ctl);
	race_direct_calls(t->ctx, w.c.calls);
}

static void epoll_churn(struct race_thread *t, unsigned int round)
{
	struct epoll_state *st = t->state;
	struct epoll_calls c = { 0 };
	static const uint32_t masks[] = {
		EPOLLIN, EPOLLIN | EPOLLET, EPOLLIN | EPOLLONESHOT,
		EPOLLIN | EPOLLOUT, EPOLLIN | EPOLLEXCLUSIVE,
	};
	static const int ops[] = {
		EPOLL_CTL_ADD, EPOLL_CTL_MOD, EPOLL_CTL_DEL,
	};
	unsigned int quota = race_round_quota(t->ctx, round, 16, 48);
	unsigned int i, slot;

	/* One level-triggered registration a causal slot, whatever last
	 * round's DEL, ONESHOT or ET left, and a live pipe.  DEL first:
	 * a MOD of an EPOLLEXCLUSIVE item is EINVAL, not a repair. */
	for (slot = 0; slot < EPOLL_CAUSAL; slot++) {
		(void)epoll_ctl_tag(&c, st->epfds[slot % EPOLL_EPFDS],
				    st->causal[slot], EPOLL_CTL_DEL, 0,
				    EPOLL_TAG_CAUSAL + slot);
		(void)epoll_ctl_tag(&c, st->epfds[slot % EPOLL_EPFDS],
				    st->causal[slot], EPOLL_CTL_ADD, EPOLLIN,
				    EPOLL_TAG_CAUSAL + slot);
	}
	if (!st->pipe_write_open)
		(void)epoll_recreate_pipe(st, &c);
	for (i = 0; i < quota && !race_past_deadline(t->ctx); i++) {
		unsigned int epfd = splitmix64_below(&t->rnd, EPOLL_EPFDS);
		unsigned int arm = splitmix64_below(&t->rnd, 8);
		uint32_t mask = masks[splitmix64_below(&t->rnd,
						       ARRAY_SIZE(masks))];
		int op = ops[splitmix64_below(&t->rnd, ARRAY_SIZE(ops))];

		if (op == EPOLL_CTL_MOD)
			mask &= ~(uint32_t)EPOLLEXCLUSIVE;
		if (arm < 3) {
			slot = splitmix64_below(&t->rnd, EPOLL_CAUSAL);
			(void)epoll_ctl_tag(&c, st->epfds[epfd],
					    st->causal[slot], op, mask,
					    EPOLL_TAG_CAUSAL + slot);
		} else if (arm < 5) {
			slot = splitmix64_below(&t->rnd, EPOLL_CHURN);
			(void)epoll_ctl_tag(&c, st->epfds[epfd],
					    st->churn[slot], op, mask,
					    EPOLL_TAG_CHURN + slot);
		} else if (arm == 5) {
			slot = splitmix64_below(&t->rnd, EPOLL_CHURN);
			if (epoll_reuse_churn(st, &c, slot,
					      splitmix64_below(&t->rnd, 3)))
				(void)epoll_ctl_tag(&c, st->epfds[epfd],
						    st->churn[slot],
						    EPOLL_CTL_ADD, EPOLLIN,
						    EPOLL_TAG_CHURN + slot);
		} else if (arm == 6 && st->pipe_write_open &&
			   splitmix64_below(&t->rnd, 2) == 0) {
			c.calls++;
			close(st->pipefd[1]);
			st->pipe_write_open = false;
		} else if (arm == 6) {
			(void)epoll_recreate_pipe(st, &c);
		} else {
			slot = splitmix64_below(&t->rnd, EPOLL_CAUSAL);
			(void)epoll_ctl_tag(&c, st->epfds[epfd],
					    st->causal[slot], EPOLL_CTL_ADD,
					    EPOLLIN, EPOLL_TAG_CAUSAL + slot);
		}
	}
	race_count(t->ctx, RC_EPOLL_CTL, c.ctl);
	race_count(t->ctx, RC_EPOLL_REUSED, c.reused);
	race_direct_calls(t->ctx, c.calls);
	__atomic_store_n(&st->done[t->role], round + 1, __ATOMIC_RELEASE);
}

static void epoll_prologue_reader(struct race_thread *t)
{
	struct epoll_state *st = t->state;
	char byte;

	__atomic_store_n(&st->prologue_armed, 1, __ATOMIC_RELEASE);
	st->prologue_read = read(st->pipefd[0], &byte, 1);
}

/* One wait on a controlled set, capped at the hard deadline: did
 * @tag come back readable? */
static bool epoll_prologue_wait(struct race_ctx *ctx, struct epoll_state *st,
				struct epoll_calls *c, uint32_t tag)
{
	struct epoll_event events[8];
	unsigned int timeout = race_hard_remaining_ms(ctx);
	int n, i;

	if (timeout == 0) {
		errno = ETIMEDOUT;
		return false;
	}
	if (timeout > 1000)
		timeout = 1000;
	c->calls++;
	n = epoll_wait(st->epfds[0], events, ARRAY_SIZE(events), (int)timeout);
	if (n < 0)
		return false;
	for (i = 0; i < n; i++) {
		if (events[i].data.u32 == tag && (events[i].events & EPOLLIN))
			return true;
	}
	errno = n == 0 ? ETIMEDOUT : 0;
	return false;
}

/* Close and reuse, a causal event drained after it, the socketpair,
 * a blocking read ended by closing the write end under it -- the
 * reader flags itself armed, no sleep stands in for a handshake --
 * and a recreated pipe proved live.  Nothing is left ready. */
static enum race_body_result epoll_prologue(struct race_ctx *ctx,
					    struct epoll_state *st,
					    struct epoll_calls *c)
{
	struct race_thread reader;
	uint64_t value = 1;
	char byte;
	int err = 0;

	if (race_past_hard_deadline(ctx))
		return race_setup_failed(ctx, ETIMEDOUT);
	if (!epoll_reuse_churn(st, c, 0, 0) ||
	    epoll_ctl_tag(c, st->epfds[0], st->churn[0], EPOLL_CTL_ADD,
			  EPOLLIN, EPOLL_TAG_CHURN) != 0) {
		err = errno;
		goto failed;
	}
	c->calls++;
	if (write(st->churn[0], &value, sizeof(value)) !=
		    (ssize_t)sizeof(value) ||
	    !epoll_prologue_wait(ctx, st, c, EPOLL_TAG_CHURN)) {
		err = errno;
		goto failed;
	}
	c->calls += 3;
	if (read(st->churn[0], &value, sizeof(value)) !=
		    (ssize_t)sizeof(value)) {
		err = errno;
		goto failed;
	}
	(void)!read(st->causal[0], &value, sizeof(value));
	value = 1;
	if (write(st->causal[0], &value, sizeof(value)) !=
		    (ssize_t)sizeof(value) ||
	    !epoll_prologue_wait(ctx, st, c, EPOLL_TAG_CAUSAL)) {
		err = errno;
		goto failed;
	}
	c->calls += 2;
	if (read(st->causal[0], &value, sizeof(value)) !=
		    (ssize_t)sizeof(value) ||
	    write(st->pair[1], "x", 1) != 1 ||
	    !epoll_prologue_wait(ctx, st, c, EPOLL_TAG_PAIR)) {
		err = errno;
		goto failed;
	}
	c->calls++;
	if (read(st->pair[0], &byte, 1) != 1) {
		err = errno;
		goto failed;
	}
	race_count(ctx, RC_EPOLL_EVENTS, 1);
	err = race_spawn(ctx, &reader, epoll_prologue_reader, st, 100);
	if (err != 0)
		return race_setup_failed(ctx, err);
	while (!__atomic_load_n(&st->prologue_armed, __ATOMIC_ACQUIRE) &&
	       !race_past_hard_deadline(ctx))
		(void)sched_yield();
	c->calls += 2;	/* the close, and the reader's read */
	close(st->pipefd[1]);
	st->pipe_write_open = false;
	race_join(&reader);
	if (st->prologue_read != 0) {
		err = 0;
		goto failed;
	}
	race_count(ctx, RC_EPOLL_READ_WAKES, 1);
	if (!epoll_recreate_pipe(st, c)) {
		err = errno;
		goto failed;
	}
	c->calls += 2;
	if (write(st->pipefd[1], "x", 1) != 1 ||
	    read(st->pipefd[0], &byte, 1) != 1) {
		err = errno;
		goto failed;
	}
	if (race_past_hard_deadline(ctx))
		return race_setup_failed(ctx, ETIMEDOUT);
	return RACE_BODY_OK;

failed:
	return race_host_refusal(err) ? race_setup_failed(ctx, err)
				      : RACE_BODY_PROLOGUE_FAILED;
}

/* A fixed number under the temp floor, whatever the kernel handed
 * back: containment closed the table, but the invariant is not
 * allowed to rest on that. */
static int epoll_fix_low(int fd)
{
	int target;

	if (fd < EPOLL_TEMP_MIN)
		return fd;
	for (target = 3; target < EPOLL_TEMP_MIN; target++) {
		if (fcntl(target, F_GETFD) < 0 && errno == EBADF) {
			if (dup2(fd, target) < 0) {
				int saved = errno;

				close(fd);
				errno = saved;
				return -1;
			}
			close(fd);
			return target;
		}
	}
	close(fd);
	errno = EMFILE;
	return -1;
}

static enum race_body_result epoll_run(struct race_ctx *ctx)
{
	static const struct race_role roles[] = {
		{ epoll_waiter, false },
		{ epoll_producer, true },
		{ epoll_churn, true },
		{ epoll_reader, true },
	};
	struct epoll_state st;
	struct epoll_calls c = { 0 };
	enum race_body_result result;
	unsigned int i, epfd;
	int err, temp;

	memset(&st, 0, sizeof(st));
	for (i = 0; i < EPOLL_EPFDS; i++) {
		c.calls++;
		st.epfds[i] = epoll_fix_low(epoll_create1(EPOLL_CLOEXEC));
		if (st.epfds[i] < 0)
			return race_setup_failed(ctx, errno);
	}
	/* Temps at or above the floor must exist at all: a hard NOFILE
	 * under it is a setup refusal, not a burst of failed moves. */
	c.calls += 2;
	temp = fcntl(st.epfds[0], F_DUPFD_CLOEXEC, EPOLL_TEMP_MIN);
	if (temp < EPOLL_TEMP_MIN)
		return race_setup_failed(ctx, temp < 0 ? errno : EMFILE);
	close(temp);
	for (i = 0; i < EPOLL_CAUSAL; i++) {
		c.calls++;
		st.causal[i] = epoll_fix_low(eventfd(0, EFD_NONBLOCK |
							EFD_CLOEXEC));
		if (st.causal[i] < 0)
			return race_setup_failed(ctx, errno);
		for (epfd = 0; epfd < EPOLL_EPFDS; epfd++) {
			if (epoll_ctl_tag(&c, st.epfds[epfd], st.causal[i],
					  EPOLL_CTL_ADD, EPOLLIN,
					  EPOLL_TAG_CAUSAL + i) != 0)
				return race_setup_failed(ctx, errno);
		}
	}
	for (i = 0; i < EPOLL_CHURN; i++) {
		c.calls++;
		st.churn[i] = epoll_fix_low(eventfd(0, EFD_NONBLOCK |
						       EFD_CLOEXEC));
		if (st.churn[i] < 0 ||
		    epoll_ctl_tag(&c, st.epfds[i % EPOLL_EPFDS], st.churn[i],
				  EPOLL_CTL_ADD, EPOLLIN,
				  EPOLL_TAG_CHURN + i) != 0)
			return race_setup_failed(ctx, errno);
	}
	c.calls += 2;
	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
		       0, st.pair) != 0 ||
	    pipe2(st.pipefd, O_CLOEXEC) != 0)
		return race_setup_failed(ctx, errno);
	st.pair[0] = epoll_fix_low(st.pair[0]);
	st.pair[1] = epoll_fix_low(st.pair[1]);
	st.pipefd[0] = epoll_fix_low(st.pipefd[0]);
	st.pipefd[1] = epoll_fix_low(st.pipefd[1]);
	if (st.pair[0] < 0 || st.pair[1] < 0 || st.pipefd[0] < 0 ||
	    st.pipefd[1] < 0 || !epoll_set_nonblock(&c, st.pipefd[1]) ||
	    epoll_ctl_tag(&c, st.epfds[0], st.pair[0], EPOLL_CTL_ADD, EPOLLIN,
			  EPOLL_TAG_PAIR) != 0)
		return race_setup_failed(ctx, errno);
	st.pipe_write_open = true;
	__atomic_store_n(&ctx->report->ready, 1, __ATOMIC_RELAXED);
	result = epoll_prologue(ctx, &st, &c);
	race_count(ctx, RC_EPOLL_CTL, c.ctl);
	race_count(ctx, RC_EPOLL_REUSED, c.reused);
	race_direct_calls(ctx, c.calls);
	if (result != RACE_BODY_OK || ctx->burst_ms == 0)
		return result;
	err = race_run_roles(ctx, roles, ARRAY_SIZE(roles), &st, 256);
	return err != 0 ? race_setup_failed(ctx, err) : RACE_BODY_OK;
}

static const enum race_counter epoll_causal[] = {
	RC_EPOLL_EVENTS,
};

const struct race_customer_ops race_epoll_ops = {
	.id = RACE_CUSTOMER_EPOLL,
	.name = "epoll",
	.run = epoll_run,
	.causal = epoll_causal,
	.nr_causal = ARRAY_SIZE(epoll_causal),
};
