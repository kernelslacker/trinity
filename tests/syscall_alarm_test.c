/*
 * Self-check for __do_syscall()'s in-child alarm path (dispatch/syscall-exec.c):
 * a call the 1 s alarm interrupts drops its fd from this child's own view,
 * its fd_hash snapshot and its live-fd ring, without closing it or sending
 * the parent an fd event, so the pooled object stays for every other child.
 */

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "child.h"
#include "debug.h"		/* BUG */
#include "fd-event.h"		/* fd_event_enqueue */
#include "objects.h"		/* fd_hash_remove_local */
#include "syscall.h"

/* What the alarm path reaches that the test binary does not link, kept
 * to say what it did. */
static unsigned int fd_events;
static int hash_dropped = -1;
static int ring_dropped = -1;
static struct child_fd_ring *ring_dropped_from;

bool fd_event_enqueue(struct fd_event_ring *ring, enum fd_event_type type,
		      int fd1)
{
	(void)ring; (void)type; (void)fd1;
	fd_events++;
	return true;
}

void fd_hash_remove_local(int fd)
{
	hash_dropped = fd;
}

void child_fd_ring_remove(struct child_fd_ring *ring, int fd)
{
	ring_dropped_from = ring;
	ring_dropped = fd;
}

/* A read() of an empty pipe blocks until the alarm interrupts it. */
static void alarm_drops_fd_in_child_only(void)
{
	struct syscallentry entry = {
		.name = "probe", .num_args = 3, .flags = NEED_ALARM,
		.argtype = { [0] = ARG_FD }, .fd_arg_mask = 0x01,
	};
	static struct fd_event_ring ring;
	struct sigaction alrm, xcpu;
	struct syscallrecord *rec;
	struct childdata *child;
	int fds[2];
	char c;

	child = mmap(NULL, sizeof(*child), PROT_READ | PROT_WRITE,
		     MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (child == MAP_FAILED || pipe(fds) != 0)
		BUG("syscall alarm: setup failed");
	child->fail_nth_fd = -1;
	child->op_type = CHILD_OP_SYSCALL;
	child->fd_event_ring = &ring;
	rec = &child->syscall;
	rec->nr = __NR_read;
	rec->a1 = (unsigned long) fds[0];
	rec->a2 = (unsigned long) &c;
	rec->a3 = 1;

	/* The dispatcher installs its own handlers for the alarm. */
	sigaction(SIGALRM, NULL, &alrm);
	sigaction(SIGXCPU, NULL, &xcpu);
	do_syscall(rec, &entry, &child->kcov, child);
	sigaction(SIGALRM, &alrm, NULL);
	sigaction(SIGXCPU, &xcpu, NULL);

	if (rec->retval != (unsigned long) -1L || rec->errno_post != EINTR)
		BUG("syscall alarm: the alarm did not interrupt the read");
	if (fd_events != 0)
		BUG("syscall alarm: an alarm-interrupted call sent the parent an fd event");
	if (hash_dropped != fds[0] || ring_dropped != fds[0] ||
	    ring_dropped_from != &child->live_fds)
		BUG("syscall alarm: the fd the alarm caught stayed in the child's view");
	if (fcntl(fds[0], F_GETFD) == -1)
		BUG("syscall alarm: the child closed the fd the alarm caught");

	close(fds[0]);
	close(fds[1]);
	munmap(child, sizeof(*child));
}

void syscall_alarm_self_check(void);
void syscall_alarm_self_check(void)
{
	alarm_drops_fd_in_child_only();
}
