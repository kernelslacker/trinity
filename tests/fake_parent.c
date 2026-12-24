/*
 * Parent environment for the PARENT_SRCS tests: storage for the parent
 * globals main/loop.c, main/reap.c, main/reap-zombie.c, main/spawn.c and
 * tables/table-meta.c read, and stand-ins for the parent calls their
 * reachable code makes.  Calls that act on one slot land in
 * fake_slot_log[], kill_pid() and output() keep what they were given,
 * and the rest do nothing.
 */

#include <errno.h>
#include <signal.h>
#include <stdalign.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "child.h"
#include "cmp_hints.h"
#include "debug.h"		/* BUG */
#include "fd-event.h"
#include "health/signals-internal.h"
#include "kmsg-monitor.h"
#include "main-internal.h"
#include "main/reap-internal.h"
#include "params.h"
#include "pids.h"
#include "post-mortem.h"
#include "pre_crash_ring.h"
#include "random.h"
#include "self_cgroup.h"
#include "shm.h"
#include "signals.h"		/* open_buglog_and_drain_stderr */
#include "stats_ring.h"
#include "sysv-msg.h"
#include "sysv-sem.h"
#include "sysv-shm.h"
#include "tables.h"
#include "taint.h"
#include "trinity.h"
#include "utils.h"		/* kill_pid */

#include "fake_parent.h"

/* Owned by trinity-warmstart.c, dispatch/pids.c and utils/shm.c in
 * production. */
unsigned int max_children;
pid_t *pids;
struct childdata **children;
struct fd_event_ring **expected_fd_event_rings;
struct stats_ring **expected_stats_rings;

/* Owned by main/trinity-warmstart.c and utils/self_cgroup_events.c in
 * production. */
struct rlimit max_files_rlimit;
unsigned int fork_throttle_us;

/* Owned by tables/tables-uniarch.c in production; tables-biarch.c, which
 * this binary links, owns the 32- and 64-bit tables.  Empty, so
 * get_syscall_entry() finds no entry. */
const struct syscalltable *syscalls;
unsigned int max_nr_syscalls;

struct fake_slot_log fake_slot_log[FAKE_NR_CHILDREN];
unsigned int fake_fork_fail[FAKE_NR_CHILDREN];
int fake_num_fds_errno;
pid_t fake_killed_pid;
pid_t fake_kill_probe_pid;
int fake_kill_probe_errno;
bool fake_kill_probe_once;
unsigned int fake_kill_probes;
unsigned int fake_group_kills;
bool fake_allow_group_kills;
unsigned int fake_sleeps;
void (*fake_sleep_hook)(void);
char fake_output_log[8192];
unsigned int fake_stray_ring_init;

/* The slot spawn_child() last prepared, which the fork it makes next is for. */
static int spawning_slot;
static bool fake_clock_running;
static uint64_t fake_clock_now_ns;
static uint64_t fake_clock_started_ns;
static pid_t pid_slots[FAKE_NR_CHILDREN];
static int pidstat_slots[FAKE_NR_CHILDREN];
static time_t spawn_time_slots[FAKE_NR_CHILDREN];
static pid_t zombie_pid_slots[FAKE_NR_CHILDREN];
static time_t zombie_since_slots[FAKE_NR_CHILDREN];
static bool quarantine_slots[FAKE_NR_CHILDREN];
static struct childdata childdata[FAKE_NR_CHILDREN];
static struct childdata *child_ptrs[FAKE_NR_CHILDREN];
static struct fd_event_ring rings[FAKE_NR_CHILDREN];
static struct stats_ring stats_rings[FAKE_NR_CHILDREN];
static struct fd_event_ring *canary_fd_slots[FAKE_NR_CHILDREN];
static struct stats_ring *canary_stats_slots[FAKE_NR_CHILDREN];

struct childdata *fake_childdata_calloc(void)
{
	struct childdata *child = aligned_alloc(alignof(struct childdata),
						sizeof(*child));

	if (child != NULL)
		memset(child, 0, sizeof(*child));
	return child;
}

void fake_parent_reset(void)
{
	unsigned int i;

	max_children = FAKE_NR_CHILDREN;
	pids = pid_slots;
	children = child_ptrs;
	pidstatfiles = pidstat_slots;
	spawn_times = spawn_time_slots;
	zombie_pids = zombie_pid_slots;
	zombie_since = zombie_since_slots;
	zombie_quarantined = quarantine_slots;
	expected_fd_event_rings = canary_fd_slots;
	expected_stats_rings = canary_stats_slots;

	for_each_child(i) {
		children[i] = &childdata[i];
		children[i]->num = i;
		children[i]->fd_event_ring = &rings[i];
		children[i]->stats_ring = &stats_rings[i];
		expected_fd_event_rings[i] = &rings[i];
		expected_stats_rings[i] = &stats_rings[i];
		pids[i] = EMPTY_PIDSLOT;
		pidstatfiles[i] = -1;
		zombie_pids[i] = EMPTY_PIDSLOT;
		zombie_since[i] = 0;
		zombie_quarantined[i] = false;
	}
	live_child_slots = max_children;
	memset(&shm->stats.zombie_reaper, 0, sizeof(shm->stats.zombie_reaper));
	__atomic_store_n(&shm->exit_reason, STILL_RUNNING, __ATOMIC_RELAXED);
	__atomic_store_n(&shm->spawn_no_more, false, __ATOMIC_RELAXED);
	__atomic_store_n(&shm->ready, false, __ATOMIC_RELAXED);
	shm->running_childs = 0;

	/* The fleet's parent is this task. */
	cached_pid = getpid();
	spawn_stall_deadline = 0;
	fork_throttle_us = 0;
	fork_pressure_drain = false;
	max_files_rlimit.rlim_cur = RLIM_INFINITY;
	memset(fake_fork_fail, 0, sizeof(fake_fork_fail));
	fake_num_fds_errno = 0;

	memset(fake_slot_log, 0, sizeof(fake_slot_log));
	fake_killed_pid = 0;
	fake_kill_probe_pid = 0;
	fake_kill_probe_errno = 0;
	fake_kill_probes = 0;
	fake_group_kills = 0;
	fake_allow_group_kills = false;
	fake_output_log[0] = '\0';
	fake_stray_ring_init = 0;
	fake_clock_running = false;
	fake_sleeps = 0;
	fake_sleep_hook = NULL;
	fake_clock_read_hook = NULL;
}

pid_t fake_hold_task(int stopsig)
{
	pid_t parent = getpid();
	pid_t pid = fork();

	if (pid < 0)
		BUG("fake parent: fork failed");
	if (pid == 0) {
		prctl(PR_SET_PDEATHSIG, SIGKILL);
		if (getppid() == parent) {
			if (stopsig != 0) {
				sigset_t set;

				/* A process group of its own in the test's
				 * session is not orphaned, so the kernel
				 * honours a job-control stop as well.  The
				 * harness may block or ignore the signal. */
				setpgid(0, 0);
				sigemptyset(&set);
				sigaddset(&set, stopsig);
				sigprocmask(SIG_UNBLOCK, &set, NULL);
				signal(stopsig, SIG_DFL);
				raise(stopsig);
			}
			for (;;)
				pause();
		}
		_exit(0);
	}
	return pid;
}

void clean_childdata(struct childdata *child)
{
	fake_slot_log[child->num].cleaned++;
}

void fd_event_ring_init(struct fd_event_ring *ring)
{
	if ((uintptr_t)ring < (uintptr_t)rings ||
	    (uintptr_t)ring >= (uintptr_t)&rings[FAKE_NR_CHILDREN]) {
		fake_stray_ring_init++;
		return;
	}
	fake_slot_log[ring - rings].ring_reset++;
}

void __wrap_stats_ring_init(struct stats_ring *ring);
void __wrap_stats_ring_init(struct stats_ring *ring)
{
	if ((uintptr_t)ring < (uintptr_t)stats_rings ||
	    (uintptr_t)ring >= (uintptr_t)&stats_rings[FAKE_NR_CHILDREN]) {
		fake_stray_ring_init++;
		return;
	}
	fake_slot_log[ring - stats_rings].stats_ring_reset++;
}

/* Wrapped at link time: the real classify_child_buglog() of
 * health/fault-beacon.c is __real_classify_child_buglog(), for
 * fault_beacon_test.c.  The reaper's calls land here and only get logged. */
void __wrap_classify_child_buglog(struct childdata *child, pid_t pid);
void __wrap_classify_child_buglog(struct childdata *child, pid_t pid)
{
	fake_slot_log[child->num].classified_pid = pid;
}

void reap_child_sysv_shm(struct childdata *child)
{
	fake_slot_log[child->num].sysv_drained++;
}

void reap_child_sysv_msg(struct childdata *child)
{
	fake_slot_log[child->num].sysv_drained++;
}

void reap_child_sysv_sem(struct childdata *child)
{
	fake_slot_log[child->num].sysv_drained++;
}

/* Wrapped at link time: the real replace_child() in main/spawn.c is
 * __real_replace_child(), for the spawn tests.  The reaper's refills
 * land here and only get logged. */
void __wrap_replace_child(int childno);
void __wrap_replace_child(int childno)
{
	fake_slot_log[childno].replaced++;
}

int find_childno(pid_t pid)
{
	unsigned int i;

	for_each_child(i) {
		if (pids[i] == pid)
			return i;
	}
	return CHILD_NOT_FOUND;
}

int pid_is_valid(pid_t pid)
{
	return pid > 0;
}

bool pidmap_empty(void)
{
	unsigned int i;

	for_each_child(i) {
		if (pids[i] != EMPTY_PIDSLOT)
			return false;
	}
	return true;
}

/* Alive as far as kill(pid, 0) goes.  A zombie reads alive here, which
 * none of the tasks the tests hold is. */
bool pid_alive(pid_t pid)
{
	return kill(pid, 0) == 0;
}

bool is_tainted(void)
{
	return false;
}

void __wrap_tainted_postmortem(void);
void __wrap_tainted_postmortem(void)
{
}

void __wrap_kill_pid(pid_t pid);
void __wrap_kill_pid(pid_t pid)
{
	fake_killed_pid = pid;
}

int __real_kill(pid_t pid, int sig);
int __wrap_kill(pid_t pid, int sig);
int __wrap_kill(pid_t pid, int sig)
{
	/* A signal for a process group, or for every process the caller
	 * may signal, would reach whatever else runs on the host.  The
	 * grandchild suite's seam lets a named group through, never
	 * this group or every process. */
	if (pid <= 0 && sig != 0) {
		fake_group_kills++;
		if (!fake_allow_group_kills || pid >= -1)
			return 0;
	}
	if (sig == 0) {
		fake_kill_probes++;
		if (fake_kill_probe_errno != 0 && pid == fake_kill_probe_pid) {
			errno = fake_kill_probe_errno;
			if (fake_kill_probe_once)
				fake_kill_probe_errno = 0;
			return -1;
		}
	}
	return __real_kill(pid, sig);
}

void canary_queue_on_crash(int childno, int signo)
{
	fake_slot_log[childno].canary_crashes++;
	fake_slot_log[childno].canary_signo = signo;
}

/* Wrapped at link time: the real record_reap() in main/reap-fastdie.c is
 * __real_record_reap(), for the fast-die tests.  The reaper's reaps land
 * here and only get logged. */
void __wrap_record_reap(int childno, int childstatus);
void __wrap_record_reap(int childno, int childstatus)
{
	fake_slot_log[childno].reaps++;
	fake_slot_log[childno].reap_status = childstatus;
}

void __wrap_dump_child_fault_beacon(struct childdata *child,
				    unsigned int childno);
void __wrap_dump_child_fault_beacon(struct childdata *child,
				    unsigned int childno)
{
	(void)child;
	(void)childno;
}

/* What spawn_child() reaches.  It tells the canary queue which slot is
 * about to be forked, so that is where the fork that follows learns it. */
void canary_queue_on_child_respawn(int childno)
{
	spawning_slot = childno;
	fake_slot_log[childno].spawns++;
}

void assign_dedicated_alt_op(struct childdata *child, int childno)
{
	(void)child; (void)childno;
}

/* The fork is faked, so the child side of it never runs. */
void child_process(struct childdata *child, int childno)
{
	(void)child; (void)childno;
	BUG("fake fork: spawn_child() ran a child in the parent");
}

pid_t self_cgroup_fork_into_workload(void)
{
	unsigned int *fail = &fake_fork_fail[spawning_slot];

	fake_slot_log[spawning_slot].forks++;
	if (*fail != 0) {
		if (*fail != FAKE_FORK_FAIL_ALWAYS)
			(*fail)--;
		errno = EAGAIN;
		return -1;
	}
	return FAKE_FORK_PID(spawning_slot);
}

/* Only the pid-map-full exit reaches this. */
void dump_childnos(void)
{
}

int __real_get_num_fds(void);
int __wrap_get_num_fds(void);
int __wrap_get_num_fds(void)
{
	if (fake_num_fds_errno != 0) {
		errno = fake_num_fds_errno;
		return -1;
	}
	return __real_get_num_fds();
}

/* What final_state_save() reaches, from the fork-failure bail path that
 * the backoff budget keeps out of a test's reach.  The persisted state
 * has no home here, so these only satisfy the link. */
const char *cmp_hints_default_path(void)
{
	return NULL;
}

bool cmp_hints_save_file(const char *path)
{
	(void)path;
	return false;
}

/* What the fault handlers in health/ reach.  There is no childdata, no
 * tracked region and no bug log in a test, so a crash report is the
 * text on stderr and nothing more. */
unsigned long trinity_load_base;

const char *alt_op_name(enum child_op_type op)
{
	(void)op;
	return NULL;
}

/* The real one, of health/signals-precrash.c, is the call of
 * buglog_open_test.c alone: a fault in any other test finds no bug log
 * to make. */
int __wrap_open_buglog_and_drain_stderr(int sig);
int __wrap_open_buglog_and_drain_stderr(int sig)
{
	(void)sig;
	return 0;
}

void __wrap_dump_pid_stack(int pid);
void __wrap_dump_pid_stack(int pid)
{
	(void)pid;
}

void __wrap_dump_pid_syscall(int pid);
void __wrap_dump_pid_syscall(int pid)
{
	(void)pid;
}

void __wrap_beacon_loss_count_skipped_timed_out(void);
void __wrap_beacon_loss_count_skipped_timed_out(void)
{
}

void reseed(void)
{
}

void debugf(const char *fmt, ...)
{
	(void)fmt;
}

static void log_output(const char *fmt, va_list args)
{
	size_t used = strlen(fake_output_log);

	vsnprintf(fake_output_log + used, sizeof(fake_output_log) - used,
		  fmt, args);
}

/* The listing of --print-disabled-syscalls, and print_syscall_name()'s
 * complaint about a number past its table: in the log with output()'s. */
void outputstd(const char *fmt, ...)
{
	va_list args;

	va_start(args, fmt);
	log_output(fmt, args);
	va_end(args);
}

void output(int level, const char *fmt, ...)
{
	va_list args;

	(void)level;
	va_start(args, fmt);
	log_output(fmt, args);
	va_end(args);
}

void fake_stdout_capture(void (*emit)(void), char *buf, size_t size)
{
	struct stat st;
	ssize_t n;
	int saved, fd;

	fd = memfd_create("fake-stdout", 0);
	if (fd < 0)
		BUG("stdout capture: memfd_create failed");
	fflush(stdout);
	saved = dup(STDOUT_FILENO);
	if (saved < 0 || dup2(fd, STDOUT_FILENO) < 0)
		BUG("stdout capture: cannot redirect stdout");
	emit();
	fflush(stdout);
	dup2(saved, STDOUT_FILENO);
	close(saved);

	if (fstat(fd, &st) != 0 || (size_t)st.st_size >= size)
		BUG("stdout capture: the capture does not fit");
	n = pread(fd, buf, (size_t)st.st_size, 0);
	if (n != st.st_size)
		BUG("stdout capture: cannot read back the capture");
	buf[n] = '\0';
	close(fd);
}

int __real_clock_gettime(clockid_t clk, struct timespec *ts);
int __wrap_clock_gettime(clockid_t clk, struct timespec *ts);
unsigned int __real_sleep(unsigned int seconds);
unsigned int __wrap_sleep(unsigned int seconds);
int __real_usleep(useconds_t usec);
int __wrap_usleep(useconds_t usec);

void fake_clock_start(void)
{
	/* Well clear of 0, which the code under test uses for "unset". */
	fake_clock_now_ns = 1000 * 1000000000ULL;
	fake_clock_started_ns = fake_clock_now_ns;
	fake_sleeps = 0;
	fake_clock_running = true;
}

uint64_t fake_clock_elapsed_ns(void)
{
	return fake_clock_now_ns - fake_clock_started_ns;
}

bool (*fake_clock_read_hook)(clockid_t clk, struct timespec *ts);

int __wrap_clock_gettime(clockid_t clk, struct timespec *ts)
{
	if (fake_clock_read_hook != NULL && fake_clock_read_hook(clk, ts))
		return 0;
	if (!fake_clock_running || clk != CLOCK_MONOTONIC)
		return __real_clock_gettime(clk, ts);

	ts->tv_sec = fake_clock_now_ns / 1000000000ULL;
	ts->tv_nsec = fake_clock_now_ns % 1000000000ULL;
	return 0;
}

static void fake_sleep_ns(uint64_t ns)
{
	fake_clock_now_ns += ns;
	fake_sleeps++;
	if (fake_clock_elapsed_ns() > FAKE_CLOCK_LIMIT_S * 1000000000ULL)
		BUG("fake clock: slept past the limit, the code under test is spinning");
	if (fake_sleep_hook != NULL)
		fake_sleep_hook();
}

unsigned int __wrap_sleep(unsigned int seconds)
{
	if (!fake_clock_running)
		return __real_sleep(seconds);

	fake_sleep_ns(seconds * 1000000000ULL);
	return 0;
}

int __wrap_usleep(useconds_t usec)
{
	if (!fake_clock_running)
		return __real_usleep(usec);

	fake_sleep_ns(usec * 1000ULL);
	return 0;
}
