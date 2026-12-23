/*
 * Ptrace of a task holding state (kernel/ptrace.c): a tracee with
 * threads, a memfd, a userfaultfd, a seccomp filter and a robust
 * futex, seized while helpers inspect or kill it mid-stop, then
 * continued, syscall-stepped, detached or execed from a memfd.
 * Its own descendant only; the AVOID ptrace syscall stays avoided.
 */

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#include "arch.h"
#include "race-internal.h"
#include "utils-macros.h"

#include "kernel/audit.h"
#include "kernel/futex.h"
#include "kernel/memfd.h"
#include "kernel/ptrace.h"
#include "kernel/seccomp.h"
#include "kernel/userfaultfd.h"

#ifdef USE_SECCOMP
#include <linux/filter.h>
#endif

#define TRACEE_HELD_SECCOMP	(1U << 0)
#define TRACEE_HELD_UFFD	(1U << 1)

struct tracee_info {
	int memfd;
	uintptr_t page;
	pid_t helper_tid;	/* 0: its thread would not spawn */
	uint32_t held;
	int spawn_errno;
};

/* Leader, seized helper, traced clone, and room for a task a
 * waitid names before its clone event is collected. */
#define LIFE_MAX_TASKS	8

struct tracee_task {
	pid_t pid;
	bool stopped;		/* a stop collected and not yet resumed */
	bool exited;
	bool detached;
};

struct lifecycle_state {
	int elf_fd;
	bool exec_ok;		/* prologue exec event and exit 42 */
	bool unreapable;	/* no further tracee this run */
	pid_t tracee;
	int command_fd;
	int pidfd;
	struct tracee_info info;
	struct tracee_task tasks[LIFE_MAX_TASKS];
	unsigned int nr_tasks;
	bool leader_exited;
	int leader_code;	/* CLD_* */
	int leader_status;	/* exit code, or signal */
	bool no_children;	/* waitid ECHILD: the reap proof */
	bool saw_clone;
	bool saw_seccomp;
	bool saw_exec;
	unsigned int syscall_stops;
	int32_t stopped_round;
	uint32_t helpers_done;
	uint32_t kill_sent;
};

/*
 * A minimal static ELF that exit_group()s with 42.  The headers are
 * written in native order and stamped ELFDATA2LSB, so little-endian
 * x86-64 and aarch64 alone; anything else gets no ELF and the exec
 * arm is skipped, never a broken one.  One R+X load segment.
 */
static int build_elf(struct race_ctx *ctx)
{
#if (defined(__x86_64__) || defined(__aarch64__)) && \
	__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
	static const unsigned char x86_code[] = {
		0xb8, 0xe7, 0x00, 0x00, 0x00,	/* mov eax, 231 */
		0xbf, 0x2a, 0x00, 0x00, 0x00,	/* mov edi, 42 */
		0x0f, 0x05,			/* syscall */
	};
	static const unsigned char arm_code[] = {
		0xc8, 0x0b, 0x80, 0xd2,		/* mov x8, 94 */
		0x40, 0x05, 0x80, 0xd2,		/* mov x0, 42 */
		0x01, 0x00, 0x00, 0xd4,		/* svc 0 */
	};
	const unsigned char *code = x86_code;
	size_t code_len = sizeof(x86_code);
	unsigned char buf[sizeof(Elf64_Ehdr) + sizeof(Elf64_Phdr) + 16];
	Elf64_Ehdr *ehdr = (Elf64_Ehdr *)buf;
	Elf64_Phdr *phdr = (Elf64_Phdr *)(buf + sizeof(*ehdr));
	size_t len;
	int fd;

#ifdef __aarch64__
	code = arm_code;
	code_len = sizeof(arm_code);
#else
	(void)arm_code;
#endif
	memset(buf, 0, sizeof(buf));
	len = sizeof(*ehdr) + sizeof(*phdr) + code_len;
	memcpy(buf + sizeof(*ehdr) + sizeof(*phdr), code, code_len);
	memcpy(ehdr->e_ident, ELFMAG, SELFMAG);
	ehdr->e_ident[EI_CLASS] = ELFCLASS64;
	ehdr->e_ident[EI_DATA] = ELFDATA2LSB;
	ehdr->e_ident[EI_VERSION] = EV_CURRENT;
	ehdr->e_type = ET_EXEC;
#ifdef __aarch64__
	ehdr->e_machine = EM_AARCH64;
#else
	ehdr->e_machine = EM_X86_64;
#endif
	ehdr->e_version = EV_CURRENT;
	ehdr->e_entry = 0x400000 + sizeof(*ehdr) + sizeof(*phdr);
	ehdr->e_phoff = sizeof(*ehdr);
	ehdr->e_ehsize = sizeof(*ehdr);
	ehdr->e_phentsize = sizeof(*phdr);
	ehdr->e_phnum = 1;
	phdr->p_type = PT_LOAD;
	phdr->p_flags = PF_R | PF_X;
	phdr->p_offset = 0;
	phdr->p_vaddr = 0x400000;
	phdr->p_paddr = 0x400000;
	phdr->p_filesz = len;
	phdr->p_memsz = len;
	phdr->p_align = ctx->page_size;

	fd = memfd_create("trinity-race-elf", MFD_CLOEXEC | MFD_EXEC);
	if (fd < 0)
		fd = memfd_create("trinity-race-elf", MFD_CLOEXEC);
	if (fd < 0)
		return -1;
	if (write(fd, buf, len) != (ssize_t)len || fchmod(fd, 0700) != 0) {
		close(fd);
		return -1;
	}
	return fd;
#else
	(void)ctx;
	return -1;
#endif
}

static pid_t tracee_helper_tid;

static void tracee_thread(struct race_thread *t)
{
	(void)t;
	__atomic_store_n(&tracee_helper_tid, gettid(), __ATOMIC_RELEASE);
	for (;;) {
		(void)syscall(__NR_getpid);
		race_sleep_ms(2);
	}
}

#ifdef USE_SECCOMP
/* RET_TRACE on uname alone, so a traced tracee stops for its tracer
 * and an untraced one just takes ENOSYS. */
static bool tracee_seccomp(void)
{
	struct sock_filter filter[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			 offsetof(struct seccomp_data, arch)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, NATIVE_AUDIT_ARCH, 0, 2),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			 offsetof(struct seccomp_data, nr)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_uname, 1, 0),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRACE),
	};
	struct sock_fprog prog = {
		.len = ARRAY_SIZE(filter),
		.filter = filter,
	};

	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
		return false;
	return syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) == 0;
}
#endif

/* Held userfaultfd state, registered on the populated page and
 * never read: the state under ptrace is the point. */
static bool tracee_uffd(unsigned char *page, unsigned int len)
{
#ifdef __NR_userfaultfd
	struct uffdio_register reg;
	struct uffdio_api api;
	int uffd = (int)syscall(__NR_userfaultfd, O_CLOEXEC | O_NONBLOCK |
				UFFD_USER_MODE_ONLY);

	if (uffd < 0)
		return false;
	memset(&api, 0, sizeof(api));
	api.api = UFFD_API;
	if (ioctl(uffd, UFFDIO_API, &api) != 0)
		return false;
	memset(&reg, 0, sizeof(reg));
	reg.range.start = (uint64_t)(uintptr_t)page;
	reg.range.len = len;
	reg.mode = UFFDIO_REGISTER_MODE_MISSING;
	return ioctl(uffd, UFFDIO_REGISTER, &reg) == 0;
#else
	(void)page;
	(void)len;
	return false;
#endif
}

/*
 * The tracee: containment of its own, state, then commands.  Plain
 * void, never noreturn, and every exit is the harness macro, so no
 * __asan_handle_no_return stands in front of the raw exit.
 *
 * PDEATHSIG is rechecked against the pid the tracer had before the
 * fork.  Fork does not change namespace, so that parent is in this
 * task's pid namespace and visible in it, pid 1 included; 0 or a
 * reaper means it died between fork and prctl and no death signal
 * is coming.  The report page is unmapped and a private dummy put
 * in its place, since race_spawn() counts threads through it: a
 * leaked or scribbled tracee holds no writer to the real page.
 */
static void tracee_body(struct race_ctx *ctx, struct lifecycle_state *st,
			int command_fd, int info_fd, pid_t expected_parent)
{
	static struct grandchild_report dummy_report;
	static struct {
		struct robust_list_head head;
		struct robust_list list;
		uint32_t word;
	} robust;
	struct tracee_info info;
	struct race_thread thread;
	struct rlimit core;
	unsigned char *page;
	bool spawned = false;
	size_t sent = 0;

	(void)munmap(ctx->report, ctx->page_size);
	ctx->report = &dummy_report;
	if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 ||
	    getppid() != expected_parent)
		RACE_PROCESS_EXIT(2);
	/* Dumpable is what __ptrace_may_access() asks, so this one
	 * task takes it back, briefly and same-uid: for its life a
	 * same-uid task could ptrace it, and a fatal fault could
	 * core.  RLIMIT_CORE 1 is the special value coredump_pipe()
	 * refuses and is under a file core's minimum, though a
	 * socket core pattern ignores the limit; where a hard 0
	 * makes 1 unreachable the tracee refuses outright rather
	 * than run dumpable behind a pipe core.  Nothing here
	 * faults on purpose: the arms kill, exit or exec. */
	if (getrlimit(RLIMIT_CORE, &core) != 0)
		RACE_PROCESS_EXIT(2);
	if (core.rlim_cur != 1) {
		core.rlim_cur = 1;
		if (setrlimit(RLIMIT_CORE, &core) != 0)
			RACE_PROCESS_EXIT(2);
	}
	if (prctl(PR_SET_DUMPABLE, 1) != 0)
		RACE_PROCESS_EXIT(2);

	memset(&info, 0, sizeof(info));
	info.memfd = race_memfd("trinity-race-tracee", ctx->page_size);
	page = mmap(NULL, ctx->page_size, PROT_READ | PROT_WRITE,
		    MAP_ANON | MAP_PRIVATE, -1, 0);
	if (page == MAP_FAILED)
		RACE_PROCESS_EXIT(2);
	memset(page, 0x5a, ctx->page_size);
	info.page = (uintptr_t)page;
	if (tracee_uffd(page, ctx->page_size))
		info.held |= TRACEE_HELD_UFFD;
#ifdef USE_SECCOMP
	if (tracee_seccomp())
		info.held |= TRACEE_HELD_SECCOMP;
#endif
	robust.head.list.next = &robust.list;
	robust.head.futex_offset =
		(long)offsetof(typeof(robust), word) -
		(long)offsetof(typeof(robust), list);
	robust.list.next = &robust.head.list;
	robust.word = (uint32_t)gettid();
	(void)syscall(__NR_set_robust_list, &robust.head,
		      sizeof(robust.head));
	info.spawn_errno = race_spawn(ctx, &thread, tracee_thread, NULL, 300);
	if (info.spawn_errno == 0) {
		/* The tracer's start timeout is the bound; past it
		 * this task is killed, not left waiting. */
		while (__atomic_load_n(&tracee_helper_tid,
				       __ATOMIC_ACQUIRE) == 0 &&
		       !race_past_hard_deadline(ctx))
			race_sleep_ms(1);
		info.helper_tid = __atomic_load_n(&tracee_helper_tid,
						  __ATOMIC_ACQUIRE);
	}
	while (sent < sizeof(info)) {
		ssize_t n = write(info_fd, (char *)&info + sent,
				  sizeof(info) - sent);

		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			RACE_PROCESS_EXIT(2);
		sent += (size_t)n;
	}
	close(info_fd);

	for (;;) {
		struct pollfd pfd = { .fd = command_fd, .events = POLLIN };
		struct utsname name;
		char command;
		ssize_t n;
		int ret;

		/* A real return, not an endless loop the compiler
		 * can prove noreturn and put __asan_handle_no_return
		 * in front of: past the hard deadline no tracer is
		 * coming, and the caller exits this task raw. */
		if (race_past_hard_deadline(ctx))
			return;
		(void)syscall(__NR_uname, &name);
		ret = poll(&pfd, 1, 2);
		if (ret < 0 && errno == EINTR)
			continue;
		if (ret < 0)
			RACE_PROCESS_EXIT(2);
		if (ret == 0)
			continue;
		/* EOF, hangup or a poll error is the tracer gone or
		 * done with us.  Continuing would spin in uname at
		 * full CPU as an orphan nobody can reap. */
		if (pfd.revents & (POLLERR | POLLNVAL))
			RACE_PROCESS_EXIT(2);
		if (!(pfd.revents & POLLIN))
			RACE_PROCESS_EXIT(0);	/* POLLHUP alone */
		n = read(command_fd, &command, 1);
		if (n < 0 && errno == EINTR)
			continue;
		if (n != 1)
			RACE_PROCESS_EXIT(0);
		if (command == 'x') {
			RACE_PROCESS_EXIT(0);
		} else if (command == 't' && !spawned) {
			static struct race_thread extra;

			spawned = true;
			(void)race_spawn(ctx, &extra, tracee_thread, NULL,
					 301);
		} else if (command == 'e' && st->elf_fd >= 0) {
			const char *const argv[] = { "race-elf", NULL };
			const char *const envp[] = { NULL };

			(void)syscall(__NR_execveat, st->elf_fd, "", argv,
				      envp, AT_EMPTY_PATH);
			RACE_PROCESS_EXIT(3);	/* exec refused */
		}
	}
}

#define LIFE_WANT_STOPPED	(1U << 0)	/* every known task held */
#define LIFE_WANT_CLONE		(1U << 1)
#define LIFE_WANT_SECCOMP	(1U << 2)
#define LIFE_WANT_SYSCALL	(1U << 3)
#define LIFE_WANT_EXIT		(1U << 4)	/* ECHILD, nothing less */

/*
 * A prologue pump's ceiling: none short of the hard deadline, which
 * life_pump() clips every ceiling to.  The event is certain and only its
 * time is not, so a fixed few tens of milliseconds that a loaded host
 * overruns would fail a prologue its budget had not ended, which is a bad
 * exit where running out of budget is a setup failure.
 */
#define LIFE_UNTIL_DEADLINE	UINT_MAX

static int life_task(struct lifecycle_state *st, pid_t pid)
{
	unsigned int i;

	for (i = 0; i < st->nr_tasks; i++) {
		if (st->tasks[i].pid == pid)
			return (int)i;
	}
	if (pid <= 0 || st->nr_tasks >= LIFE_MAX_TASKS)
		return -1;
	memset(&st->tasks[st->nr_tasks], 0, sizeof(st->tasks[0]));
	st->tasks[st->nr_tasks].pid = pid;
	return (int)st->nr_tasks++;
}

static bool life_done(struct lifecycle_state *st, unsigned int want,
		      unsigned int syscall_target)
{
	unsigned int i;

	if (want & LIFE_WANT_EXIT)
		return st->no_children;
	if (st->no_children)
		return true;	/* nothing further can ever arrive */
	if ((want & LIFE_WANT_CLONE) && !st->saw_clone)
		return false;
	if ((want & LIFE_WANT_SECCOMP) && !st->saw_seccomp)
		return false;
	if ((want & LIFE_WANT_SYSCALL) &&
	    st->syscall_stops < syscall_target)
		return false;
	if (want & LIFE_WANT_STOPPED) {
		for (i = 0; i < st->nr_tasks; i++) {
			if (!st->tasks[i].exited && !st->tasks[i].detached &&
			    !st->tasks[i].stopped)
				return false;
		}
	}
	return true;
}

/*
 * One waitid event into the state.  Event stops carry SIGTRAP with
 * the event in the high byte, a TRACESYSGOOD syscall stop is
 * SIGTRAP|0x80, and the seized INTERRUPT trap is EVENT_STOP, so
 * clone, exec, seccomp and syscall are told apart rather than
 * lumped as stops.  An unknown pid is a traced clone whose event
 * has not been collected yet, and joins the known tasks here.
 */
static int life_record(struct race_ctx *ctx, struct lifecycle_state *st,
		       siginfo_t *info)
{
	int idx = life_task(st, info->si_pid);
	int event;

	if (idx < 0)
		return idx;
	if (info->si_code == CLD_EXITED || info->si_code == CLD_KILLED ||
	    info->si_code == CLD_DUMPED) {
		st->tasks[idx].exited = true;
		st->tasks[idx].stopped = false;
		if (info->si_pid == st->tracee) {
			st->leader_exited = true;
			st->leader_code = info->si_code;
			st->leader_status = info->si_status;
		}
		return idx;
	}
	st->tasks[idx].stopped = true;
	race_count(ctx, RC_LIFE_STOPS, 1);
	event = (info->si_status >> 8) & 0xff;
	if (info->si_status == (SIGTRAP | 0x80)) {
		st->syscall_stops++;
	} else if (event == PTRACE_EVENT_CLONE) {
		unsigned long msg = 0;

		st->saw_clone = true;
		race_count(ctx, RC_LIFE_CLONES, 1);
		race_direct_calls(ctx, 1);
		if (syscall(__NR_ptrace, PTRACE_GETEVENTMSG, info->si_pid,
			    NULL, &msg) == 0)
			(void)life_task(st, (pid_t)msg);
	} else if (event == PTRACE_EVENT_EXEC) {
		st->saw_exec = true;
		race_count(ctx, RC_LIFE_EXECS, 1);
	} else if (event == PTRACE_EVENT_SECCOMP) {
		st->saw_seccomp = true;
	}
	return idx;
}

static void life_resume(struct race_ctx *ctx, struct lifecycle_state *st,
			int idx, long request)
{
	if (idx < 0 || !st->tasks[idx].stopped)
		return;
	race_direct_calls(ctx, 1);
	if (syscall(__NR_ptrace, request, st->tasks[idx].pid, NULL,
		    NULL) == 0)
		st->tasks[idx].stopped = false;
}

/*
 * Collect __WALL events until @want, the ceiling, or the hard
 * deadline, whichever is first; every ceiling in this customer is
 * capped here or at its poll, so no round can spend a second in
 * slices.  A stop that is not the one wanted is resumed with
 * @resume (0 holds everything), the wanted one is held.  EXIT is
 * ECHILD alone: the leader's exit still leaves traced threads as
 * this task's children, and only the kernel saying there are none
 * proves the drain finished.  The drain runs even at a zero
 * ceiling, so zombies already waiting are never called unreapable.
 */
static bool life_pump(struct race_ctx *ctx, struct lifecycle_state *st,
		      unsigned int ceiling_ms, long resume,
		      unsigned int want, unsigned int syscall_target)
{
	unsigned int ms = min(ceiling_ms, race_hard_remaining_ms(ctx));
	uint64_t deadline = mono_ns() + (uint64_t)ms * 1000000ULL;
	unsigned int late = 0;

	while (!life_done(st, want, syscall_target)) {
		siginfo_t info;

		memset(&info, 0, sizeof(info));
		if (waitid(P_ALL, 0, &info,
			   WEXITED | WSTOPPED | WNOHANG | __WALL) != 0) {
			if (errno == ECHILD) {
				st->no_children = true;
				break;
			}
		} else if (info.si_pid != 0) {
			int idx = life_record(ctx, st, &info);

			if (!life_done(st, want, syscall_target) &&
			    resume != 0)
				life_resume(ctx, st, idx, resume);
			/* Events already waiting are drained past
			 * the ceiling, bounded: a leader and its
			 * threads are several zombies, and stopping
			 * at the first would debit a reaped tracee. */
			if (mono_ns() < deadline || ++late <= 64)
				continue;
			break;
		}
		if (mono_ns() >= deadline)
			break;
		race_sleep_ms(1);
	}
	return life_done(st, want, syscall_target);
}

/* SIGKILL the thread group through the pidfd where there is one,
 * else the bare pid, which is safe exactly as long as every caller
 * keeps the tracee unreaped: a zombie holds its pid. */
static bool life_signal(struct race_ctx *ctx, struct lifecycle_state *st)
{
	race_direct_calls(ctx, 1);
#ifdef __NR_pidfd_send_signal
	if (st->pidfd >= 0)
		return syscall(__NR_pidfd_send_signal, st->pidfd, SIGKILL,
			       NULL, 0) == 0;
#endif
	return st->tracee > 0 && kill(st->tracee, SIGKILL) == 0;
}

static void close_tracee(struct lifecycle_state *st)
{
	if (st->command_fd >= 0)
		close(st->command_fd);
	if (st->pidfd >= 0)
		close(st->pidfd);
	st->command_fd = -1;
	st->pidfd = -1;
	st->tracee = -1;
}

/*
 * Kill and reap to ECHILD, or debit the tracee and stop making
 * them.  A D-state tracee survives SIGKILL, a clean grandchild exit
 * and the lease, so another one next round is how wedged tasks
 * accumulate for a run.  The fds close either way, which is also
 * the EOF a tracee that ever wakes will exit on, and the harness
 * group kill is the backstop behind that.
 */
static bool kill_and_reap(struct race_ctx *ctx, struct lifecycle_state *st)
{
	if (st->tracee <= 0 || st->no_children)
		return true;
	(void)life_signal(ctx, st);
	if (life_pump(ctx, st, 50, PTRACE_CONT, LIFE_WANT_EXIT, 0))
		return true;
	/* The teardown grace the hard deadline already excludes: a
	 * round that crossed it must not debit an ordinary tracee
	 * whose SIGKILL simply had no time to land, or eight slow
	 * setups would refuse race runs for the run.  A zero ceiling
	 * drains what is waiting each pass. */
	{
		uint64_t deadline = mono_ns() + 100000000ULL;

		while (mono_ns() < deadline) {
			if (life_pump(ctx, st, 0, PTRACE_CONT,
				      LIFE_WANT_EXIT, 0))
				return true;
			race_sleep_ms(1);
		}
	}
	if (!st->unreapable) {
		st->unreapable = true;
		__atomic_add_fetch(&ctx->report->unreapable_tracees, 1,
				   __ATOMIC_RELAXED);
	}
	return false;
}

/* Interrupt whatever is running, hold the lot, detach every known
 * task.  Already-stopped tasks are not interrupted again: that
 * queues a second trap behind the stop in hand. */
static bool detach_all(struct race_ctx *ctx, struct lifecycle_state *st)
{
	bool ok = true;
	unsigned int i;

	for (i = 0; i < st->nr_tasks; i++) {
		if (!st->tasks[i].exited && !st->tasks[i].detached &&
		    !st->tasks[i].stopped) {
			race_direct_calls(ctx, 1);
			(void)syscall(__NR_ptrace, PTRACE_INTERRUPT,
				      st->tasks[i].pid, NULL, NULL);
		}
	}
	(void)life_pump(ctx, st, 50, 0, LIFE_WANT_STOPPED, 0);
	for (i = 0; i < st->nr_tasks; i++) {
		if (st->tasks[i].exited || st->tasks[i].detached)
			continue;
		if (!st->tasks[i].stopped) {
			ok = false;
			continue;
		}
		race_direct_calls(ctx, 1);
		if (syscall(__NR_ptrace, PTRACE_DETACH, st->tasks[i].pid,
			    NULL, NULL) == 0) {
			st->tasks[i].detached = true;
			st->tasks[i].stopped = false;
		} else {
			ok = false;
		}
	}
	return ok;
}

static void send_command(struct lifecycle_state *st, char command)
{
	if (st->command_fd >= 0) {
		while (write(st->command_fd, &command, 1) < 0 &&
		       errno == EINTR)
			;
	}
}

/* The info pipe exactly, inside the hard deadline: a short read is
 * a pipe, not a tracee, and EOF is a tracee that refused. */
static bool read_tracee_info(struct race_ctx *ctx, int fd,
			     struct tracee_info *info)
{
	unsigned int ms = min(100U, race_hard_remaining_ms(ctx));
	uint64_t deadline = mono_ns() + (uint64_t)ms * 1000000ULL;
	size_t got = 0;

	while (got < sizeof(*info)) {
		struct pollfd pfd = { .fd = fd, .events = POLLIN };
		uint64_t now = mono_ns();
		ssize_t n;
		int ret;

		if (now >= deadline)
			return false;
		ret = poll(&pfd, 1, (int)((deadline - now) / 1000000ULL) + 1);
		if (ret < 0 && errno == EINTR)
			continue;
		if (ret <= 0 || (pfd.revents & (POLLERR | POLLNVAL)))
			return false;
		n = read(fd, (char *)info + got, sizeof(*info) - got);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return false;
		got += (size_t)n;
	}
	return true;
}

static int start_tracee(struct race_ctx *ctx, struct lifecycle_state *st)
{
	struct rlimit core;
	int command[2], info[2];
	pid_t parent, pid;
	int err;

	if (st->unreapable)
		return ESRCH;
	/* Named here, where the errno can say the host refused: the
	 * tracee itself can only exit before its info pipe. */
	if (getrlimit(RLIMIT_CORE, &core) != 0 || core.rlim_max < 1)
		return EPERM;
	st->tracee = -1;
	st->command_fd = -1;
	st->pidfd = -1;
	st->nr_tasks = 0;
	st->leader_exited = false;
	st->leader_code = 0;
	st->leader_status = 0;
	st->no_children = false;
	st->saw_clone = false;
	st->saw_seccomp = false;
	st->saw_exec = false;
	st->syscall_stops = 0;
	memset(&st->info, 0, sizeof(st->info));
	if (pipe2(command, O_CLOEXEC) != 0)
		return errno;
	if (pipe2(info, O_CLOEXEC) != 0) {
		err = errno;
		close(command[0]);
		close(command[1]);
		return err;
	}
	parent = getpid();
	pid = fork();
	if (pid < 0) {
		err = errno;
		close(command[0]);
		close(command[1]);
		close(info[0]);
		close(info[1]);
		return err;
	}
	if (pid == 0) {
		close(command[1]);
		close(info[0]);
		tracee_body(ctx, st, command[0], info[1], parent);
		RACE_PROCESS_EXIT(2);
	}
	st->tracee = pid;
	st->command_fd = command[1];
	(void)life_task(st, pid);
	close(command[0]);
	close(info[1]);
#ifdef __NR_pidfd_open
	race_direct_calls(ctx, 1);
	st->pidfd = (int)syscall(__NR_pidfd_open, pid, 0);
#endif
	if (!read_tracee_info(ctx, info[0], &st->info) ||
	    st->info.memfd < 0 || st->info.page == 0 ||
	    st->info.helper_tid < 0) {
		close(info[0]);
		(void)kill_and_reap(ctx, st);
		close_tracee(st);
		return EIO;
	}
	close(info[0]);
	return 0;
}

/* Seize the leader and the helper it named, interrupt both, and
 * hold the stop actually collected before anyone is told the tracee
 * is stopped.  A helper that would not seize is simply not a known
 * task; the leader is the customer. */
static int seize_and_stop(struct race_ctx *ctx, struct lifecycle_state *st)
{
	long options = PTRACE_O_EXITKILL | PTRACE_O_TRACECLONE |
		PTRACE_O_TRACEEXEC | PTRACE_O_TRACESECCOMP |
		PTRACE_O_TRACESYSGOOD;
	unsigned int i;

	race_direct_calls(ctx, 1);
	if (syscall(__NR_ptrace, PTRACE_SEIZE, st->tracee, NULL,
		    (void *)(intptr_t)options) != 0)
		return errno;
	race_count(ctx, RC_LIFE_SEIZES, 1);
	if (st->info.helper_tid > 0) {
		race_direct_calls(ctx, 1);
		if (syscall(__NR_ptrace, PTRACE_SEIZE, st->info.helper_tid,
			    NULL, (void *)(intptr_t)options) == 0) {
			race_count(ctx, RC_LIFE_SEIZES, 1);
			(void)life_task(st, st->info.helper_tid);
		}
	}
	for (i = 0; i < st->nr_tasks; i++) {
		race_direct_calls(ctx, 1);
		(void)syscall(__NR_ptrace, PTRACE_INTERRUPT,
			      st->tasks[i].pid, NULL, NULL);
	}
	(void)life_pump(ctx, st, 50, 0, LIFE_WANT_STOPPED, 0);
	if (st->leader_exited || st->no_children || !st->tasks[0].stopped)
		return ESRCH;
	return 0;
}

/*
 * pidfd_getfd and process_vm of the stopped, unreaped leader.
 * Raw syscalls, named in the -x list where a libc wrapper would
 * evade it.  No snapshots against the tracer: the handshake is
 * the exclusion, the tracer waits for both helpers unconditionally
 * before it mutates, closes or reaps anything, so this state is
 * stable and the bare pid process_vm needs cannot have been reused.
 * A killer racing this in the same round can make either call
 * fail on a zombie, which is a result, not a hazard.
 */
static bool inspect_tracee(struct race_ctx *ctx, struct lifecycle_state *st,
			   bool verify)
{
	unsigned char buf[256];
	struct iovec local = { buf, sizeof(buf) };
	struct iovec remote = { (void *)st->info.page, sizeof(buf) };
	bool ok = true;
	unsigned int i;

	if (st->tracee <= 0)
		return false;
#if defined(__NR_pidfd_getfd)
	if (st->pidfd >= 0) {
		int fd;

		race_direct_calls(ctx, 1);
		fd = (int)syscall(__NR_pidfd_getfd, st->pidfd,
				  st->info.memfd, 0);
		if (fd >= 0) {
			race_count(ctx, RC_LIFE_PIDFD_GETFD, 1);
			close(fd);
		} else if (verify) {
			ok = false;
		}
	}
#endif
#if defined(__NR_process_vm_readv) && defined(__NR_process_vm_writev)
	memset(buf, 0, sizeof(buf));
	race_direct_calls(ctx, 1);
	if (syscall(__NR_process_vm_readv, st->tracee, &local, 1, &remote,
		    1, 0) != (long)sizeof(buf))
		ok = false;
	if (verify) {
		for (i = 0; i < sizeof(buf); i++) {
			if (buf[i] != 0x5a)
				ok = false;
		}
	}
	memset(buf, 0xa5, sizeof(buf));
	race_direct_calls(ctx, 1);
	if (syscall(__NR_process_vm_writev, st->tracee, &local, 1, &remote,
		    1, 0) != (long)sizeof(buf))
		ok = false;
	if (verify) {
		memset(buf, 0, sizeof(buf));
		race_direct_calls(ctx, 1);
		if (syscall(__NR_process_vm_readv, st->tracee, &local, 1,
			    &remote, 1, 0) != (long)sizeof(buf))
			ok = false;
		for (i = 0; i < sizeof(buf); i++) {
			if (buf[i] != 0xa5)
				ok = false;
		}
	}
#else
	ok = false;
	(void)local;
	(void)remote;
	(void)i;
#endif
	return ok;
}

/* The tracer's own inspection, run while the helpers work so the
 * overlap is ptrace against pidfd and process_vm, not a tracer
 * asleep waiting for them.  Neither shape is required to succeed:
 * an older kernel refuses GET_SYSCALL_INFO, a killer in the same
 * round refuses both, and the prologue proofs are elsewhere. */
static void tracer_inspect(struct race_ctx *ctx, struct lifecycle_state *st)
{
	unsigned char buf[1024];
	unsigned int i;

	for (i = 0; i < 4; i++) {
		struct iovec iov = { buf, sizeof(buf) };

		race_direct_calls(ctx, 2);
		(void)syscall(__NR_ptrace, PTRACE_GET_SYSCALL_INFO,
			      st->tracee, (void *)(intptr_t)sizeof(buf), buf);
		(void)syscall(__NR_ptrace, PTRACE_GETREGSET, st->tracee,
			      (void *)(intptr_t)NT_PRSTATUS, &iov);
		(void)sched_yield();
	}
}

enum life_arm {
	LIFE_ARM_CLONE,
	LIFE_ARM_SYSCALL,
	LIFE_ARM_EXEC,
	LIFE_ARM_DETACH,
	LIFE_ARM_KILL,
};

/* Known-good arms alone: a refused or absent exec is dropped from
 * the cycle the prologue settled, not retried every fifth round. */
static enum life_arm lifecycle_arm(struct race_ctx *ctx,
				   struct lifecycle_state *st,
				   unsigned int round)
{
	unsigned int arms = st->exec_ok ? 5 : 4;
	unsigned int idx = (round + (unsigned int)(ctx->seed % arms)) % arms;

	if (!st->exec_ok && idx >= LIFE_ARM_EXEC)
		idx++;
	return (enum life_arm)idx;
}

/*
 * The generation handshake.  The tracer publishes every round,
 * failed tracee included, with the state already stable; a helper
 * waits for its own round or the hard deadline and increments done
 * on every path, so the tracer's unconditional wait is always
 * satisfied by a helper that gave up as well as one that worked.
 * Helpers never time out into a second look at the state.
 */
static bool wait_published(struct race_thread *t, unsigned int round)
{
	struct lifecycle_state *st = t->state;

	while (__atomic_load_n(&st->stopped_round, __ATOMIC_ACQUIRE) <
	       (int32_t)round) {
		if (race_past_hard_deadline(t->ctx))
			return false;
		race_sleep_ms(1);
	}
	return st->tracee > 0;
}

static void lifecycle_inspector(struct race_thread *t, unsigned int round)
{
	struct lifecycle_state *st = t->state;

	if (wait_published(t, round))
		(void)inspect_tracee(t->ctx, st, false);
	__atomic_add_fetch(&st->helpers_done, 1, __ATOMIC_ACQ_REL);
}

static void lifecycle_killer(struct race_thread *t, unsigned int round)
{
	struct lifecycle_state *st = t->state;

	if (wait_published(t, round) &&
	    lifecycle_arm(t->ctx, st, round) == LIFE_ARM_KILL &&
	    life_signal(t->ctx, st))
		/* Sent, not yet causal: the tracer counts it only
		 * when its collect proves this round's tracee died
		 * of that SIGKILL. */
		__atomic_store_n(&st->kill_sent, 1, __ATOMIC_RELEASE);
	__atomic_add_fetch(&st->helpers_done, 1, __ATOMIC_ACQ_REL);
}

/* Run one arm on a stopped tracee the helpers are done with, and
 * leave it reaped to ECHILD or debited unreapable.  Ceilings are
 * event waits, not slices slept out, and the pump caps each at
 * what the hard deadline has left. */
static void lifecycle_run_arm(struct race_ctx *ctx,
			      struct lifecycle_state *st, enum life_arm arm)
{
	if (arm == LIFE_ARM_KILL) {
		if (__atomic_load_n(&st->kill_sent, __ATOMIC_ACQUIRE))
			(void)life_pump(ctx, st, 50, PTRACE_CONT,
					LIFE_WANT_EXIT, 0);
	} else if (arm == LIFE_ARM_EXEC) {
		send_command(st, 'e');
		life_resume(ctx, st, 0, PTRACE_CONT);
		(void)life_pump(ctx, st, 75, PTRACE_CONT, LIFE_WANT_EXIT, 0);
	} else if (arm == LIFE_ARM_DETACH) {
		if (detach_all(ctx, st)) {
			send_command(st, 'x');
			(void)life_pump(ctx, st, 50, PTRACE_CONT,
					LIFE_WANT_EXIT, 0);
		}
	} else if (arm == LIFE_ARM_SYSCALL) {
		unsigned int target = st->syscall_stops + 8;

		life_resume(ctx, st, 0, PTRACE_SYSCALL);
		(void)life_pump(ctx, st, 30, PTRACE_SYSCALL,
				LIFE_WANT_SYSCALL, target);
	} else {
		send_command(st, 't');
		life_resume(ctx, st, 0, PTRACE_CONT);
		(void)life_pump(ctx, st, 30, PTRACE_CONT, LIFE_WANT_CLONE, 0);
		if (st->saw_clone && !st->no_children) {
			/* Past the clone into the seccomp stops the
			 * uname loop makes, briefly. */
			st->saw_seccomp = false;
			life_resume(ctx, st, 0, PTRACE_CONT);
			(void)life_pump(ctx, st, 5, PTRACE_CONT,
					LIFE_WANT_SECCOMP, 0);
		}
	}
	(void)kill_and_reap(ctx, st);
	if (arm == LIFE_ARM_KILL &&
	    __atomic_load_n(&st->kill_sent, __ATOMIC_ACQUIRE) &&
	    st->leader_code == CLD_KILLED && st->leader_status == SIGKILL)
		race_count(ctx, RC_LIFE_KILLS_MID_STOP, 1);
	close_tracee(st);
}

/* One tracee a round, published whatever happens, helpers waited
 * for unconditionally, always reaped or debited before the barrier. */
static void lifecycle_tracer(struct race_thread *t, unsigned int round)
{
	struct lifecycle_state *st = t->state;
	bool live = false;

	__atomic_store_n(&st->kill_sent, 0, __ATOMIC_RELAXED);
	if (!st->unreapable && !race_past_deadline(t->ctx) &&
	    !race_past_hard_deadline(t->ctx) &&
	    start_tracee(t->ctx, st) == 0) {
		if (seize_and_stop(t->ctx, st) == 0) {
			live = true;
		} else {
			(void)kill_and_reap(t->ctx, st);
			close_tracee(st);
		}
	}
	__atomic_store_n(&st->stopped_round, (int32_t)round,
			 __ATOMIC_RELEASE);
	if (live)
		tracer_inspect(t->ctx, st);
	/* Unconditional: a timeout here is the tracer mutating,
	 * closing and reaping state a delayed helper is reading,
	 * and a bare pid the kernel may since have reused.  Every
	 * helper path increments done; a helper wedged in the
	 * kernel is the child's kill, not a race to win. */
	while (__atomic_load_n(&st->helpers_done, __ATOMIC_ACQUIRE) <
	       (round + 1) * 2)
		race_sleep_ms(1);
	if (live)
		lifecycle_run_arm(t->ctx, st,
				  lifecycle_arm(t->ctx, st, round));
	if (st->unreapable)
		race_stop_rounds(t);
}

static int start_and_seize(struct race_ctx *ctx, struct lifecycle_state *st)
{
	int err = start_tracee(ctx, st);

	if (err != 0)
		return err;
	err = seize_and_stop(ctx, st);
	if (err != 0) {
		(void)kill_and_reap(ctx, st);
		close_tracee(st);
	}
	return err;
}

/*
 * Prologue tracee one: seized and stopped, pidfd_getfd where a
 * pidfd exists, process_vm read of the known page, write, and read
 * back, a seccomp stop where the filter held, a syscall stop, a
 * clone event told from both, then every known task detached and
 * the leader exiting 0 on command.  Event-driven throughout, so
 * three tracees fit the production budget, each pump waiting for its
 * event until the hard deadline.
 * The getfd here is the main thread's; the burst snapshot excludes
 * it, and in bursts only the inspector helper ever does it.
 */
static enum race_body_result prologue_main(struct race_ctx *ctx,
					   struct lifecycle_state *st)
{
	unsigned int target;
	bool ok;
	int err;

	err = start_and_seize(ctx, st);
	if (err != 0)
		return race_setup_failed(ctx, err);
	__atomic_store_n(&ctx->report->ready, 1, __ATOMIC_RELAXED);
	ok = inspect_tracee(ctx, st, true);
	tracer_inspect(ctx, st);
	if ((st->info.held & TRACEE_HELD_SECCOMP) && !st->saw_seccomp) {
		life_resume(ctx, st, 0, PTRACE_CONT);
		(void)life_pump(ctx, st, LIFE_UNTIL_DEADLINE, PTRACE_CONT,
				LIFE_WANT_SECCOMP, 0);
	}
	if ((st->info.held & TRACEE_HELD_SECCOMP) && !st->saw_seccomp)
		ok = false;
	if (!st->tasks[0].stopped && !st->no_children) {
		race_direct_calls(ctx, 1);
		(void)syscall(__NR_ptrace, PTRACE_INTERRUPT, st->tracee,
			      NULL, NULL);
		(void)life_pump(ctx, st, LIFE_UNTIL_DEADLINE, 0,
				LIFE_WANT_STOPPED, 0);
	}
	target = st->syscall_stops + 1;
	life_resume(ctx, st, 0, PTRACE_SYSCALL);
	(void)life_pump(ctx, st, LIFE_UNTIL_DEADLINE, PTRACE_SYSCALL,
			LIFE_WANT_SYSCALL, target);
	if (st->syscall_stops < target)
		ok = false;
	send_command(st, 't');
	life_resume(ctx, st, 0, PTRACE_CONT);
	(void)life_pump(ctx, st, LIFE_UNTIL_DEADLINE, PTRACE_CONT,
			LIFE_WANT_CLONE, 0);
	if (!st->saw_clone)
		ok = false;
	if (!detach_all(ctx, st)) {
		ok = false;
	} else {
		send_command(st, 'x');
		(void)life_pump(ctx, st, LIFE_UNTIL_DEADLINE, PTRACE_CONT,
				LIFE_WANT_EXIT, 0);
		if (!st->no_children || st->leader_code != CLD_EXITED ||
		    st->leader_status != 0)
			ok = false;
	}
	(void)kill_and_reap(ctx, st);
	close_tracee(st);
	return ok && !st->unreapable ? RACE_BODY_OK
				     : race_prologue_failed(ctx, 0);
}

/* The ELF itself, or an honest refusal: an exec event and exit 42
 * enable the arm, the tracee's exit 3 (memfd_noexec, landlock, no
 * ELF for the arch) disables it without failing the customer, and
 * an event with any other end is a broken ELF and fails. */
static enum race_body_result prologue_exec(struct race_ctx *ctx,
					   struct lifecycle_state *st)
{
	bool ok = true;
	int err;

	if (st->elf_fd < 0) {
		race_count(ctx, RC_LIFE_EXEC_SKIPPED, 1);
		return RACE_BODY_OK;
	}
	err = start_and_seize(ctx, st);
	if (err != 0)
		return race_setup_failed(ctx, err);
	send_command(st, 'e');
	life_resume(ctx, st, 0, PTRACE_CONT);
	(void)life_pump(ctx, st, LIFE_UNTIL_DEADLINE, PTRACE_CONT,
			LIFE_WANT_EXIT, 0);
	(void)kill_and_reap(ctx, st);
	if (st->saw_exec && st->leader_code == CLD_EXITED &&
	    st->leader_status == 42) {
		st->exec_ok = true;
	} else if (!st->saw_exec && st->leader_code == CLD_EXITED &&
		   st->leader_status == 3) {
		race_count(ctx, RC_LIFE_EXEC_SKIPPED, 1);
	} else {
		ok = false;
	}
	close_tracee(st);
	return ok && !st->unreapable ? RACE_BODY_OK
				     : race_prologue_failed(ctx, 0);
}

/* Kill mid-stop, uncounted: KILLS_MID_STOP is the helper's causal
 * counter, and this is the main thread proving the shape works. */
static enum race_body_result prologue_kill(struct race_ctx *ctx,
					   struct lifecycle_state *st)
{
	bool ok;
	int err;

	err = start_and_seize(ctx, st);
	if (err != 0)
		return race_setup_failed(ctx, err);
	ok = life_signal(ctx, st);
	(void)life_pump(ctx, st, LIFE_UNTIL_DEADLINE, PTRACE_CONT,
			LIFE_WANT_EXIT, 0);
	(void)kill_and_reap(ctx, st);
	if (!st->no_children || st->leader_code != CLD_KILLED ||
	    st->leader_status != SIGKILL)
		ok = false;
	close_tracee(st);
	return ok && !st->unreapable ? RACE_BODY_OK
				     : race_prologue_failed(ctx, 0);
}

static enum race_body_result lifecycle_run(struct race_ctx *ctx)
{
	static const struct race_role roles[] = {
		{ lifecycle_tracer, true },
		{ lifecycle_inspector, true },
		{ lifecycle_killer, true },
	};
	struct lifecycle_state st;
	enum race_body_result result;
	int err;

	memset(&st, 0, sizeof(st));
	st.tracee = -1;
	st.command_fd = -1;
	st.pidfd = -1;
	st.stopped_round = -1;
	st.elf_fd = build_elf(ctx);

	/* A host that refuses the seize (Yama 2 or 3, a hard core
	 * limit the tracee will not run dumpable behind) is a counted
	 * setup failure; every arm the bursts cycle is proved first. */
	result = prologue_main(ctx, &st);
	if (result != RACE_BODY_OK)
		return result;
	result = prologue_exec(ctx, &st);
	if (result != RACE_BODY_OK)
		return result;
	result = prologue_kill(ctx, &st);
	if (result != RACE_BODY_OK)
		return result;
	if (race_counter_read(ctx, RC_LIFE_SEIZES) < 1 ||
	    race_counter_read(ctx, RC_LIFE_STOPS) < 1 ||
	    race_counter_read(ctx, RC_LIFE_CLONES) < 1)
		return race_prologue_failed(ctx, 0);

	if (ctx->burst_ms == 0)
		return RACE_BODY_OK;
	err = race_run_roles(ctx, roles, ARRAY_SIZE(roles), &st, 64);
	return err != 0 ? race_setup_failed(ctx, err) : RACE_BODY_OK;
}

/* Helper-caused alone: stops, clones, execs and seizes are one
 * tracer and its tracee, and prove no thread ever overlapped. */
static const enum race_counter lifecycle_causal[] = {
	RC_LIFE_KILLS_MID_STOP, RC_LIFE_PIDFD_GETFD,
};
static const int lifecycle_raw[] = {
	__NR_ptrace, __NR_execveat, __NR_uname, __NR_getpid,
	__NR_set_robust_list,
#ifdef __NR_pidfd_open
	__NR_pidfd_open,
#endif
#ifdef __NR_pidfd_getfd
	__NR_pidfd_getfd,
#endif
#ifdef __NR_pidfd_send_signal
	__NR_pidfd_send_signal,
#endif
#ifdef __NR_process_vm_readv
	__NR_process_vm_readv,
#endif
#ifdef __NR_process_vm_writev
	__NR_process_vm_writev,
#endif
#ifdef __NR_userfaultfd
	__NR_userfaultfd,
#endif
#ifdef USE_SECCOMP
	__NR_seccomp,
#endif
};

const struct race_customer_ops race_lifecycle_ops = {
	.id = RACE_CUSTOMER_LIFECYCLE,
	.name = "lifecycle",
	.run = lifecycle_run,
	.raw_syscalls = lifecycle_raw,
	.nr_raw_syscalls = ARRAY_SIZE(lifecycle_raw),
	.causal = lifecycle_causal,
	.nr_causal = ARRAY_SIZE(lifecycle_causal),
};
