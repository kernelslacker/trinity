/*
 * Self-check for EXTRA_FORK dispatch (dispatch/syscall.c): a live call
 * reports back through the shared record and a --dry-run call records in
 * the caller's own.  The fchdir, fchroot and setns sanitisers close only the
 * fd they opened, the coupling validator keeps F_SETSIG to signals the parent
 * ignores, the kernel is handed the slots the validator vetted, a fork
 * failing in a dead pid namespace recycles the child, a compat call
 * reaches the kernel with all six arguments, a compat call failing with
 * an errno past the uapi's is recorded as a failure, a compat EXTRA_FORK
 * call is counted under its own ABI, a call whose kernel-entry seal
 * fails reports no answer, and a sampled call's noisy edges are counted
 * under the number checked before the call, whatever it wrote over it.
 */

#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "arch.h"		/* DO_32_SYSCALL */
#include "child.h"
#include "child-internal.h"	/* pidns_note_fork_target, pidns_init_lost */
#include "debug.h"		/* BUG */
#include "kcov.h"
#include "params.h"		/* dry_run, frontier_noise_sample */
#include "pids.h"		/* cached_pid */
#include "shm.h"
#include "signals.h"		/* parent_ignores_sigio_as */
#include "syscall.h"
#include "syscalls/syscalls.h"	/* syscall_fchdir, syscall_fchroot */
#include "tmpdir.h"		/* change_tmp_dir */
#include "utils.h"		/* get_num_fds */

#if defined(DO_32_SYSCALL) && defined(USE_SECCOMP)
#include <linux/filter.h>
#include "kernel/audit.h"
#include "kernel/seccomp.h"
#endif

/* How many dispatches went through do_extrafork(), and the ABI the last
 * was noted under. */
static unsigned int extrafork_notes;
static bool extrafork_note_do32;

/*
 * What __do_syscall() and do_extrafork() reach that the test binary does
 * not link, or that is counted here: kcov_note_extrafork() is wrapped.
 */
void __wrap_kcov_note_extrafork(struct kcov_child *kc, unsigned int nr,
				bool do32);
void __wrap_kcov_note_extrafork(struct kcov_child *kc, unsigned int nr,
				bool do32)
{
	(void)kc; (void)nr;
	extrafork_notes++;
	extrafork_note_do32 = do32;
}

void __wrap_validator_rejected_bump(void);
void __wrap_validator_rejected_bump(void) { }

/* Fails do_syscall()'s kernel-entry seal while set. */
static bool seal_fails;

bool __real_deferred_free_seal_all(void);
bool __wrap_deferred_free_seal_all(void);
bool __wrap_deferred_free_seal_all(void)
{
	if (seal_fails)
		return false;
	return __real_deferred_free_seal_all();
}

/* Shared, as in production: a write by the grandchild is visible to us. */
static struct childdata *map_child(void)
{
	struct childdata *child = mmap(NULL, sizeof(*child), PROT_READ | PROT_WRITE,
				       MAP_SHARED | MAP_ANONYMOUS, -1, 0);

	if (child == MAP_FAILED)
		BUG("dispatch_extrafork: cannot map a childdata");
	child->fail_nth_fd = -1;
	__atomic_store_n(&child->syscall.state, PREP, __ATOMIC_RELAXED);
	return child;
}

static void selftest_dry_run(void)
{
	struct syscallentry entry = { .name = "probe", .flags = EXTRA_FORK };
	struct childdata *child = map_child();
	struct syscallrecord *rec = &child->syscall;

	dry_run = true;
	extrafork_notes = 0;
	do_syscall(rec, &entry, &child->kcov, child);
	dry_run = false;

	if (extrafork_notes != 0)
		BUG("dispatch_extrafork: a dry-run EXTRA_FORK call spawned a grandchild");
	if (__atomic_load_n(&rec->state, __ATOMIC_ACQUIRE) != AFTER ||
	    rec->retval != (unsigned long)-1L || rec->errno_post != ENOSYS)
		BUG("dispatch_extrafork: a dry-run EXTRA_FORK call recorded no outcome");

	munmap(child, sizeof(*child));
}

/* getppid() in the grandchild answers with this process. */
static void selftest_live(void)
{
#ifdef __SANITIZE_ADDRESS__
	printf("(do_extrafork is compiled out under ASAN, skipping the live call) ");
#else
	struct syscallentry entry = { .name = "probe", .flags = EXTRA_FORK };
	struct childdata *child = map_child();
	struct syscallrecord *rec = &child->syscall;

	rec->nr = __NR_getppid;
	extrafork_notes = 0;
	do_syscall(rec, &entry, &child->kcov, child);

	if (extrafork_notes != 1)
		BUG("dispatch_extrafork: a live EXTRA_FORK call did not go through do_extrafork");
	if (__atomic_load_n(&rec->state, __ATOMIC_ACQUIRE) != AFTER ||
	    rec->retval != (unsigned long)getpid() || rec->errno_post != 0)
		BUG("dispatch_extrafork: the grandchild's outcome did not reach the caller's record");

	munmap(child, sizeof(*child));
#endif
}

/* How the namespace helper exits when it cannot unshare them. */
#define NO_USERNS	77

/*
 * A child holding CAP_SYS_ADMIN in a user namespace can have a fuzzed
 * unshare(CLONE_NEWPID) move its forks into a new namespace.  The first
 * fork there becomes its pid 1; once that has exited, the next EXTRA_FORK
 * call's fork fails with ENOMEM, and the child has to recycle rather than
 * fuzz on without forks.
 */
static void selftest_dead_pidns(void)
{
#ifdef __SANITIZE_ADDRESS__
	printf("(do_extrafork is compiled out under ASAN, skipping the dead pid namespace) ");
#else
	pid_t helper = fork();
	int status;

	if (helper < 0)
		BUG("dispatch_extrafork: fork failed");
	if (helper == 0) {
		struct syscallentry entry = { .name = "probe", .flags = EXTRA_FORK };
		struct childdata *child;
		pid_t first;

		/* Don't outlive the test binary if the check aborts. */
		prctl(PR_SET_PDEATHSIG, SIGKILL);
		if (unshare(CLONE_NEWUSER) != 0)
			_exit(NO_USERNS);
		pidns_note_fork_target();
		if (unshare(CLONE_NEWPID) != 0)
			_exit(NO_USERNS);
		first = fork();
		if (first == 0)
			_exit(0);
		if (first < 0 || waitpid_eintr(first, NULL, 0) != first)
			BUG("dispatch_extrafork: cannot fork pid 1 of the new namespace");

		child = map_child();
		child->syscall.nr = __NR_getppid;
		do_syscall(&child->syscall, &entry, &child->kcov, child);
		if (!pidns_init_lost())
			BUG("dispatch_extrafork: a fork's ENOMEM in a dead pid namespace kept the child");
		_exit(0);
	}
	if (waitpid_eintr(helper, &status, 0) != helper)
		BUG("dispatch_extrafork: cannot reap the namespace helper");
	if (WIFEXITED(status) && WEXITSTATUS(status) == NO_USERNS) {
		printf("(no unprivileged user namespaces, skipping the dead pid namespace) ");
		return;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
		BUG("dispatch_extrafork: the dead pid namespace check failed");
#endif
}

#define NR_FD_CALLS	100

/*
 * Take @entry through sanitise, dispatch and cleanup the way dispatch_step()
 * does.  The dispatcher runs .post only for a call that reached AFTER with an
 * accepted return value, so @post_runs says whether it does here; .cleanup
 * always runs.  A /dev/null fd stands in for the pool fd the generator leaves
 * in a1 when the sanitiser keeps its draw: it must come through open.
 */
static void owned_fd_closed_after_call(struct syscallentry *entry, bool post_runs)
{
	struct childdata *child = map_child();
	struct syscallrecord *rec = &child->syscall;
	int pool_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
	int before, opened = 0;
	unsigned int i;

	if (pool_fd < 0)
		BUG("dispatch_extrafork: cannot open /dev/null");
	before = get_num_fds();

	dry_run = true;
	for (i = 0; i < NR_FD_CALLS; i++) {
		int fd;

		rec->post_state = 0;
		rec->a1 = (unsigned long) pool_fd;
		entry->sanitise(rec);

		/* An fd the sanitiser opened is neither the pool fd nor a sentinel. */
		fd = (int) rec->a1;
		if (fd < 0 || fd == pool_fd) {
			fd = -1;
		} else {
			opened++;
			/*
			 * A chain splice can overwrite the slot after the
			 * sanitiser ran: what gets closed has to be the fd it
			 * opened, not whatever a1 holds now.
			 */
			if (opened % 2 == 0)
				rec->a1 = (unsigned long) pool_fd;
		}

		do_syscall(rec, entry, &child->kcov, child);
		if (fd >= 0 && fcntl(fd, F_GETFD) < 0)
			BUG("dispatch_extrafork: the fd was closed before the call returned");

		if (post_runs && entry->post != NULL)
			entry->post(rec);
		if (entry->cleanup != NULL)
			entry->cleanup(rec);
		if (fd >= 0 && fcntl(fd, F_GETFD) >= 0)
			BUG("dispatch_extrafork: the sanitiser's fd is still open after the call");
	}
	dry_run = false;

	/* A call whose open failed has opened nothing and left the pool fd in a1. */
	rec->post_state = 0;
	rec->a1 = (unsigned long) pool_fd;
	if (post_runs && entry->post != NULL)
		entry->post(rec);
	if (entry->cleanup != NULL)
		entry->cleanup(rec);

	if (fcntl(pool_fd, F_GETFD) < 0)
		BUG("dispatch_extrafork: closed a descriptor the sanitiser did not open");
	if (opened == 0)
		BUG("dispatch_extrafork: the sanitiser never opened an fd, so nothing was checked");
	if (get_num_fds() != before)
		BUG("dispatch_extrafork: the calls left descriptors open");

	close(pool_fd);
	munmap(child, sizeof(*child));
}

/*
 * fchdir and fchroot open trinity_tmpdir_abs(); tmpdir_test.c leaves it at a
 * tmp/ it removed.  setns needs none of this.
 */
static void selftest_owned_fds(void)
{
	char base[] = "/tmp/trinity-extrafork-test.XXXXXX";
	char tmp[sizeof(base) + sizeof("/tmp")];
	int cwd = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	struct syscallentry *entries[] = {
		&syscall_fchdir, &syscall_fchroot, &syscall_setns,
	};
	unsigned int i;

	if (cwd < 0 || mkdtemp(base) == NULL || chdir(base) != 0 ||
	    mkdir("tmp", 0700) != 0)
		BUG("dispatch_extrafork: cannot set up a tmp/");
	change_tmp_dir();

	for (i = 0; i < ARRAY_SIZE(entries); i++) {
		owned_fd_closed_after_call(entries[i], true);
		owned_fd_closed_after_call(entries[i], false);
	}

	if (fchdir(cwd) != 0)
		BUG("dispatch_extrafork: cannot return to the starting directory");
	close(cwd);
	snprintf(tmp, sizeof(tmp), "%s/tmp", base);
	if (rmdir(tmp) != 0 || rmdir(base) != 0)
		BUG("dispatch_extrafork: cannot remove the test tree");
}

/*
 * Dispatch an fcntl whose cmd and arg slots hold @cmd and @arg, as chain
 * substitution or the RedQueen pin leave them after the sanitiser has
 * run, and return the arg the kernel is handed.  F_SETSIG makes the kernel
 * route an fd's SIGIO to the signal in the arg, and the owner can be the
 * parent.
 */
static unsigned long dispatch_fcntl(struct syscallentry *entry,
				    unsigned long cmd, unsigned long arg)
{
	struct childdata *child = map_child();
	struct syscallrecord *rec = &child->syscall;
	unsigned long handed;

	rec->entry = entry;
	rec->a2 = cmd;
	rec->a3 = arg;

	dry_run = true;
	do_syscall(rec, entry, &child->kcov, child);
	dry_run = false;

	if (rec->validator_rejected)
		BUG("dispatch_extrafork: the coupling validator rejected an fcntl it could repair");
	handed = rec->a3;
	munmap(child, sizeof(*child));
	return handed;
}

/*
 * Every signal through the real validator, then the slot shapes the kernel
 * reads differently from the 64-bit record: do_fcntl() takes the cmd as an
 * unsigned int and the arg as an int.
 */
static void selftest_fcntl_setsig(void)
{
	struct syscallentry fcntl_entry = { .name = "fcntl", .num_args = 3,
					    .vet_final = syscall_fcntl.vet_final };
	struct syscallentry other_entry = { .name = "probe", .num_args = 3 };
	unsigned long sig, handed;

	for (sig = 0; sig <= 128; sig++) {
		handed = dispatch_fcntl(&fcntl_entry, F_SETSIG, sig);
		if (parent_ignores_sigio_as(sig)) {
			if (handed != sig)
				BUG("dispatch_extrafork: F_SETSIG lost a signal the parent ignores");
		} else if (handed != 0) {
			BUG("dispatch_extrafork: F_SETSIG routes a SIGIO the parent would not ignore");
		}
	}

	/* The upper half of the arg never reaches the kernel's int. */
	handed = dispatch_fcntl(&fcntl_entry, F_SETSIG, (1UL << 32) | SIGKILL);
	if (handed != 0)
		BUG("dispatch_extrafork: F_SETSIG hid SIGKILL in the upper half of the arg");
	handed = dispatch_fcntl(&fcntl_entry, F_SETSIG, (1UL << 40) | SIGUSR1);
	if (handed != ((1UL << 40) | SIGUSR1))
		BUG("dispatch_extrafork: F_SETSIG lost a signal the parent ignores behind upper bits");

	/* A negative int is an EINVAL for the kernel, not a signal. */
	handed = dispatch_fcntl(&fcntl_entry, F_SETSIG, 0xfffffff7UL);
	if (handed != 0xfffffff7UL)
		BUG("dispatch_extrafork: F_SETSIG repaired an arg the kernel refuses anyway");

	/* Nor does the upper half of the cmd hide an F_SETSIG. */
	handed = dispatch_fcntl(&fcntl_entry, (1UL << 32) | F_SETSIG, SIGKILL);
	if (handed != 0)
		BUG("dispatch_extrafork: F_SETSIG hid its cmd in the upper half of the slot");

	/* Only F_SETSIG routes a signal, and only fcntl has an F_SETSIG. */
	handed = dispatch_fcntl(&fcntl_entry, F_SETFD, SIGKILL);
	if (handed != SIGKILL)
		BUG("dispatch_extrafork: an fcntl cmd other than F_SETSIG had its arg rewritten");
	handed = dispatch_fcntl(&other_entry, F_SETSIG, SIGKILL);
	if (handed != SIGKILL)
		BUG("dispatch_extrafork: a syscall other than fcntl had its arg rewritten");
}

/*
 * A sibling's stray write can land on the shared record at any moment, and
 * one that lands after the .vet_final hook has judged the slots must not
 * reach the kernel: the dispatcher hands the kernel the slots it vetted and
 * puts them back in the record.  The hook stands in for the sibling, writing
 * to the record once it has passed the call.
 */
#define VETTED_ARG	0x1000UL
#define STRAY_ARG	0xdead0000UL

static struct syscallrecord *stray_rec;

static int vet_then_stray(struct syscallrecord *rec,
			  const struct syscallentry *entry)
{
	(void) entry;
	if (rec->a1 != VETTED_ARG)
		return -1;
	stray_rec->a1 = STRAY_ARG;
	return 0;
}

static void selftest_vetted_slots_dispatched(void)
{
	struct syscallentry entry = { .name = "probe", .num_args = 1,
				      .vet_final = vet_then_stray };
	struct childdata *child = map_child();
	struct syscallrecord *rec = &child->syscall;

	rec->entry = &entry;
	rec->a1 = VETTED_ARG;
	stray_rec = rec;

	dry_run = true;
	do_syscall(rec, &entry, &child->kcov, child);
	dry_run = false;

	if (rec->validator_rejected)
		BUG("dispatch_extrafork: a call its hook passed was rejected");
	if (rec->dispatch_args[0] != VETTED_ARG)
		BUG("dispatch_extrafork: a write after the vetting reached the kernel");
	if (rec->a1 != VETTED_ARG)
		BUG("dispatch_extrafork: the record does not hold the slots the kernel was handed");
	munmap(child, sizeof(*child));
}

#ifdef DO_32_SYSCALL
/* i386 syscall numbers, as a compat call names them. */
#define NR_GETPID_I386	20
#define NR_GETPPID_I386	64
#define NR_FUTEX_I386	240

/* Without IA32 emulation, int $0x80 faults; probe it in a fork. */
static bool have_compat_calls(void)
{
	pid_t pid = fork();
	int status;

	if (pid < 0)
		BUG("dispatch_extrafork: fork failed");
	if (pid == 0) {
		long ret;

		__asm__ volatile ("int $0x80" : "=a" (ret) : "0" (NR_GETPID_I386)
				  : "r8", "r9", "r10", "r11", "memory");
		_exit(ret == getpid() ? 0 : 1);
	}
	if (waitpid_eintr(pid, &status, 0) != pid)
		BUG("dispatch_extrafork: cannot reap the compat probe");
	return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

/*
 * FUTEX_CMP_REQUEUE compares its sixth argument with the futex word and
 * fails EAGAIN on a mismatch, so its return shows whether a compat call's
 * sixth argument reached the kernel.  A compat call can only name a word
 * below 4 GiB.
 */
static void selftest_compat_sixth_arg(void)
{
	struct syscallentry entry = { .name = "probe", .num_args = 6 };
	struct childdata *child;
	struct syscallrecord *rec;
	uint32_t *word;

	if (!have_compat_calls()) {
		printf("(no IA32 emulation, skipping the compat call) ");
		return;
	}
	word = mmap(NULL, page_size, PROT_READ | PROT_WRITE,
		    MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
	if (word == MAP_FAILED)
		BUG("dispatch_extrafork: cannot map a futex word below 4 GiB");
	word[0] = 42;

	child = map_child();
	rec = &child->syscall;
	rec->entry = &entry;
	rec->do32bit = true;
	rec->nr = NR_FUTEX_I386;
	rec->a1 = (unsigned long) &word[0];
	rec->a2 = FUTEX_CMP_REQUEUE | FUTEX_PRIVATE_FLAG;
	rec->a3 = 0;
	rec->a4 = 0;
	rec->a5 = (unsigned long) &word[1];
	rec->a6 = 42;
	do_syscall(rec, &entry, &child->kcov, child);

	if (rec->retval != 0)
		BUG("dispatch_extrafork: a compat call lost its sixth argument");
	munmap(child, sizeof(*child));
	munmap(word, page_size);
}

/*
 * Whether a compat call switches the 32-bit tables off, in a fork, once a run
 * has attempted as many as it will without one succeeding, as it does on a
 * kernel without IA32 emulation.  The switch takes the table lock, owned
 * under cached_pid.  The fork inherits the test process's, as a throwaway
 * grandchild inherits its worker's: @grandchild leaves it, otherwise the
 * fork stands in for a child of the fleet that is its own cached pid.
 */
static bool compat_call_switches_tables_off(bool grandchild)
{
	struct syscallentry entry = { .name = "probe" };
	struct childdata *child = map_child();
	struct syscallrecord *rec = &child->syscall;
	int status;
	pid_t pid;

	rec->do32bit = true;
	rec->nr = NR_GETPID_I386;
	pid = fork();
	if (pid < 0)
		BUG("dispatch_extrafork: fork failed");
	if (pid == 0) {
		if (!grandchild)
			cached_pid = getpid();
		shm->syscalls32_succeeded = 0;
		shm->syscalls32_attempted = max_children * 2;
		shm->nr_active_32bit_syscalls = 1;
		shm->valid_syscall_table_32 = true;
		do_syscall(rec, &entry, &child->kcov, child);
		_exit(shm->valid_syscall_table_32 ? 0 : 1);
	}
	if (waitpid_eintr(pid, &status, 0) != pid)
		BUG("dispatch_extrafork: cannot reap the auto-disable probe");
	munmap(child, sizeof(*child));
	if (!WIFEXITED(status))
		BUG("dispatch_extrafork: a compat call ended the auto-disable probe");
	return WEXITSTATUS(status) == 1;
}

/* The lock the switch takes is the worker's own to a grandchild, which a
 * kill mid-hold leaves held by a live pid for good, so only a process that
 * is its own cached pid takes it. */
static void selftest_compat_auto_disable(void)
{
	if (!have_compat_calls()) {
		printf("(no IA32 emulation, skipping the auto-disable) ");
		return;
	}
	if (!compat_call_switches_tables_off(false))
		BUG("dispatch_extrafork: the 32-bit tables stayed on after a run's attempts all failed");
	if (compat_call_switches_tables_off(true))
		BUG("dispatch_extrafork: a throwaway grandchild took the table lock to switch the 32-bit tables off");
}

#ifdef USE_SECCOMP
/* Kernel-internal (include/linux/errno.h), so no uapi header has it. */
#define ENOTSUPP	524

/*
 * Errnos past the uapi's 133 reach user space: kernel/bpf alone returns
 * -ENOTSUPP from dozens of sites.  A seccomp filter fails the compat
 * getpid with it, in a fork, as a filter outlives the call.
 */
static void selftest_compat_internal_errno(void)
{
	struct sock_filter insns[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_I386, 0, 3),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, NR_GETPID_I386, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOTSUPP),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};
	struct sock_fprog prog = { .len = ARRAY_SIZE(insns), .filter = insns };
	struct syscallentry entry = { .name = "probe" };
	struct childdata *child;
	struct syscallrecord *rec;
	int status;
	pid_t pid;

	if (!have_compat_calls()) {
		printf("(no IA32 emulation, skipping the compat errno call) ");
		return;
	}
	child = map_child();
	rec = &child->syscall;
	pid = fork();
	if (pid < 0)
		BUG("dispatch_extrafork: fork failed");
	if (pid == 0) {
		if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
		    prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0)
			_exit(1);
		rec->do32bit = true;
		rec->nr = NR_GETPID_I386;
		do_syscall(rec, &entry, &child->kcov, child);
		_exit(0);
	}
	if (waitpid_eintr(pid, &status, 0) != pid)
		BUG("dispatch_extrafork: cannot reap the compat errno call");
	if (!WIFEXITED(status))
		BUG("dispatch_extrafork: the compat errno call died");
	if (WEXITSTATUS(status) != 0) {
		printf("(no seccomp filter, skipping the compat errno call) ");
	} else if (rec->retval != (unsigned long)-1L || rec->errno_post != ENOTSUPP) {
		fprintf(stderr, "compat getpid failed with ENOTSUPP: retval %#lx errno %d\n",
			rec->retval, rec->errno_post);
		BUG("dispatch_extrafork: a compat call failing past errno 133 was recorded as a success");
	}
	munmap(child, sizeof(*child));
}
#endif

/* A compat EXTRA_FORK call is counted under the compat syscall it ran,
 * not under its native twin, which has the same number. */
static void selftest_compat_extrafork(void)
{
#ifdef __SANITIZE_ADDRESS__
	printf("(do_extrafork is compiled out under ASAN, skipping the compat EXTRA_FORK call) ");
#else
	struct syscallentry entry = { .name = "probe", .flags = EXTRA_FORK };
	struct childdata *child;
	struct syscallrecord *rec;

	if (!have_compat_calls()) {
		printf("(no IA32 emulation, skipping the compat EXTRA_FORK call) ");
		return;
	}
	child = map_child();
	rec = &child->syscall;
	rec->do32bit = true;
	rec->nr = NR_GETPPID_I386;
	extrafork_notes = 0;
	extrafork_note_do32 = false;
	do_syscall(rec, &entry, &child->kcov, child);

	if (extrafork_notes != 1 || !extrafork_note_do32)
		BUG("dispatch_extrafork: a compat EXTRA_FORK call was counted under the native ABI");
	if (rec->retval != (unsigned long)getpid())
		BUG("dispatch_extrafork: the compat grandchild's outcome did not reach the caller's record");
	munmap(child, sizeof(*child));
#endif
}
#endif

/* A call whose seal fails never enters the kernel, and its record says
 * so: the per-arm return class, the chain executor and the crash rings
 * read the return without waiting for AFTER, and would take the previous
 * call's answer for this one's. */
static void selftest_seal_failure(void)
{
	struct syscallentry entry = { .name = "probe" };
	struct childdata *child = map_child();
	struct syscallrecord *rec = &child->syscall;

	rec->nr = __NR_getppid;
	rec->retval = 7;	/* the previous call's answer */
	seal_fails = true;
	do_syscall(rec, &entry, &child->kcov, child);
	seal_fails = false;

	if (!rec->validator_rejected ||
	    __atomic_load_n(&rec->state, __ATOMIC_ACQUIRE) == AFTER)
		BUG("dispatch_extrafork: a call whose seal failed was taken for one that ran");
	if (rec->retval != (unsigned long)-1L || rec->errno_post != EINVAL)
		BUG("dispatch_extrafork: a call whose seal failed kept the previous call's answer");

	munmap(child, sizeof(*child));
}

/* The read() writes a number past every table over rec->nr, which is
 * shared memory: the sampler must not index with it when dispatch_step()
 * closes the window after the collect. */
static void selftest_noisy_sample_nr(void)
{
	struct syscallentry entry = { .name = "probe", .num_args = 3 };
	struct childdata *child = map_child();
	struct syscallrecord *rec = &child->syscall;
	unsigned int stray = MAX_NR_SYSCALL + 4096;
	int fds[2];

	if (pipe(fds) != 0 ||
	    write(fds[1], &stray, sizeof(stray)) != (ssize_t) sizeof(stray))
		BUG("dispatch_extrafork: cannot fill a pipe");
	kcov_shm = calloc(1, sizeof(*kcov_shm));
	if (kcov_shm == NULL)
		BUG("dispatch_extrafork: calloc failed");
	rec->nr = __NR_read;
	rec->a1 = (unsigned long) fds[0];
	rec->a2 = (unsigned long) &rec->nr;
	rec->a3 = sizeof(rec->nr);
	frontier_noise_sample = 1;
	do_syscall(rec, &entry, &child->kcov, child);
	syscall_noisy_sample_finish();
	frontier_noise_sample = 0;

	if (rec->retval != sizeof(rec->nr) || rec->nr != stray)
		BUG("dispatch_extrafork: the read did not overwrite the record's nr");
	if (kcov_shm->per_syscall.per_syscall_noisy_samples[__NR_read][0] != 1)
		BUG("dispatch_extrafork: a noisy sample was not counted under the nr dispatched");

	free(kcov_shm);
	kcov_shm = NULL;
	close(fds[0]);
	close(fds[1]);
	munmap(child, sizeof(*child));
}

void dispatch_extrafork_self_check(void);
void dispatch_extrafork_self_check(void)
{
	selftest_dry_run();
	selftest_live();
	selftest_dead_pidns();
	selftest_owned_fds();
	selftest_fcntl_setsig();
	selftest_vetted_slots_dispatched();
#ifdef DO_32_SYSCALL
	selftest_compat_sixth_arg();
	selftest_compat_auto_disable();
#ifdef USE_SECCOMP
	selftest_compat_internal_errno();
#endif
	selftest_compat_extrafork();
#endif
	selftest_seal_failure();
	selftest_noisy_sample_nr();
}
