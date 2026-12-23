/*
 * prctl's per-option arms: sanitise_prctl_option() shapes arg2 to arg5 for
 * the option sanitise_prctl() (prctl.c) drew.
 */

#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <unistd.h>
#include <linux/const.h>
#include <linux/capability.h>
#include <linux/filter.h>
#ifdef USE_SECCOMP
#include <linux/seccomp.h>
#endif
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <string.h>

#include "arch.h"
#include "maps.h"
#include "net.h"
#include "prctl-internal.h"
#include "random.h"
#include "rnd.h"
#include "sanitise.h"
#include "trinity.h"
#include "utils.h"

#include "kernel/prctl.h"
#include "kernel/seccomp.h"
/* arm64 MTE store-only checking (added in 6.17) */
#ifndef PR_MTE_STORE_ONLY
#define PR_MTE_STORE_ONLY		(1UL << 19)
#endif
/* RISC-V pointer-masking tag length (added in 6.13) */
#ifndef PR_PMLEN_MASK
#define PR_PMLEN_MASK			(0x7fUL << 24)
#endif
/* PR_SCHED_CORE sub-commands and scope (added in 5.14) */
#ifndef PR_SCHED_CORE_GET
#define PR_SCHED_CORE_GET		0
#define PR_SCHED_CORE_CREATE		1
#define PR_SCHED_CORE_SHARE_TO		2
#define PR_SCHED_CORE_SHARE_FROM	3
#define PR_SCHED_CORE_MAX		4
#define PR_SCHED_CORE_SCOPE_THREAD		0
#define PR_SCHED_CORE_SCOPE_THREAD_GROUP	1
#define PR_SCHED_CORE_SCOPE_PROCESS_GROUP	2
#endif

/* Capabilities added after Linux 5.8/5.9 — guard for older build systems. */
#ifndef CAP_PERFMON
#define CAP_PERFMON		38
#endif
#ifndef CAP_BPF
#define CAP_BPF			39
#endif
#ifndef CAP_CHECKPOINT_RESTORE
#define CAP_CHECKPOINT_RESTORE	40
#endif

static unsigned long cfi_ops[] = {
	PR_CFI_ENABLE, PR_CFI_DISABLE, PR_CFI_LOCK,
};

static unsigned long cap_values[] = {
	CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH, CAP_FOWNER,
	CAP_FSETID, CAP_KILL, CAP_SETGID, CAP_SETUID,
	CAP_SETPCAP, CAP_LINUX_IMMUTABLE, CAP_NET_BIND_SERVICE, CAP_NET_BROADCAST,
	CAP_NET_ADMIN, CAP_NET_RAW, CAP_IPC_LOCK, CAP_IPC_OWNER,
	CAP_SYS_MODULE, CAP_SYS_RAWIO, CAP_SYS_CHROOT, CAP_SYS_PTRACE,
	CAP_SYS_PACCT, CAP_SYS_ADMIN, CAP_SYS_BOOT, CAP_SYS_NICE,
	CAP_SYS_RESOURCE, CAP_SYS_TIME, CAP_SYS_TTY_CONFIG, CAP_MKNOD,
	CAP_LEASE, CAP_AUDIT_WRITE, CAP_AUDIT_CONTROL, CAP_SETFCAP,
	CAP_MAC_OVERRIDE, CAP_MAC_ADMIN, CAP_SYSLOG, CAP_WAKE_ALARM,
	CAP_BLOCK_SUSPEND, CAP_AUDIT_READ, CAP_PERFMON, CAP_BPF,
	CAP_CHECKPOINT_RESTORE,
};

#ifdef USE_SECCOMP
static struct sock_fprog *do_set_seccomp(struct syscallrecord *rec)
{
	unsigned long *optval = NULL, __unused__ optlen = 0;

#ifdef USE_BPF
	/* prctl() gives a filter no listener. */
	bpf_gen_seccomp(&optval, &optlen, true);
#endif

	/*
	 * Pin mode to SECCOMP_MODE_FILTER (2), never SECCOMP_MODE_STRICT (1).
	 * Strict mode restricts the task to exactly four syscalls:
	 * read, write, _exit, and sigreturn.  The first syscall the fuzz
	 * child issues after a successful PR_SET_SECCOMP/STRICT -- the
	 * very next iteration of the fuzz loop -- is virtually certain
	 * to be forbidden, which causes the kernel to SIGKILL the child
	 * before the post handler can run.  This is the same self-break
	 * hazard that sanitise_set_syscall_user_dispatch() and
	 * sanitise_set_tsc() guard against by pinning their respective
	 * modes.  The strict-mode path stays reachable through
	 * seccomp(SECCOMP_SET_MODE_STRICT) in syscalls/process/seccomp.c.
	 */
	rec->a2 = SECCOMP_MODE_FILTER;
	rec->a3 = (unsigned long) optval;
	rec->a4 = 0;
	rec->a5 = 0;
	return (struct sock_fprog *) optval;
}
#else
static struct sock_fprog *do_set_seccomp(__unused__ struct syscallrecord *rec)
{
	return NULL;
}
#endif

static void sanitise_set_syscall_user_dispatch(struct syscallrecord *rec)
{
	/*
	 * Pin SUD to PR_SYS_DISPATCH_OFF.  ON installs a per-task
	 * selector that traps every syscall whose PC is outside
	 * [offset, offset+len) -- or inside the range with the
	 * selector byte != ALLOW -- to SIGSYS.  The generic
	 * arg-fill can land mode=PR_SYS_DISPATCH_ON via the
	 * boundary-value pool (which includes 1) paired with a
	 * writable selector address from get_writable_address()
	 * (one branch of gen_undefined_arg), at which point the
	 * next syscall the fuzz child issues -- libc PC, random
	 * range, random selector byte -- traps SIGSYS and the
	 * child dies before the post handler can run.  OFF mode
	 * requires offset/len/selector all zero per the kernel's
	 * task_set_syscall_user_dispatch input validation; pinning
	 * them keeps that input-validation path exercised without
	 * the ON-side self-break.
	 */
	rec->a2 = PR_SYS_DISPATCH_OFF;
	rec->a3 = 0;
	rec->a4 = 0;
	rec->a5 = 0;
}

static void sanitise_set_tsc(struct syscallrecord *rec)
{
	/*
	 * Pin TSC mode to PR_TSC_ENABLE.  The other legal value,
	 * PR_TSC_SIGSEGV (2), is reachable from the boundary-value
	 * pool the generic arg-fill draws from.  Landing it sets
	 * CR4.TSD on the task, after which any user-mode rdtsc /
	 * rdtscp raises #GP and the kernel turns it into SIGSEGV
	 * per the prctl ABI.  The fuzz child calls clock_gettime
	 * (CLOCK_MONOTONIC) from its inner loop and elsewhere;
	 * glibc 2.17+ routes that through the vDSO's
	 * __vdso_clock_gettime fast path, which reads the TSC in
	 * user mode.  A landed PR_TSC_SIGSEGV therefore SIGSEGV-
	 * kills the child on its next clock_gettime call, before
	 * the post handler can run, and the death is mis-
	 * attributed by the reaper.  Setting one's own TSC mode
	 * requires no capability, so the child's cap-clear does
	 * not defang this the way it does PR_SET_MM /
	 * PR_SET_SECUREBITS.  PR_TSC_ENABLE is the boot default
	 * and matches the task's initial state, so pinning it
	 * keeps the input-validation path exercised (the kernel
	 * still walks the legal-mode switch) without flipping the
	 * self-breaking bit.  Zero a3-a5; prctl ignores them for
	 * PR_SET_TSC but the kernel ABI reserves them for
	 * possible future use.
	 */
	rec->a2 = PR_TSC_ENABLE;
	rec->a3 = 0;
	rec->a4 = 0;
	rec->a5 = 0;
}

static void sanitise_set_shadow_stack_status(struct syscallrecord *rec)
{
	/*
	 * Pin shadow-stack status to 0 (all feature bits clear).
	 * The argument is a bitmask of PR_SHADOW_STACK_ENABLE
	 * (1<<0), PR_SHADOW_STACK_WRITE (1<<1) and
	 * PR_SHADOW_STACK_PUSH (1<<2); the generic arg-fill draws
	 * a2 from the boundary-value pool and from rnd_u64(), so
	 * any combination of those bits -- crucially the ENABLE
	 * bit -- is reachable.  Setting ENABLE installs a shadow
	 * stack for the calling thread and turns on CET CALL/RET
	 * enforcement: the very next RET checks SSP against the
	 * shadow copy, and trinity's own call frames -- pushed
	 * before the prctl returned -- have no matching shadow
	 * entries, so the child takes a control-protection
	 * exception (SIGSEGV with si_code=SEGV_CPERR on x86) on
	 * the first RET out of the syscall wrapper.  The WRITE
	 * and PUSH bits widen the attack surface further by
	 * exposing WRSS / shadow-stack-PUSH to userspace, both of
	 * which can scribble the shadow stack and produce the
	 * same self-break on a later RET.  Setting one's own
	 * shadow-stack status requires no capability, so the
	 * child's unconditional cap-clear does not defang this --
	 * same shape as the recent PR_SET_TSC and
	 * PR_SET_SYSCALL_USER_DISPATCH pins.  Zero is a legal
	 * argument (all features disabled, matching the task's
	 * initial state when CET is not in use) and exercises the
	 * kernel's input-validation path without flipping any
	 * self-breaking bit.  Zero a3-a5; prctl ignores them for
	 * this option but the ABI reserves them.
	 */
	rec->a2 = 0;
	rec->a3 = 0;
	rec->a4 = 0;
	rec->a5 = 0;
}

#ifdef PR_TAGGED_ADDR_ENABLE
static void sanitise_set_tagged_addr_ctrl(struct syscallrecord *rec)
{
	static const unsigned long tagged_addr_flags[] = {
		0,
		PR_TAGGED_ADDR_ENABLE,
		PR_TAGGED_ADDR_ENABLE | PR_MTE_TCF_SYNC,
		PR_TAGGED_ADDR_ENABLE | PR_MTE_TCF_ASYNC,
		PR_TAGGED_ADDR_ENABLE | PR_MTE_TCF_SYNC  | PR_MTE_TAG_MASK,
		PR_TAGGED_ADDR_ENABLE | PR_MTE_TCF_ASYNC | PR_MTE_TAG_MASK,
		PR_TAGGED_ADDR_ENABLE | PR_MTE_TCF_SYNC  | PR_MTE_STORE_ONLY,
		PR_TAGGED_ADDR_ENABLE | PR_MTE_TCF_ASYNC | PR_MTE_STORE_ONLY,
		PR_TAGGED_ADDR_ENABLE | (PR_PMLEN_MASK & (7UL << 24)),
	};
	rec->a2 = tagged_addr_flags[rnd_modulo_u32(ARRAY_SIZE(tagged_addr_flags))];
	/* prctl() refuses a non-zero arg3 to arg5. */
	rec->a3 = 0;
	rec->a4 = 0;
	rec->a5 = 0;
}
#endif

#ifdef PR_PAC_APIAKEY
static void sanitise_pac_set_enabled_keys(struct syscallrecord *rec)
{
	static const unsigned long pac_keys[] = {
		PR_PAC_APIAKEY, PR_PAC_APIBKEY, PR_PAC_APDAKEY,
		PR_PAC_APDBKEY, PR_PAC_APGAKEY,
	};
	unsigned long mask = 0;
	size_t i;

	for (i = 0; i < ARRAY_SIZE(pac_keys); i++)
		if (RAND_BOOL())
			mask |= pac_keys[i];
	rec->a2 = mask;
	rec->a3 = mask & rnd_u64();
}
#endif

static void sanitise_get_auxv(struct syscallrecord *rec)
{
	if (rec->a3 == 0 || rec->a3 > page_size)
		rec->a3 = page_size;
	avoid_shared_buffer_out(&rec->a2, rec->a3);
	/* prctl() refuses a non-zero arg4 or arg5. */
	rec->a4 = 0;
	rec->a5 = 0;
}

static void sanitise_sched_core(struct syscallrecord *rec)
{
	rec->a2 = rnd_modulo_u32(PR_SCHED_CORE_MAX); /* cmd: 0..3 */
	rec->a3 = 0;                                  /* pid: self */
	rec->a4 = rnd_modulo_u32(PR_SCHED_CORE_SCOPE_PROCESS_GROUP + 1); /* type: 0..2 */
	/* GET writes the cookie id as a u64, to an 8-byte-aligned address. */
	rec->a5 = (rec->a2 == PR_SCHED_CORE_GET)
		? (unsigned long)get_writable_address(sizeof(__u64))
		: 0;
}

static void sanitise_futex_hash(struct syscallrecord *rec)
{
	if (ONE_IN(2)) {
		rec->a2 = PR_FUTEX_HASH_GET_SLOTS;
		rec->a3 = 0;
	} else {
		rec->a2 = PR_FUTEX_HASH_SET_SLOTS;
		if (ONE_IN(256))
			rec->a3 = 0;                              /* global-hash: absorbing/irreversible per-mm; ONE_IN(256) keeps private-hash machinery alive */
		else if (ONE_IN(32))
			rec->a3 = 1;                              /* deliberate -EINVAL probe */
		else
			rec->a3 = 1u << (rnd_modulo_u32(8) + 1); /* valid: {2,4,...,256} */
		rec->a4 = 0;                              /* required to be 0 */
	}
}

static void sanitise_rseq_slice_extension(struct syscallrecord *rec)
{
	/*
	 * arg2: sub-command — GET (1), SET (2); 3 is out-of-range
	 * to keep the kernel's -EINVAL reject path covered.
	 * For SET, arg3 carries the feature flag
	 * (PR_RSEQ_SLICE_EXT_ENABLE = 0x01 to enable, 0 to
	 * disable).  GET and the reject draw require
	 * arg3-arg5 zero.
	 */
	static const unsigned long rseq_ext_cmds[] = {
		PR_RSEQ_SLICE_EXTENSION_GET, PR_RSEQ_SLICE_EXTENSION_SET, 3,
	};
	unsigned long rseq_cmd = RAND_ARRAY(rseq_ext_cmds);

	rec->a2 = rseq_cmd;
	rec->a3 = (rseq_cmd == PR_RSEQ_SLICE_EXTENSION_SET)
		? (RAND_BOOL() ? PR_RSEQ_SLICE_EXT_ENABLE : 0)
		: 0;
	rec->a4 = 0;
	rec->a5 = 0;
}

static void sanitise_timer_create_restore_ids(struct syscallrecord *rec)
{
	/*
	 * arg2: OFF (0), ON (1), GET (2); 3 is out-of-range to
	 * keep the kernel's -EINVAL reject path covered.
	 * arg3-arg5 must be zero — the kernel rejects non-zero
	 * trailing args with -EINVAL.
	 */
	static const unsigned long timer_restore_cmds[] = {
		PR_TIMER_CREATE_RESTORE_IDS_OFF,
		PR_TIMER_CREATE_RESTORE_IDS_ON,
		PR_TIMER_CREATE_RESTORE_IDS_GET,
		3,
	};
	rec->a2 = RAND_ARRAY(timer_restore_cmds);
	rec->a3 = 0;
	rec->a4 = 0;
	rec->a5 = 0;
}

/*
 * The bounds prctl_set_mm_map() overwrites, as the kernel holds them now:
 * /proc/self/stat's startcode, endcode and startstack (fields 26 to 28)
 * and start_data to env_end (45 to 51), and the brk that brk(0) returns.
 * False when the line cannot be read or is another task's.
 */
static bool current_mm_map(struct prctl_mm_map *map)
{
	unsigned long field[52];
	char buf[2048], *tok, *save;
	unsigned int n = 3;
	ssize_t len;
	int fd;

	fd = TEMP_FAILURE_RETRY(open("/proc/self/stat", O_RDONLY | O_CLOEXEC));
	if (fd < 0)
		return false;
	len = TEMP_FAILURE_RETRY(read(fd, buf, sizeof(buf) - 1));
	close(fd);
	if (len <= 0)
		return false;
	buf[len] = '\0';

	/* The comm field may hold ')' and spaces: field 3 starts after the
	 * last ')'. */
	tok = strrchr(buf, ')');
	if (tok == NULL || strtol(buf, NULL, 10) != getpid())
		return false;
	for (tok = strtok_r(tok + 1, " ", &save);
	     tok != NULL && n < ARRAY_SIZE(field);
	     tok = strtok_r(NULL, " ", &save))
		field[n++] = strtoul(tok, NULL, 10);
	if (n < ARRAY_SIZE(field))
		return false;

	memset(map, 0, sizeof(*map));
	map->start_code = field[26];
	map->end_code = field[27];
	map->start_stack = field[28];
	map->start_data = field[45];
	map->end_data = field[46];
	map->start_brk = field[47];
	map->brk = syscall(SYS_brk, 0);
	map->arg_start = field[48];
	map->arg_end = field[49];
	map->env_start = field[50];
	map->env_end = field[51];
	map->exe_fd = (__u32) -1;
	return true;
}

static void sanitise_set_mm(struct syscallrecord *rec)
{
	/*
	 * prctl_set_mm() tests CAP_SYS_RESOURCE in the initial namespace,
	 * which no child holds, for every sub-op but MAP and MAP_SIZE,
	 * which CONFIG_CHECKPOINT_RESTORE dispatches first; arg5 must be
	 * zero, and arg4 too for the rest.  A MAP that lands rewrites the
	 * mm's code, data, brk, stack, arg and env bounds, and a moved brk
	 * lets a later brk shrink unmap whatever lies above it, so MAP gets
	 * the bounds the mm has now.  One MAP in 16 swaps the code bounds,
	 * which validate_prctl_map_addr() refuses.
	 */
	unsigned int dice = rnd_modulo_u32(4);
	struct prctl_mm_map *map;

	rec->a4 = 0;
	rec->a5 = 0;
	if (dice == 0) {
		rec->a2 = RAND_RANGE(PR_SET_MM_START_CODE, PR_SET_MM_EXE_FILE);
		return;
	}
	if (dice > 1) {
		map = get_writable_address(sizeof(*map));
		if (map != NULL && current_mm_map(map)) {
			if (ONE_IN(16)) {
				__u64 code = map->start_code;

				map->start_code = map->end_code;
				map->end_code = code;
			}
			rec->a2 = PR_SET_MM_MAP;
			rec->a3 = (unsigned long) map;
			rec->a4 = sizeof(*map);
			return;
		}
	}
	rec->a2 = PR_SET_MM_MAP_SIZE;
	rec->a3 = (unsigned long) get_writable_address(sizeof(unsigned int));
}

/* strndup_user()'s limit on a VMA name, its NUL included. */
#define ANON_NAME_MAX	80

static void sanitise_set_vma(struct syscallrecord *rec)
{
	/*
	 * set_anon_vma_name() names a page-aligned range of anonymous VMAs
	 * (-EBADF on a file mapping, -ENOMEM on a hole) with a printable
	 * name under 80 bytes but for \ ` $ [ ], or clears it given NULL.
	 * heap_bounds_init() takes any writable private "[anon:...]" VMA
	 * for an allocator's, so only a shared pool mapping is named; with
	 * none to hand, or none a compat call reaches, the range is empty,
	 * which the kernel takes and acts on nothing.  1 is an out-of-range
	 * sub-op, and one name in 16 holds a character the kernel refuses,
	 * to keep its -EINVAL paths covered.
	 */
	static const char refused[] = "\\`$[]";
	struct map *map = get_map();
	unsigned int len, i;
	bool shared;
	char *name;

	rec->a2 = ONE_IN(16) ? 1 : PR_SET_VMA_ANON_NAME;
	rec->a3 = 0;
	rec->a4 = 0;
	shared = map != NULL && map->type != MMAPED_FILE &&
		 (map->flags & MAP_SHARED) && !map->holed &&
		 map->size >= page_size &&
		 (!rec->do32bit ||
		  (unsigned long) map->ptr + map->size <= (1UL << 32));
	if (shared) {
		unsigned long pages = map->size / page_size;
		unsigned long first = rnd_modulo_u64(pages);

		rec->a3 = (unsigned long) map->ptr + first * page_size;
		rec->a4 = (1 + rnd_modulo_u64(pages - first)) * page_size;
	}

	name = ONE_IN(4) ? NULL : get_writable_address(ANON_NAME_MAX);
	rec->a5 = (unsigned long) name;
	if (name == NULL)
		return;
	len = rnd_modulo_u32(ANON_NAME_MAX);
	for (i = 0; i < len; i++) {
		do
			name[i] = RAND_RANGE(0x20, 0x7e);
		while (strchr(refused, name[i]) != NULL);
	}
	if (len != 0 && ONE_IN(16))
		name[rnd_modulo_u32(len)] =
			refused[rnd_modulo_u32(sizeof(refused) - 1)];
	name[len] = '\0';
}

static void sanitise_mce_kill(struct syscallrecord *rec)
{
	/*
	 * CLEAR takes arg3 0 and SET one of LATE, EARLY or DEFAULT;
	 * arg4 and arg5 must be zero.  2 is an out-of-range command,
	 * to keep the kernel's -EINVAL reject path covered.
	 */
	static const unsigned long mce_kill_cmds[] = {
		PR_MCE_KILL_CLEAR, PR_MCE_KILL_SET, 2,
	};
	static const unsigned long mce_kill_policies[] = {
		PR_MCE_KILL_LATE, PR_MCE_KILL_EARLY, PR_MCE_KILL_DEFAULT,
	};

	rec->a2 = RAND_ARRAY(mce_kill_cmds);
	rec->a3 = (rec->a2 == PR_MCE_KILL_SET)
		? RAND_ARRAY(mce_kill_policies)
		: 0;
	rec->a4 = 0;
	rec->a5 = 0;
}

static void sanitise_set_thp_disable(struct syscallrecord *rec)
{
	/*
	 * arg2: bool 0 (re-enable THP) or 1 (disable THP).
	 * arg3: flags, only meaningful when disabling (arg2 != 0):
	 *   0                             normal disable,
	 *   PR_THP_DISABLE_EXCEPT_ADVISED (1<<1) keeps THP active
	 *   only for madvise(MADV_HUGEPAGE) regions; 4 is out-of-range
	 *   to cover the reject path.  Nonzero flags with arg2==0 are
	 *   rejected by the kernel, so arg3 must be 0 when re-enabling
	 *   THP.  arg4-arg5 must be zero.
	 */
	static const unsigned long thp_flags[] = {
		0, PR_THP_DISABLE_EXCEPT_ADVISED, 4,
	};
	rec->a2 = RAND_BOOL();
	rec->a3 = rec->a2 ? RAND_ARRAY(thp_flags) : 0;
	rec->a4 = 0;
	rec->a5 = 0;
}

/*
 * Shape the arguments for the drawn @option.  Returns the heap sock_fprog
 * a PR_SET_SECCOMP draw allocated, for the post_state snapshot.
 */
struct sock_fprog *sanitise_prctl_option(struct syscallrecord *rec,
					 int option)
{
	struct sock_fprog *bpf = NULL;

	switch (option) {
	case PR_SET_SECCOMP:
		bpf = do_set_seccomp(rec);
		break;

	case PR_CAPBSET_READ:
	case PR_CAPBSET_DROP:
		rec->a2 = RAND_ARRAY(cap_values);
		break;

	case PR_CAP_AMBIENT:
		/* cap_task_prctl() refuses a non-zero arg4 or arg5, and
		 * arg3 too for CLEAR_ALL. */
		rec->a2 = RAND_RANGE(PR_CAP_AMBIENT_IS_SET,
				     PR_CAP_AMBIENT_CLEAR_ALL);
		rec->a3 = (rec->a2 == PR_CAP_AMBIENT_CLEAR_ALL)
			? 0
			: RAND_ARRAY(cap_values);
		rec->a4 = 0;
		rec->a5 = 0;
		break;

	case PR_SET_CFI:
		rec->a2 = PR_CFI_BRANCH_LANDING_PADS;
		rec->a3 = RAND_ARRAY(cfi_ops);
		break;

	case PR_GET_CFI:
		/* The state lands in the unsigned long arg3 points at; a
		 * non-zero arg4 or arg5 is refused. */
		rec->a2 = PR_CFI_BRANCH_LANDING_PADS;
		avoid_shared_buffer_out(&rec->a3, sizeof(unsigned long));
		rec->a4 = 0;
		rec->a5 = 0;
		break;

	case PR_SET_TIMERSLACK:
		/* 0 means "use task default 50us"; values >0 set slack ns. */
		rec->a2 = RAND_RANGE(0, 1000000);
		break;

	case PR_SET_PDEATHSIG:
		/*
		 * The child armed SIGKILL (child_process()) so that it dies
		 * with the parent.  Any other signal, 0, SIGSTOP or one it
		 * ignores leaves it to the 16-op parent check, which a child
		 * asleep where alarm(1)'s SIGALRM cannot wake it never reaches.
		 * Re-arming SIGKILL is the one value that changes nothing.
		 */
		rec->a2 = SIGKILL;
		rec->a3 = rec->a4 = rec->a5 = 0;
		break;

	case PR_MCE_KILL:
		sanitise_mce_kill(rec);
		break;

	case PR_SET_MM:
		sanitise_set_mm(rec);
		break;

	case PR_SET_VMA:
		sanitise_set_vma(rec);
		break;

	case PR_SET_SYSCALL_USER_DISPATCH:
		sanitise_set_syscall_user_dispatch(rec);
		break;

	case PR_SET_TSC:
		sanitise_set_tsc(rec);
		break;

	case PR_SET_SHADOW_STACK_STATUS:
		sanitise_set_shadow_stack_status(rec);
		break;

	case PR_SET_NAME:
		/*
		 * Kernel reads up to 16 bytes from userspace and truncates.
		 * Leave content random; the kernel only validates the pointer.
		 */
		rec->a2 = (unsigned long) get_writable_address(16);
		break;

#ifdef PR_TAGGED_ADDR_ENABLE
	case PR_SET_TAGGED_ADDR_CTRL:
		sanitise_set_tagged_addr_ctrl(rec);
		break;
#endif

#ifdef PR_PAC_APIAKEY
	case PR_PAC_SET_ENABLED_KEYS:
		sanitise_pac_set_enabled_keys(rec);
		break;
#endif

#ifdef PR_SVE_VL_INHERIT
	case PR_SVE_SET_VL:
		/* legal vl: 16..8192 in steps of 16; with optional flags. */
		rec->a2 = (RAND_RANGE(1, 512) * 16) |
			  (RAND_BOOL() ? PR_SVE_VL_INHERIT : 0) |
			  (RAND_BOOL() ? PR_SVE_SET_VL_ONEXEC : 0);
		break;
#endif

#ifdef PR_SME_VL_INHERIT
	case PR_SME_SET_VL:
		rec->a2 = (RAND_RANGE(1, 512) * 16) |
			  (RAND_BOOL() ? PR_SME_VL_INHERIT : 0) |
			  (RAND_BOOL() ? PR_SME_SET_VL_ONEXEC : 0);
		break;
#endif

	case PR_GET_PDEATHSIG:
	case PR_GET_UNALIGN:
	case PR_GET_FPEMU:
	case PR_GET_FPEXC:
	case PR_GET_TSC:
	case PR_GET_ENDIAN:
	case PR_GET_CHILD_SUBREAPER:
		avoid_shared_buffer_out(&rec->a2, sizeof(int));
		break;

	case PR_GET_NAME:
		avoid_shared_buffer_out(&rec->a2, 16);
		break;

	case PR_GET_TID_ADDRESS:
	case PR_GET_SHADOW_STACK_STATUS:
		avoid_shared_buffer_out(&rec->a2, sizeof(unsigned long));
		/* PR_GET_SHADOW_STACK_STATUS refuses a non-zero arg3 to
		 * arg5; PR_GET_TID_ADDRESS reads none of them. */
		rec->a3 = 0;
		rec->a4 = 0;
		rec->a5 = 0;
		break;

	case PR_MCE_KILL_GET:
	case PR_GET_NO_NEW_PRIVS:
	case PR_PAC_GET_ENABLED_KEYS:
	case PR_GET_TAGGED_ADDR_CTRL:
	case PR_GET_MEMORY_MERGE:
		/* Each refuses a non-zero arg2 to arg5. */
		rec->a2 = 0;
		rec->a3 = 0;
		rec->a4 = 0;
		rec->a5 = 0;
		break;

	case PR_GET_SPECULATION_CTRL:
		/* arg2 names the mitigation: STORE_BYPASS, INDIRECT_BRANCH
		 * or L1D_FLUSH, and 3 none, which the kernel answers
		 * -ENODEV; a non-zero arg3 to arg5 is refused. */
		rec->a2 = rnd_modulo_u32(4);
		rec->a3 = 0;
		rec->a4 = 0;
		rec->a5 = 0;
		break;

	case PR_SET_MEMORY_MERGE:
		/* arg2 enables merging or turns it off; a non-zero arg3 to
		 * arg5 is refused. */
		rec->a2 = RAND_BOOL();
		rec->a3 = 0;
		rec->a4 = 0;
		rec->a5 = 0;
		break;

	case PR_LOCK_SHADOW_STACK_STATUS:
		/* arg2 is the features to lock; a non-zero arg3 to arg5 is
		 * refused. */
		rec->a3 = 0;
		rec->a4 = 0;
		rec->a5 = 0;
		break;

	case PR_GET_AUXV:
		sanitise_get_auxv(rec);
		break;

	case PR_SCHED_CORE:
		sanitise_sched_core(rec);
		break;

	case PR_FUTEX_HASH:
		sanitise_futex_hash(rec);
		break;

	case PR_RSEQ_SLICE_EXTENSION:
		sanitise_rseq_slice_extension(rec);
		break;

	case PR_TIMER_CREATE_RESTORE_IDS:
		sanitise_timer_create_restore_ids(rec);
		break;

	case PR_SET_THP_DISABLE:
		sanitise_set_thp_disable(rec);
		break;

	case PR_SET_PTRACER:
		/* yama_task_prctl(): 0 drops the caller's ptracer, ANY (or a
		 * 32-bit -1) lets any process trace it, and a pid names the
		 * one, -EINVAL for a pid with no task; arg3 to arg5 are
		 * ignored, and without Yama the call is -EINVAL. */
		switch (rnd_modulo_u32(4)) {
		case 0:	rec->a2 = 0; break;
		case 1:	rec->a2 = PR_SET_PTRACER_ANY; break;
		case 2:	rec->a2 = get_pid(); break;
		default: rec->a2 = rnd_u32(); break;
		}
		break;

	default:
		break;
	}

	return bpf;
}
