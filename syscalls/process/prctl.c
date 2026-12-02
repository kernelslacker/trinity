/*
 * SYSCALL_DEFINE5(prctl, int, option, unsigned long, arg2, unsigned long, arg3,
	 unsigned long, arg4, unsigned long, arg5)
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

#include "deferred-free.h"
#include "net.h"
#include "maps.h"
#include "random.h"
#include "rnd.h"
#include "sanitise.h"
#include "shm.h"
#include "trinity.h"
#include "utils.h"

#include "kernel/prctl.h"
#include "kernel/seccomp.h"
/* ARM SME vector length (added in 5.18) */
#ifndef PR_SME_SET_VL
#define PR_SME_SET_VL			63
#define PR_SME_GET_VL			64
#endif
/* RISC-V vector/cache control (added in 6.5-6.7) */
#ifndef PR_RISCV_V_SET_CONTROL
#define PR_RISCV_V_SET_CONTROL		69
#define PR_RISCV_V_GET_CONTROL		70
#define PR_RISCV_SET_ICACHE_FLUSH_CTX	71
#endif
/* PowerPC DEXCR (added in 6.6) */
#ifndef PR_PPC_GET_DEXCR
#define PR_PPC_GET_DEXCR		72
#define PR_PPC_SET_DEXCR		73
#endif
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

static unsigned long prctl_opts[] = {
	PR_SET_PDEATHSIG, PR_GET_PDEATHSIG, PR_GET_DUMPABLE, PR_SET_DUMPABLE,
	PR_GET_UNALIGN, PR_SET_UNALIGN, PR_GET_KEEPCAPS, PR_SET_KEEPCAPS,
	PR_GET_FPEMU, PR_SET_FPEMU, PR_GET_FPEXC, PR_SET_FPEXC,
	PR_GET_TIMING, PR_SET_TIMING, PR_SET_NAME, PR_GET_NAME,
	PR_GET_ENDIAN, PR_SET_ENDIAN, PR_GET_SECCOMP, PR_SET_SECCOMP,
	PR_CAPBSET_READ, PR_CAPBSET_DROP, PR_GET_TSC, PR_SET_TSC,
	PR_GET_SECUREBITS, PR_SET_SECUREBITS, PR_SET_TIMERSLACK, PR_GET_TIMERSLACK,
	PR_TASK_PERF_EVENTS_DISABLE, PR_TASK_PERF_EVENTS_ENABLE, PR_MCE_KILL, PR_MCE_KILL_GET,
	PR_SET_MM, PR_SET_CHILD_SUBREAPER, PR_GET_CHILD_SUBREAPER, PR_SET_NO_NEW_PRIVS,
	PR_GET_NO_NEW_PRIVS, PR_GET_TID_ADDRESS, PR_SET_THP_DISABLE, PR_GET_THP_DISABLE,
	PR_GET_SPECULATION_CTRL, PR_SET_SPECULATION_CTRL,
	PR_GET_FP_MODE, PR_SET_FP_MODE,
	PR_SVE_SET_VL, PR_SVE_GET_VL, PR_PAC_RESET_KEYS,
	PR_PAC_SET_ENABLED_KEYS, PR_PAC_GET_ENABLED_KEYS,
	PR_SME_SET_VL, PR_SME_GET_VL,
	PR_CAP_AMBIENT,
	PR_SET_TAGGED_ADDR_CTRL, PR_GET_TAGGED_ADDR_CTRL,
	PR_SET_IO_FLUSHER, PR_GET_IO_FLUSHER,
	PR_SET_SYSCALL_USER_DISPATCH, PR_SCHED_CORE,
	/*
	 * PR_SET_MDWE is intentionally omitted: MDWE is irreversible
	 * per-process and enforces W^X.  Once the long-lived fuzz child
	 * sets PR_MDWE_REFUSE_EXEC_GAIN on itself, trinity's deferred-free
	 * allocator can no longer mprotect its tracked arenas back to
	 * writable -- the next re-protect returns EACCES and the child
	 * SIGSEGVs.  PR_GET_MDWE is read-only and stays.
	 */
	PR_GET_MDWE,
	PR_SET_MEMORY_MERGE, PR_GET_MEMORY_MERGE,
	PR_GET_SHADOW_STACK_STATUS, PR_SET_SHADOW_STACK_STATUS, PR_LOCK_SHADOW_STACK_STATUS,
	PR_TIMER_CREATE_RESTORE_IDS, PR_FUTEX_HASH, PR_RSEQ_SLICE_EXTENSION,
	PR_GET_CFI, PR_SET_CFI,
	PR_RISCV_V_SET_CONTROL, PR_RISCV_V_GET_CONTROL, PR_RISCV_SET_ICACHE_FLUSH_CTX,
	PR_PPC_GET_DEXCR, PR_PPC_SET_DEXCR,
	PR_SET_VMA, PR_GET_AUXV,
	PR_SET_PTRACER,
};
#define NR_PRCTL_OPTS ARRAY_SIZE(prctl_opts)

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


/*
 * Snapshot of the dispatch option and the (PR_SET_SECCOMP-only) heap
 * sock_fprog the post handler reads, captured at sanitise time and
 * consumed by the post handler.  Lives in rec->post_state, a slot the
 * syscall ABI does not expose, so the post path is immune to a sibling
 * syscall scribbling rec->a1 (option) or rec->a3 (sock_fprog pointer)
 * between the syscall returning and the post handler running.  The old
 * post handler dispatched off rec->a1 directly: a flip to PR_SET_SECCOMP
 * from any other option would deref a NULL post_state's bpf->filter, and
 * a flip away from PR_SET_SECCOMP would leak the sock_fprog and its
 * filter; a flip to PR_SET_NO_NEW_PRIVS would fire the cred oracle on
 * an unrelated retval and report bogus divergences.
 */
#define PRCTL_POST_STATE_MAGIC	0x50524354UL	/* "PRCT" */
struct prctl_post_state {
	unsigned long magic;
	int option;
	struct sock_fprog *bpf;
	/*
	 * The arg2 the sanitiser built and, for PR_SET_NAME, the name it
	 * points at, truncated and NUL-terminated as the kernel stores it:
	 * the 1-in-20 SET/GET round trip compares the readback with a copy
	 * a scribble of the writable buffer cannot reach, on a call handed
	 * that buffer.  The scalar round trips compare with the arg2 the
	 * kernel was handed, which chain substitution or a RedQueen pin may
	 * have rewritten after the sanitiser drew its own.
	 */
	unsigned long set_arg;
	unsigned char set_name[16];
	/* A PR_FUTEX_HASH draw of SET_SLOTS with zero slots, the one call
	 * vet_final_prctl() lets reach the global hash. */
	bool global_hash;
	/* The struct a PR_SET_MM_MAP draw filled with the mm's bounds, the
	 * one vet_final_prctl() lets that sub-op read. */
	unsigned long mm_map;
	/* The range a PR_SET_VMA draw named, empty for none: the pages
	 * vet_final_prctl() holds a rewrite to. */
	unsigned long vma_start;
	unsigned long vma_len;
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
static struct sock_fprog *sanitise_prctl_option(struct syscallrecord *rec,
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
		rec->a2 = RAND_RANGE(0, _NSIG);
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

/*
 * Publish per-invocation REEXEC_OK for scalar-only prctl options
 * whose payload is a fixed-size scalar (int / bool / bitmask)
 * with no nested pointer chains, no INOUT / output buffers, no
 * shared-buffer relocation, and no bespoke deferred-free arm --
 * the post_state snapshot sanitise_prctl() registers is a
 * pure retval / stored-value readback oracle that stays coherent
 * across a CMP RedQueen re-exec (the SET is idempotent for these
 * scalar-only arms, and each dispatch's readback compares against
 * the arg2 its own dispatch-time shadow holds).  See include/syscall.h
 * REEXEC_OK for the safety contract and
 * random_syscall/dispatch-step.c:redqueen_reexec_step() for the gate
 * that consumes this bit -- the syscall entry lacks the static
 * REEXEC_SANITISE_OK because prctl multiplexes to pointer /
 * heap-carrying arms (PR_SET_NAME / PR_GET_NAME 16-byte comm
 * buffer, PR_SET_MM prctl_mm_map struct, PR_SET_VMA name
 * pointer, PR_SET_SECCOMP sock_fprog + bpf heap arm,
 * PR_GET_AUXV auxv out-buffer, PR_GET_TID_ADDRESS /
 * PR_GET_SHADOW_STACK_STATUS / PR_GET_CFI unsigned-long out-slot, and the
 * PR_GET_PDEATHSIG / PR_GET_UNALIGN / PR_GET_FPEMU /
 * PR_GET_FPEXC / PR_GET_TSC / PR_GET_ENDIAN /
 * PR_GET_CHILD_SUBREAPER family whose arg2 the sanitise arm
 * rewrote to a shared writable out-buffer whose content
 * mutates between the two re-execs) that cannot ride the gate.
 * Retval-only getters are safe here because the kernel writes
 * nothing user-visible outside the syscall return slot.
 */
static void prctl_mark_reexec_ok(struct syscallrecord *rec, int option)
{
	switch (option) {
	/*
	 * Pure scalar SETs.  Kernel reads the arg as an unsigned long
	 * without dereferencing any pointer.  PR_SET_TSC /
	 * PR_SET_SHADOW_STACK_STATUS / PR_SET_SYSCALL_USER_DISPATCH
	 * were pinned to safe/idempotent values by their sanitise arms
	 * in sanitise_prctl_option(); PR_SET_NO_NEW_PRIVS is a sticky
	 * one-way bit whose second SET is a no-op.
	 */
	case PR_SET_PDEATHSIG:
	case PR_SET_DUMPABLE:
	case PR_SET_UNALIGN:
	case PR_SET_KEEPCAPS:
	case PR_SET_FPEMU:
	case PR_SET_FPEXC:
	case PR_SET_TIMING:
	case PR_SET_ENDIAN:
	case PR_CAPBSET_DROP:
	case PR_SET_TSC:
	case PR_SET_SECUREBITS:
	case PR_SET_TIMERSLACK:
	case PR_TASK_PERF_EVENTS_DISABLE:
	case PR_TASK_PERF_EVENTS_ENABLE:
	case PR_MCE_KILL:
	case PR_SET_CHILD_SUBREAPER:
	case PR_SET_NO_NEW_PRIVS:
	case PR_SET_THP_DISABLE:
	case PR_SET_SPECULATION_CTRL:
	case PR_SET_FP_MODE:
	case PR_SVE_SET_VL:
	case PR_SME_SET_VL:
	case PR_PAC_RESET_KEYS:
	case PR_PAC_SET_ENABLED_KEYS:
	case PR_CAP_AMBIENT:
	case PR_SET_TAGGED_ADDR_CTRL:
	case PR_SET_IO_FLUSHER:
	case PR_SET_SYSCALL_USER_DISPATCH:
	case PR_SET_MEMORY_MERGE:
	case PR_SET_SHADOW_STACK_STATUS:
	case PR_LOCK_SHADOW_STACK_STATUS:
	case PR_TIMER_CREATE_RESTORE_IDS:
	case PR_RSEQ_SLICE_EXTENSION:
	case PR_SET_CFI:
	case PR_RISCV_V_SET_CONTROL:
	case PR_RISCV_SET_ICACHE_FLUSH_CTX:
	case PR_PPC_SET_DEXCR:
	case PR_SET_PTRACER:
	/*
	 * Retval-only GETs.  Kernel returns the value via the syscall
	 * return slot; nothing user-visible outside that slot changes.
	 * The PR_GET_* arms excluded above (PDEATHSIG / UNALIGN / FPEMU
	 * / FPEXC / TSC / ENDIAN / CHILD_SUBREAPER / NAME / TID_ADDRESS
	 * / SHADOW_STACK_STATUS / AUXV / CFI) all write via arg2, arg3
	 * or a wider out-buffer and are not in this list.
	 */
	case PR_GET_DUMPABLE:
	case PR_GET_KEEPCAPS:
	case PR_GET_TIMING:
	case PR_GET_SECUREBITS:
	case PR_GET_TIMERSLACK:
	case PR_MCE_KILL_GET:
	case PR_GET_NO_NEW_PRIVS:
	case PR_GET_THP_DISABLE:
	case PR_GET_SPECULATION_CTRL:
	case PR_GET_FP_MODE:
	case PR_SVE_GET_VL:
	case PR_SME_GET_VL:
	case PR_PAC_GET_ENABLED_KEYS:
	case PR_GET_TAGGED_ADDR_CTRL:
	case PR_GET_IO_FLUSHER:
	case PR_GET_SECCOMP:
	case PR_CAPBSET_READ:
	case PR_GET_MDWE:
	case PR_GET_MEMORY_MERGE:
	case PR_RISCV_V_GET_CONTROL:
	case PR_PPC_GET_DEXCR:
		rec->flags |= REEXEC_OK;
		break;
	default:
		break;
	}
}

/* We already got a generic_sanitise at this point */
static void sanitise_prctl(struct syscallrecord *rec)
{
	int option = prctl_opts[rnd_modulo_u32(NR_PRCTL_OPTS)];
	struct sock_fprog *bpf;

	rec->post_state = 0;
	rec->a1 = option;

	bpf = sanitise_prctl_option(rec, option);

	/*
	 * Options with post-handler work get a snapshot of the option (and
	 * the heap sock_fprog, for PR_SET_SECCOMP) so the post path can
	 * dispatch off snap->option (immune to a sibling scribble of
	 * rec->a1) and read bpf from snap->bpf (immune to a scribble of
	 * rec->a3).  Two SET options have side-effects to handle:
	 * PR_SET_SECCOMP frees the heap sock_fprog and PR_SET_NO_NEW_PRIVS
	 * runs the sticky-flag oracle.  The PR_GET_* family below carries
	 * per-option STRONG-VAL retval bounds: each getter has a tight ABI
	 * (a single bit, a small enum, a sub-byte bitmask) that is much
	 * narrower than the generic 64-bit return slot, and any value
	 * outside the listed set on the success path is a corruption shape
	 * worth catching (a -errno leak, a sign-extension tear, a torn read
	 * of the source field, or a dispatch into the wrong getter).
	 * The PR_SET_MM and PR_SET_VMA snaps have no post-handler work; they
	 * carry a MAP draw's struct and the range a draw named for
	 * vet_final_prctl().
	 * Options with no post-handler work skip the snap entirely -- their
	 * post path is empty and a sibling-induced flip into them simply
	 * returns early on snap == NULL.  The magic stamp and the
	 * post_state_register() call stay in this body rather than a helper:
	 * post-state-ownership.sh audits the .sanitise handler's own body
	 * for the pair.
	 */
	switch (option) {
	case PR_FUTEX_HASH:
	case PR_SET_MM:
	case PR_SET_VMA:
	case PR_SET_SECCOMP:
	case PR_SET_NO_NEW_PRIVS:
	case PR_SET_NAME:
	case PR_SET_DUMPABLE:
	case PR_SET_KEEPCAPS:
	case PR_SET_PDEATHSIG:
	case PR_GET_PDEATHSIG:
	case PR_GET_KEEPCAPS:
	case PR_GET_DUMPABLE:
	case PR_GET_NAME:
	case PR_GET_NO_NEW_PRIVS:
	case PR_CAPBSET_READ:
	case PR_GET_TIMING:
	case PR_GET_FPEXC:
	case PR_GET_FPEMU:
	case PR_GET_TSC:
	case PR_GET_THP_DISABLE:
	case PR_GET_CHILD_SUBREAPER:
	case PR_GET_SECCOMP: {
		struct prctl_post_state *snap = zmalloc_tracked(sizeof(*snap));

		snap->magic = PRCTL_POST_STATE_MAGIC;
		snap->option = option;
		snap->bpf = bpf;
		snap->set_arg = rec->a2;
		snap->global_hash = option == PR_FUTEX_HASH &&
				    rec->a2 == PR_FUTEX_HASH_SET_SLOTS &&
				    (unsigned int) rec->a3 == 0;
		snap->mm_map = (option == PR_SET_MM &&
				rec->a2 == PR_SET_MM_MAP) ? rec->a3 : 0;
		snap->vma_start = option == PR_SET_VMA ? rec->a3 : 0;
		snap->vma_len = option == PR_SET_VMA ? rec->a4 : 0;
		if (option == PR_SET_NAME && rec->a2 != 0) {
			const unsigned char *src =
				(const unsigned char *) rec->a2;
			size_t i;

			/*
			 * Mirror what the kernel stores in task->comm:
			 * copy bytes until first NUL or 15 chars, then
			 * NUL-terminate.  zmalloc_tracked already zeroed
			 * the trailing bytes.
			 */
			for (i = 0; i < 15; i++) {
				snap->set_name[i] = src[i];
				if (src[i] == '\0')
					break;
			}
		}
		rec->post_state = (unsigned long) snap;
		post_state_register(snap);
		break;
	}
	default:
		break;
	}

	prctl_mark_reexec_ok(rec, option);
}

/*
 * The sanitiser draws the option from prctl_opts, which leaves out
 * PR_SET_MDWE, and draws a PR_FUTEX_HASH_SET_SLOTS of zero slots, which
 * pins the mm to the global hash for good, one time in 256.  A
 * PR_SET_MM_MAP rewrites the mm's bounds from the struct arg3 points at,
 * which the sanitiser fills with the ones it has, and it names only the
 * pages of a shared pool mapping with PR_SET_VMA.  Chain substitution and
 * a RedQueen pin write after it, so hold the final slots to an option it
 * draws, to a zero slot count only where its snapshot says it drew one,
 * to a MAP only on the struct the snapshot names, since read from
 * anywhere else it could move brk, and to a PR_SET_VMA acting on pages
 * only within the range its draw named, since anywhere else it could
 * label a private mapping or clear an allocator's label, both of which
 * heap_bounds_init() reads.  The kernel reads the option, and
 * PR_SET_MM's sub-op, as an int and the slot count as an unsigned int.
 */
static int vet_final_prctl(struct syscallrecord *rec,
			   const struct syscallentry *entry)
{
	const struct prctl_post_state *snap =
		(const struct prctl_post_state *) rec->post_state;
	int option = (int) rec->a1;
	bool global_hash, mm_map, vma, held;
	struct page_span pages;
	unsigned int i;

	for (i = 0; i < NR_PRCTL_OPTS; i++) {
		if ((int) prctl_opts[i] == option)
			break;
	}
	if (i == NR_PRCTL_OPTS)
		goto refuse;

	global_hash = option == PR_FUTEX_HASH &&
		      rec->a2 == PR_FUTEX_HASH_SET_SLOTS &&
		      rec->a4 == 0 && (unsigned int) rec->a3 == 0;
	mm_map = option == PR_SET_MM && (int) rec->a2 == PR_SET_MM_MAP;
	vma = option == PR_SET_VMA &&
	      map_range_pages(rec->a3, rec->a4, rec->do32bit, false, &pages);
	if (!global_hash && !mm_map && !vma)
		return 0;
	if (is_corrupt_ptr_shape(snap) || !post_state_is_owned(snap) ||
	    snap->magic != PRCTL_POST_STATE_MAGIC)
		goto refuse;
	if (global_hash)
		held = snap->global_hash;
	else if (mm_map)
		held = snap->mm_map != 0 && snap->mm_map == rec->a3;
	else
		held = page_span_inside(&pages, snap->vma_start,
					snap->vma_len);
	if (held)
		return 0;

refuse:
	outputerr("arg-coupling: %s rejected: a rewrite reached a state the sanitiser keeps out\n",
		  entry->name);
	return -1;
}

static void post_set_seccomp(struct prctl_post_state *snap)
{
	struct sock_fprog *bpf = snap->bpf;

	if (bpf == NULL)
		return;

	/*
	 * Wrapper-side gate before reading bpf->filter:
	 * looks_like_corrupted_ptr() above is shape-only
	 * (heap-band + alignment), so a heap-shaped but
	 * unmapped snap->bpf survives and the bpf->filter
	 * read here would fault the post handler before the
	 * inner-free dispatch ever runs.  Require the
	 * wrapper to be a tracked allocation (one we
	 * produced via do_set_seccomp) or readable for a
	 * sock_fprog-sized window.  When neither holds,
	 * skip the inner-free dispatch; the outer wrapper
	 * still enqueues.  Mirrors the bpf_free_filter()
	 * inner-filter gate.
	 *
	 * Inner-filter free is alloc_track_lookup()-gated
	 * and routed through deferred_free_enqueue() rather
	 * than a shape-only gate + direct free().  A
	 * scribbled bpf->filter that aliases a chunk
	 * admitted to the deferred ring by another site
	 * passes any shape check (the alias is a valid
	 * aligned heap address) but misses the ownership
	 * check -- ring admission drained the chunk from
	 * alloc_track -- so the inner free is skipped.  A
	 * shape-only gate would have landed an out-of-band
	 * free on the ring-pinned chunk, and the original
	 * site's later ring_evict_oldest_safe would surface
	 * as an ASAN bad-free.  Mirrors bpf_free_filter()
	 * and syscalls/bpf.c BPF_PROG_LOAD eBPF cleanup.
	 */
	if (alloc_track_lookup(bpf) ||
	    range_readable_user(bpf, sizeof(struct sock_fprog))) {
		if (bpf->filter != NULL &&
		    alloc_track_lookup(bpf->filter))
			deferred_free_enqueue(bpf->filter);
	}
	deferred_free_enqueue(bpf);
}

static void post_set_no_new_privs(unsigned long retval)
{
	long got;

	/*
	 * Oracle: PR_SET_NO_NEW_PRIVS is sticky and one-way.  After a
	 * successful set the read-back via PR_GET_NO_NEW_PRIVS must
	 * return 1.  A different value is silent corruption of a
	 * security-critical task flag — this is the bit that gates
	 * suid-binary execve and seccomp filter installation.
	 */
	if ((long) retval != 0)
		return;
	if (!ONE_IN(20))
		return;
	got = prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
	if (got != 1) {
		output(0, "cred oracle: prctl(PR_SET_NO_NEW_PRIVS) "
		       "succeeded but PR_GET_NO_NEW_PRIVS=%ld\n", got);
		__atomic_add_fetch(&shm->stats.oracle.cred_oracle_anomalies, 1,
				   __ATOMIC_RELAXED);
	}
}

static void post_set_name(struct syscallrecord *rec,
			  const struct prctl_post_state *snap,
			  unsigned long retval)
{
	/*
	 * Oracle: PR_SET_NAME stores into task->comm; PR_GET_NAME
	 * reads it back.  Compare against the byte snapshot we took
	 * at sanitise time -- not the userspace buffer at rec->a2,
	 * which a sibling thread may have scribbled between the SET
	 * and the readback.  The snapshot is of the buffer the
	 * sanitiser built, and says nothing of a name the kernel
	 * read from another.
	 */
	char readback[16] = { 0 };

	if ((long) retval != 0)
		return;
	if (!ONE_IN(20))
		return;
	if (get_arg_snapshot(rec, 2) != snap->set_arg)
		return;
	if (prctl(PR_GET_NAME, (unsigned long) readback, 0, 0, 0) != 0)
		return;
	if (strncmp(readback, (const char *) snap->set_name, 16) != 0) {
		output(0, "cred oracle: prctl(PR_SET_NAME) succeeded "
		       "but PR_GET_NAME readback differs from snapshot\n");
		__atomic_add_fetch(&shm->stats.oracle.cred_oracle_anomalies, 1,
				   __ATOMIC_RELAXED);
	}
}

static void post_set_dumpable(struct syscallrecord *rec, unsigned long retval)
{
	unsigned long arg2;
	long got;

	/*
	 * Oracle: PR_SET_DUMPABLE only accepts SUID_DUMP_DISABLE (0)
	 * or SUID_DUMP_USER (1); a successful SET means the kernel
	 * stored that value.  PR_GET_DUMPABLE must read it back.
	 */
	if ((long) retval != 0)
		return;
	if (!ONE_IN(20))
		return;
	got = prctl(PR_GET_DUMPABLE, 0, 0, 0, 0);
	arg2 = get_arg_snapshot(rec, 2);
	if ((unsigned long) got != arg2) {
		output(0, "cred oracle: prctl(PR_SET_DUMPABLE %lu) "
		       "succeeded but PR_GET_DUMPABLE=%ld\n",
		       arg2, got);
		__atomic_add_fetch(&shm->stats.oracle.cred_oracle_anomalies, 1,
				   __ATOMIC_RELAXED);
	}
}

static void post_set_keepcaps(struct syscallrecord *rec, unsigned long retval)
{
	unsigned long arg2;
	long got;

	/*
	 * Oracle: PR_SET_KEEPCAPS only accepts 0 or 1.  A successful
	 * SET means the kernel stored that single bit;
	 * PR_GET_KEEPCAPS must read it back.
	 */
	if ((long) retval != 0)
		return;
	if (!ONE_IN(20))
		return;
	got = prctl(PR_GET_KEEPCAPS, 0, 0, 0, 0);
	arg2 = get_arg_snapshot(rec, 2);
	if ((unsigned long) got != arg2) {
		output(0, "cred oracle: prctl(PR_SET_KEEPCAPS %lu) "
		       "succeeded but PR_GET_KEEPCAPS=%ld\n",
		       arg2, got);
		__atomic_add_fetch(&shm->stats.oracle.cred_oracle_anomalies, 1,
				   __ATOMIC_RELAXED);
	}
}

static void post_set_pdeathsig(struct syscallrecord *rec,
			       unsigned long retval)
{
	/*
	 * Oracle: PR_SET_PDEATHSIG accepts 0 or a valid signal
	 * number.  PR_GET_PDEATHSIG writes the stored value to the
	 * int* at arg2; compare against the arg2 the SET was handed.
	 */
	unsigned long arg2;
	int sig = -1;

	if ((long) retval != 0)
		return;
	if (!ONE_IN(20))
		return;
	if (prctl(PR_GET_PDEATHSIG, (unsigned long) &sig, 0, 0, 0) != 0)
		return;
	arg2 = get_arg_snapshot(rec, 2);
	if ((unsigned long) sig != arg2) {
		output(0, "cred oracle: prctl(PR_SET_PDEATHSIG %lu) "
		       "succeeded but PR_GET_PDEATHSIG=%d\n",
		       arg2, sig);
		__atomic_add_fetch(&shm->stats.oracle.cred_oracle_anomalies, 1,
				   __ATOMIC_RELAXED);
	}
}

static void post_get_pdeathsig(struct syscallrecord *rec, unsigned long retval)
{
	/*
	 * Kernel ABI: writes the parent-death signal number to the
	 * out-arg at arg2; the syscall return slot itself is just
	 * 0/-1.  Anything else on the return path is a -errno leak
	 * or a copy_to_user retval tear bleeding into the slot.
	 */
	if (retval != 0 && retval != (unsigned long)-1L) {
		output(0, "post_prctl: rejected PR_GET_PDEATHSIG retval 0x%lx outside {0, -1}\n",
		       retval);
		post_handler_corrupt_ptr_bump(rec, NULL);
	}
}

static void post_get_keepcaps(struct syscallrecord *rec, unsigned long retval)
{
	/*
	 * Kernel ABI: returns task->keep_capabilities — a single bit,
	 * value 0 or 1.  A larger value is a torn read of the cred
	 * flags word or a dispatch into the wrong getter.
	 */
	if (retval > 1UL && retval != (unsigned long)-1L) {
		output(0, "post_prctl: rejected PR_GET_KEEPCAPS retval 0x%lx outside {0, 1, -1}\n",
		       retval);
		post_handler_corrupt_ptr_bump(rec, NULL);
	}
}

static void post_get_dumpable(struct syscallrecord *rec, unsigned long retval)
{
	/*
	 * Kernel ABI: returns mm->flags & MMF_DUMPABLE_MASK — value 0
	 * (SUID_DUMP_DISABLE), 1 (SUID_DUMP_USER) or 2 (SUID_DUMP_ROOT).
	 * A larger value is a torn read of mm_struct->flags or a leak
	 * of the upper MMF_* bits past the dumpable mask.
	 */
	if (retval > 2UL && retval != (unsigned long)-1L) {
		output(0, "post_prctl: rejected PR_GET_DUMPABLE retval 0x%lx outside {0, 1, 2, -1}\n",
		       retval);
		post_handler_corrupt_ptr_bump(rec, NULL);
	}
}

static void post_get_name(struct syscallrecord *rec, unsigned long retval)
{
	/*
	 * Kernel ABI: copies task->comm into the out-arg at arg2; the
	 * return slot is just 0/-1.  Anything else on the return path
	 * is a -errno leak or a bytes-copied count bleeding into the
	 * slot from a wrong copy_to_user dispatch.
	 */
	if (retval != 0 && retval != (unsigned long)-1L) {
		output(0, "post_prctl: rejected PR_GET_NAME retval 0x%lx outside {0, -1}\n",
		       retval);
		post_handler_corrupt_ptr_bump(rec, NULL);
	}
}

static void post_get_no_new_privs(struct syscallrecord *rec, unsigned long retval)
{
	/*
	 * Kernel ABI: returns task->no_new_privs — a single bit,
	 * value 0 or 1.  A larger value is silent corruption of a
	 * security-critical task flag (suid-binary execve gating).
	 */
	if (retval > 1UL && retval != (unsigned long)-1L) {
		output(0, "post_prctl: rejected PR_GET_NO_NEW_PRIVS retval 0x%lx outside {0, 1, -1}\n",
		       retval);
		post_handler_corrupt_ptr_bump(rec, NULL);
	}
}

static void post_capbset_read(struct syscallrecord *rec, unsigned long retval)
{
	/*
	 * Kernel ABI: returns whether the queried capability bit is
	 * set in cred->cap_bset — value 0 or 1.  A larger value is a
	 * torn read of the kernel_cap_t bitmask or a leak of the
	 * underlying word past the queried bit.
	 */
	if (retval > 1UL && retval != (unsigned long)-1L) {
		output(0, "post_prctl: rejected PR_CAPBSET_READ retval 0x%lx outside {0, 1, -1}\n",
		       retval);
		post_handler_corrupt_ptr_bump(rec, NULL);
	}
}

static void post_get_timing(struct syscallrecord *rec, unsigned long retval)
{
	/*
	 * Kernel ABI: returns one of PR_TIMING_STATISTICAL (0) or
	 * PR_TIMING_TIMESTAMP (1).  Anything else is a torn read of
	 * the timing mode or a dispatch into the wrong getter.
	 */
	if (retval > 1UL && retval != (unsigned long)-1L) {
		output(0, "post_prctl: rejected PR_GET_TIMING retval 0x%lx outside {STATISTICAL, TIMESTAMP, -1}\n",
		       retval);
		post_handler_corrupt_ptr_bump(rec, NULL);
	}
}

static void post_get_fp_exc_emu(struct syscallrecord *rec, unsigned long retval)
{
	/*
	 * Kernel ABI (PowerPC): returns a small bitmask of
	 * PR_FP_EXC_* / PR_FP_EMU_* flags, all of which fit in a byte.
	 * Anything above 0xff is a sign-extension tear or a leak of
	 * upper bits from the source field.
	 */
	if (retval > 0xffUL && retval != (unsigned long)-1L) {
		output(0, "post_prctl: rejected PR_GET_FP{EXC,EMU} retval 0x%lx above byte-wide bitmask\n",
		       retval);
		post_handler_corrupt_ptr_bump(rec, NULL);
	}
}

static void post_get_tsc(struct syscallrecord *rec, unsigned long retval)
{
	unsigned int mode;

	/*
	 * Kernel ABI (x86, arm64): returns 0 and stores the mode through
	 * arg2 -- PR_TSC_ENABLE (1) or PR_TSC_SIGSEGV (2) -- with
	 * put_user() in get_tsc_mode(); every other architecture returns
	 * -EINVAL.  Any other value in the return slot is a -errno leak
	 * or a dispatch into the wrong getter.
	 */
	if (retval != 0UL && retval != (unsigned long)-1L) {
		output(0, "post_prctl: rejected PR_GET_TSC retval 0x%lx outside {0, -1}\n",
		       retval);
		post_handler_corrupt_ptr_bump(rec, NULL);
		return;
	}
	if (retval != 0UL)
		return;

	/*
	 * Judge the mode where the kernel put it, through the arg2 it was
	 * handed; a buffer outside trinity's tracked regions drops the
	 * sample.  Any mode but the two above is a torn read of
	 * thread->flags or a scribbled buffer.
	 */
	if (!post_snapshot_or_skip(&mode,
				   (const void *) get_arg_snapshot(rec, 2),
				   sizeof(mode)))
		return;
	if (mode != PR_TSC_ENABLE && mode != PR_TSC_SIGSEGV) {
		output(0, "post_prctl: rejected PR_GET_TSC mode %u outside {ENABLE, SIGSEGV}\n",
		       mode);
		post_handler_corrupt_ptr_bump(rec, NULL);
	}
}

static void post_get_thp_disable(struct syscallrecord *rec, unsigned long retval)
{
	/*
	 * Kernel ABI: returns 0 when THP is not disabled, 1 when it is
	 * disabled completely, and 1 | PR_THP_DISABLE_EXCEPT_ADVISED when
	 * it is disabled except for madvise()d regions
	 * (prctl_get_thp_disable()).  Anything else is a torn read of
	 * mm_struct->flags or a leak of adjacent MMF_* bits past the
	 * THP-disable mask.
	 */
	if (retval != 0UL && retval != 1UL &&
	    retval != (1UL | PR_THP_DISABLE_EXCEPT_ADVISED) &&
	    retval != (unsigned long)-1L) {
		output(0, "post_prctl: rejected PR_GET_THP_DISABLE retval 0x%lx outside {0, 1, 1|EXCEPT_ADVISED, -1}\n",
		       retval);
		post_handler_corrupt_ptr_bump(rec, NULL);
	}
}

static void post_get_child_subreaper(struct syscallrecord *rec, unsigned long retval)
{
	/*
	 * Kernel ABI: returns task->signal->is_child_subreaper -- a
	 * single bit, value 0 or 1.  A larger value is a torn read
	 * of signal_struct or a dispatch into the wrong getter.
	 */
	if (retval > 1UL && retval != (unsigned long)-1L) {
		output(0, "post_prctl: rejected PR_GET_CHILD_SUBREAPER retval 0x%lx outside {0, 1, -1}\n",
		       retval);
		post_handler_corrupt_ptr_bump(rec, NULL);
	}
}

static void post_get_seccomp(struct syscallrecord *rec, unsigned long retval)
{
	/*
	 * Kernel ABI: returns task->seccomp.mode -- one of
	 * SECCOMP_MODE_DISABLED (0), SECCOMP_MODE_STRICT (1) or
	 * SECCOMP_MODE_FILTER (2).  A larger value is silent
	 * corruption of a security-critical task field that gates
	 * filter installation and syscall dispatch.
	 */
	if (retval > 2UL && retval != (unsigned long)-1L) {
		output(0, "post_prctl: rejected PR_GET_SECCOMP retval 0x%lx outside {DISABLED, STRICT, FILTER, -1}\n",
		       retval);
		post_handler_corrupt_ptr_bump(rec, NULL);
	}
}

static void post_futex_hash(struct syscallrecord *rec, unsigned long retval)
{
	/*
	 * PR_FUTEX_HASH_SET_SLOTS(0) pivots the mm to the global
	 * hash — an absorbing, irreversible per-mm state.  Once
	 * landed, every subsequent SET_SLOTS from this mm returns
	 * -EBUSY (kernel/futex/core.c:1832-1841).  Count those hits
	 * so the absorbing-state cliff shows up in run stats.
	 *
	 * Trinity uses glibc wrappers: on failure rec->retval is
	 * (unsigned long)-1L and the errno lives in rec->errno_post.
	 * The old check '(long)retval == -EBUSY' (== -16) could never
	 * match, making this counter permanently zero.
	 */
	if (get_arg_snapshot(rec, 2) == PR_FUTEX_HASH_SET_SLOTS &&
	    (long)retval == -1L && rec->errno_post == EBUSY)
		__atomic_add_fetch(
			&shm->stats.prctl_futex_hash.set_slots_ebusy,
			1, __ATOMIC_RELAXED);
}

static void post_prctl(struct syscallrecord *rec)
{
	struct prctl_post_state *snap = (struct prctl_post_state *) rec->post_state;
	unsigned long retval;

	rec->a3 = 0;

	if (snap == NULL)
		return;

	/*
	 * post_state is private to the post handler, but the whole
	 * syscallrecord can still be wholesale-stomped, so guard the
	 * snapshot pointer before dereferencing it.
	 */
	if (looks_like_corrupted_ptr(rec, snap)) {
		outputerr("post_prctl: rejected suspicious post_state=%p (pid-scribbled?)\n",
			  snap);
		rec->post_state = 0;
		return;
	}

	/*
	 * Magic-cookie check: snap survived the heap-shape gate but a
	 * sibling scribble of rec->post_state with a heap-shaped pointer
	 * to a foreign allocation would let the wrong bytes pose as a
	 * prctl_post_state.  A cookie mismatch means snap does not point
	 * at our struct -- abandon rather than dispatch off snap->option
	 * (which steers into the PR_SET_SECCOMP bpf->filter free path and
	 * the per-PR_GET_* strong-val retval bound checks) or free()
	 * snap->bpf as a sock_fprog.
	 */
	/*
	 * Ownership-table check: shape passed but the magic cookie only
	 * proves "looks like struct prctl_post_state", not "is the snapshot
	 * we produced for this attempt".  A sibling scribble that redirects
	 * rec->post_state at a stale same-type snap still resident on the
	 * deferred-free queue carries the matching cookie by construction,
	 * so a cookie-only gate would trust it and dispatch off snap->option
	 * -- driving the PR_SET_SECCOMP arm into tracked_free_now() on an
	 * attacker-influenced bpf->filter (an arbitrary free on a tracking-
	 * table miss).  sanitise_prctl() registers each snap in the post_state
	 * ownership table immediately after the rec->post_state assignment;
	 * a value that fails the lookup is not the live snap for this record
	 * and must not be dereferenced.  Mirrors execve.c / pipe.c.  Bail
	 * without freeing -- the pointer is suspect.
	 */
	if (!post_state_is_owned(snap)) {
		outputerr("post_prctl: rejected post_state=%p not in ownership "
			  "table (post_state-redirected?)\n", snap);
		post_handler_corrupt_ptr_bump(rec, NULL);
		rec->post_state = 0;
		return;
	}

	if (snap->magic != PRCTL_POST_STATE_MAGIC) {
		outputerr("post_prctl: rejected snap with bad magic 0x%lx "
			  "(post_state-stomped to foreign allocation?)\n",
			  snap->magic);
		post_handler_corrupt_ptr_bump(rec, NULL);
		rec->post_state = 0;
		return;
	}

	/*
	 * Defense in depth: if something corrupted the snapshot itself,
	 * the inner bpf pointer may no longer reference our heap
	 * allocation.  NULL is a legitimate value here (PR_SET_NO_NEW_PRIVS
	 * does not allocate), so only flag a non-NULL value that fails
	 * the heuristic.  Leak rather than hand garbage to free().
	 */
	if (snap->bpf != NULL && looks_like_corrupted_ptr(rec, snap->bpf)) {
		outputerr("post_prctl: rejected suspicious snap bpf=%p (post_state-scribbled?)\n",
			  snap->bpf);
		post_state_release(rec, snap);
		return;
	}

	retval = rec->retval;

	/*
	 * Chain substitution or a RedQueen pin may have handed the kernel
	 * another option than the one the snapshot was built for: free the
	 * sock_fprog the sanitiser built, but judge nothing, as every arm
	 * below reads back or bounds what its own option does.
	 */
	if ((int) get_arg_snapshot(rec, 1) != snap->option) {
		post_set_seccomp(snap);
		post_state_release(rec, snap);
		return;
	}

	switch (snap->option) {
	case PR_FUTEX_HASH:
		post_futex_hash(rec, retval);
		break;
	case PR_SET_SECCOMP:
		if (retval == 0)
			seccomp_own_filter = true;
		post_set_seccomp(snap);
		break;
	case PR_SET_NO_NEW_PRIVS:
		post_set_no_new_privs(retval);
		break;
	case PR_SET_NAME:
		post_set_name(rec, snap, retval);
		break;
	case PR_SET_DUMPABLE:
		post_set_dumpable(rec, retval);
		break;
	case PR_SET_KEEPCAPS:
		post_set_keepcaps(rec, retval);
		break;
	case PR_SET_PDEATHSIG:
		post_set_pdeathsig(rec, retval);
		break;
	case PR_GET_PDEATHSIG:
		post_get_pdeathsig(rec, retval);
		break;
	case PR_GET_KEEPCAPS:
		post_get_keepcaps(rec, retval);
		break;
	case PR_GET_DUMPABLE:
		post_get_dumpable(rec, retval);
		break;
	case PR_GET_NAME:
		post_get_name(rec, retval);
		break;
	case PR_GET_NO_NEW_PRIVS:
		post_get_no_new_privs(rec, retval);
		break;
	case PR_CAPBSET_READ:
		post_capbset_read(rec, retval);
		break;
	case PR_GET_TIMING:
		post_get_timing(rec, retval);
		break;
	case PR_GET_FPEXC:
	case PR_GET_FPEMU:
		post_get_fp_exc_emu(rec, retval);
		break;
	case PR_GET_TSC:
		post_get_tsc(rec, retval);
		break;
	case PR_GET_THP_DISABLE:
		post_get_thp_disable(rec, retval);
		break;
	case PR_GET_CHILD_SUBREAPER:
		post_get_child_subreaper(rec, retval);
		break;
	case PR_GET_SECCOMP:
		post_get_seccomp(rec, retval);
		break;
	}

	post_state_release(rec, snap);
}

struct syscallentry syscall_prctl = {
	.name = "prctl",
	.group = GROUP_PROCESS,
	.num_args = 5,
	.argtype = { [0] = ARG_OP },
	.argname = { [0] = "option", [1] = "arg2", [2] = "arg3", [3] = "arg4", [4] = "arg5" },
	.arg_params[0].list = ARGLIST(prctl_opts),
	/*
	 * sanitise_prctl() draws the option itself and never reads a1, so
	 * the generic ARG_OP draw, and any CMP hint pulled into it, would
	 * be thrown away.  arg2..arg5 mean something different for every
	 * option and sanitise_prctl_option() reads what the generic fill
	 * left in them, so they stay ARG_UNDEFINED and unowned.
	 */
	.sanitiser_owned_mask = (1u << 0),
	.sanitise = sanitise_prctl,
	.vet_final = vet_final_prctl,
	.post = post_prctl,
	/* option (a1) and arg2 (a2): the oracles judge the option the
	 * kernel ran and the arg2 it stored or wrote through, either of
	 * which chain substitution or a RedQueen pin may have rewritten
	 * after the sanitiser drew its own. */
	.arg_snapshot_mask = (1u << 0) | (1u << 1),
	.rettype = RET_BORING,
};
