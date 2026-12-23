#pragma once

#include <time.h>
#include <sys/types.h>
#include "locks.h"
#include "object-types.h"
#include "types.h"
#include "utils.h"

#define PREBUFFER_LEN	4096
#define POSTBUFFER_LEN	128

#define MAX_NR_SYSCALL 1024

enum syscallstate {
	UNKNOWN,	/* new child */
	PREP,		/* doing sanitize */
	BEFORE,		/* about to do syscall */
	GOING_AWAY,	/* used when we don't expect to come back (execve for eg) */
	AFTER,		/* returned from doing syscall. */
};

enum arg_ptr_dir {
	ARG_DIR_NONE = 0,
	ARG_DIR_IN,
	ARG_DIR_OUT,
	ARG_DIR_INOUT,
	ARG_DIR_OPTIONAL_IN,
	ARG_DIR_OPTIONAL_OUT,
	ARG_DIR_OPAQUE,
};

enum arg_ptr_owner {
	ARG_OWNER_NONE = 0,
	ARG_OWNER_GENERIC,
	ARG_OWNER_SANITISER,
	ARG_OWNER_POST_STATE,
	ARG_OWNER_EXTERNAL,
};

/*
 * arg_slot_meta.flags bits.  Descriptive only in this row -- the live
 * inject/scrub/cleanup paths do not consult any of them.
 */
#define ARG_META_FLAG_CURATED			(1u << 0)
#define ARG_META_FLAG_ALLOW_NULL		(1u << 1)
#define ARG_META_FLAG_MAY_ALIAS_USER		(1u << 2)
#define ARG_META_FLAG_NEEDS_CLEANUP		(1u << 3)
#define ARG_META_FLAG_POST_HANDLER_CONSUMES	(1u << 4)
#define ARG_META_FLAG_MINICORPUS_REPLAY_SAFE	(1u << 5)
#define ARG_META_FLAG_SKIP_BLANKET_SCRUB	(1u << 6)

struct arg_slot_meta {
	void		*alloc_base;
	size_t		len;
	size_t		alloc_len;
	uint32_t	flags;
	uint32_t	struct_tag;
	uint32_t	generation;
	uint8_t		dir;		/* enum arg_ptr_dir */
	uint8_t		owner;		/* enum arg_ptr_owner */
};

struct syscallrecord {
	unsigned int nr;

	/*
	 * Pointer to the resolved syscallentry for this call, so the
	 * .sanitise / .post handlers and their helpers (the per-discriminator
	 * current_entry_is_*() flag tests) can read the entry directly
	 * instead of re-running get_syscall_entry(nr, do32bit) -- which is a
	 * table lookup plus a biarch branch -- on every probe.  Stamped by
	 * generate_syscall_args() before the sanitiser runs, and at the top
	 * of dispatch_step(), which a replayed call reaches without
	 * generating args.  NULL until the child's first call;
	 * current_entry_is_*() treats NULL as "not me".
	 */
	struct syscallentry *entry;

	unsigned long a1;
	unsigned long a2;
	unsigned long a3;
	unsigned long a4;
	unsigned long a5;
	unsigned long a6;
	unsigned long retval;

	/*
	 * Per-syscall scratch slot owned by .post handlers.  Sanitise stashes
	 * a pointer or value here (typically a copy of an argN that needs to
	 * outlive .post) so the post path is immune to the argN slot being
	 * scribbled by sibling syscalls between BEFORE and AFTER.
	 */
	unsigned long post_state;

	/* timestamp (written before the syscall, and updated afterwards. */
	struct timespec tp;

	int errno_post;	/* what errno was after the syscall. */
	int rettype;	/* per-call return type (copied from entry, may be overridden by sanitise) */

	/*
	 * Not a bool, because the record is shared memory: a stray byte
	 * past 1 in a bool lvalue indexes a [nr][2] table as it stands,
	 * where a uint8_t converted to bool, or tested != 0, is 0 or 1.
	 */
	uint8_t do32bit;
	/*
	 * Set true by do_syscall() when validate_arg_coupling() rejects the
	 * call before the kernel is entered.  Read by dispatch_step() to skip
	 * kcov_collect() -- a userspace pre-validation reject did not exercise
	 * any kernel code, so bumping total_calls / per_syscall_calls[nr] for
	 * it would poison kcov_syscall_cold_skip_pct() on syscalls whose
	 * validators are strict.  Cleared per-call at the top of
	 * dispatch_step() alongside rec->entry.
	 */
	bool validator_rejected;
	/*
	 * Set true by do_syscall() immediately before kcov_enable and the
	 * actual syscall() invocation.  Remains false on the two pre-kernel
	 * exit paths: the validate_arg_coupling() reject (validator_rejected)
	 * and the --dry-run skip.  Read by dispatch_step() to gate both
	 * kcov_collect() (no coverage was recorded if the kernel was never
	 * entered) and the random_syscall_completions counter in
	 * random_syscall_step() (a dry-run dispatch is not a completion).
	 * Cleared per-call at the top of dispatch_step().
	 */
	bool kernel_entered;
	enum syscallstate state;
	char prebuffer[PREBUFFER_LEN];
	char postbuffer[POSTBUFFER_LEN];

	/*
	 * Wholesale-stomp detector.  Stamped with REC_CANARY_MAGIC just
	 * before the syscall is dispatched; checked on entry to
	 * handle_syscall_ret().  The snapshot pattern (post_state, plus
	 * per-handler argN shadows) defends against scribbles of individual
	 * pointer slots, but an aliased value-result write from a sibling
	 * syscall can clobber the entire syscallrecord including bookkeeping
	 * fields the snapshot pattern can't shadow.  An unchanged canary at
	 * post-handler entry rules that class out for the call; a mismatch
	 * tells us the rec was rewritten under us between BEFORE and AFTER.
	 *
	 * Trailing the postbuffer (cold tail) is deliberate: a wholesale
	 * stomp typically covers many hundreds of bytes, so a canary near
	 * the end has the highest probability of being inside the clobber
	 * region while staying off every hot cacheline.
	 */
	uint64_t _canary;

	/*
	 * Per-arg shadow of integer slots the post handler will read to
	 * validate rec->retval.  Populated in __do_syscall() after the
	 * second blanket_address_scrub from the local a1..a6 values that
	 * are about to be passed to the kernel, gated on
	 * entry->arg_snapshot_mask.  Opted-in post handlers read via
	 * get_arg_snapshot(rec, N) instead of rec->aN directly; the
	 * accessor verifies shadow vs. live and bumps arg_shadow_stomp on
	 * mismatch.  Defends the small set of handlers that compare an
	 * integer arg against retval (epoll_wait family's maxevents,
	 * getsid's pid gate) from sibling-stomp scribbles of rec->aN
	 * between dispatch and the post handler -- a stomp that leaves the
	 * canary intact is invisible to the wholesale detector above.
	 * Capturing from the dispatch-time locals rather than rec->aN
	 * means the tripwire only fires for a stomp that lands AFTER the
	 * kernel saw its args, which is the bug class arg_shadow_stomp is
	 * meant to surface; an earlier sanitise/dispatch-window stomp is
	 * already covered by the kernel seeing the stomped value directly.
	 * arg_snapshot_mask mirrors entry->arg_snapshot_mask at snapshot
	 * time so the accessor can confirm "this slot was actually
	 * shadowed" without re-resolving the entry per read.  Placed after
	 * _canary (cold tail) so a single stomp pattern aliased onto the
	 * aN slots will not also hit the shadow at the matching offset.
	 */
	unsigned long arg_shadow[6];
	uint8_t arg_snapshot_mask;

	/*
	 * Always-populated, non-tripwire snapshot of the six syscall args
	 * captured in __do_syscall() from the dispatch-time locals a1..a6
	 * right after the second blanket_address_scrub() and before kernel
	 * entry.  Read by cmp_hints_collect()'s RedQueen attribution scan
	 * so attribution runs against the values the kernel actually saw,
	 * rather than against live rec->aN which a sibling stomp can
	 * rewrite between dispatch and the consumer.
	 *
	 * Distinct from arg_shadow[] above: that array is opt-in per
	 * syscall (gated by entry->arg_snapshot_mask) and carries the
	 * post-handler tripwire / corruption-counter contract enforced by
	 * get_arg_snapshot().  The CMP/RedQueen path is not a per-syscall
	 * result oracle -- it sweeps every dispatched call -- so it wants
	 * an always-on snapshot with no per-slot opt-in and no per-read
	 * tripwire bump.  dispatch_args_valid is set true alongside the
	 * populate; consumers gate the read on it so a fresh rec that
	 * never went through __do_syscall() (zero-init) returns no
	 * attribution rather than reading a zeroed array.
	 */
	unsigned long dispatch_args[6];
	bool dispatch_args_valid;

	/*
	 * Bit N set: argument N+1 went to the kernel holding an fd this
	 * child inherited from the parent's pool and still held, a number
	 * its fd_hash snapshot maps.  __do_syscall() clears it with the
	 * state that puts a call in flight and stamps it with the call's
	 * arguments.  The parent watchdog evicts only these from the pool:
	 * any other number names an fd of the child's own.
	 */
	uint8_t inherited_fd_args;

	/*
	 * Publish sequence counter for lock-free diagnostic readers.
	 * Mutated by srec_publish_begin / srec_publish_end (see
	 * syscall_record.h) which writers bracket around coherent field
	 * writes: odd during in-progress mutations, even on completion.
	 * The brackets are self-sufficient ordering anchors and are the
	 * record's sole writer/reader synchronisation.  Readers spin on
	 * SREC_SNAPSHOT() against this field for a coherent multi-field
	 * view.  Placed at the end of the
	 * struct so existing field offsets stay put; the whole
	 * syscallrecord is already pushed into the cold tail of struct
	 * childdata, so seq lands far outside any hot cacheline.
	 */
	uint32_t seq;

	/*
	 * Per-rec owned-pointer list.  A small fixed-size carrier any
	 * pre-dispatch phase (sanitise, fill_arg generators, nested
	 * struct fills) appends to via rec_own(); the dispatcher's
	 * cleanup phase drains it via rec_owned_drain() exactly once
	 * per dispatched call, unconditionally -- on success, on
	 * failure, on either pre-kernel-exit path (validator_rejected
	 * early-EINVAL skip or --dry-run; rec->kernel_entered is the
	 * canonical flag for this distinction), and on the EXTRA_FORK
	 * grandchild that died before AFTER.  Lets a sanitiser register
	 * ownership of a heap buffer at allocation time without having
	 * to enqueue it onto the deferred-free ring before the kernel
	 * has read it (the lifetime-inversion shape that motivated this
	 * carrier in the first place: a pre-dispatch enqueue survives
	 * today only because the ring TTL outlasts the in-flight
	 * syscall, and any early-drain path -- ENOMEM dispose, full-
	 * ring eviction -- can free a buffer the kernel is still
	 * reading).
	 *
	 * Sized to cover every in-tree sanitiser with headroom: the
	 * heaviest planned callers (execve, io_uring_setup, setsockopt)
	 * own <= 3 buffers; nested cataloged-struct fills (Phase 5) are
	 * the only path that can plausibly approach the bound, and a
	 * static_assert there can grow the limit if a future addition
	 * pushes past it.  Overflow degrades to deferred_free_enqueue()
	 * (with a stat bump) rather than leaking; see rec_own() for the
	 * fallback rationale.
	 *
	 * Memory cost: REC_OWNED_MAX * sizeof(void *) + sizeof(unsigned
	 * int) ~= 68 bytes per rec, in the cold tail of the rec which
	 * is itself in the cold tail of struct childdata -- no hot-
	 * cacheline impact.  Reset to empty (owned_count = 0) at the
	 * top of generate_syscall_args() alongside the rec->post_state
	 * reset hoist, so a sanitise-less minicorpus-replay step cannot
	 * inherit a stale entry from the previous dispatch.
	 *
	 * Placed after seq so the seq field's offset (and every
	 * existing field offset above it) stay put.
	 */
#define REC_OWNED_MAX	8
	void		*owned[REC_OWNED_MAX];
	unsigned int	owned_count;

	/*
	 * Generator-original pointers for ARG_PATHNAME and ARG_SOCKADDR
	 * slots, indexed by argnum-1.  Written by gen_arg_pathname() and
	 * handle_arg_sockaddr() immediately after zmalloc_tracked()
	 * allocates the buffer; read and cleared to zero by
	 * cleanup_deferred_free() at the end of every dispatch.
	 *
	 * Purpose: detect when a per-syscall sanitiser replaced the slot
	 * with a fresh zmalloc_tracked() buffer (e.g. sanitise_open()
	 * calling get_testfile_path()).  Without this record, the
	 * original generator buffer is orphaned: arg_shadow[] captures
	 * only the post-sanitise pointer, so get_arg_snapshot() in
	 * cleanup only sees the NEW buffer and the original 4 kB
	 * allocation is never freed.
	 *
	 * Zero at BSS init.  cleanup_deferred_free() clears the slot
	 * after each dispatch.  Also zeroed in generate_syscall_args()
	 * before sanitise runs, for the same reason owned_count is reset
	 * there: child-death-between-BEFORE-and-AFTER recovery (cleanup
	 * did not run, rec is re-used after fork; a stale gen_orig value
	 * from the dead child must not survive into the new dispatch).
	 */
	unsigned long	gen_orig[6];

	/*
	 * SHADOW per-arg-slot ownership/direction descriptor.  Seeded from
	 * the slot's argtype at the tail of generate_syscall_args() before
	 * blanket_address_scrub runs.  Telemetry only: no consumer reads
	 * dir/owner/flags/len to decide injection, scheduling, or scrub
	 * policy.  Lives in the cold tail of the rec (after owned[]) so
	 * the offset of every existing field stays put.  arg_meta_gen is
	 * the per-rec dispatch sequence the seed stamps into each slot's
	 * generation field so a stale sidecar inherited from a prior
	 * dispatch (missed reset path) is detectable.
	 */
	struct arg_slot_meta arg_meta[6];
	uint32_t	arg_meta_gen;

	/*
	 * Per-invocation dynamic flag word.  Read by
	 * random_syscall/dispatch-step.c's redqueen_reexec_step() gate
	 * alongside entry->flags so a sanitise arm can declare, on a
	 * per-call basis, that this specific dispatch is safe for the
	 * CMP RedQueen re-exec step even when the syscall entry lacks
	 * the static REEXEC_SANITISE_OK opt-in.  The static entry flag
	 * remains the dominant knob for sanitisers whose EVERY arm is
	 * re-exec safe; this dynamic word is for op-multiplexed
	 * sanitisers (keyctl, prctl, ...) whose safety varies per
	 * (cmd, arg) discriminator.
	 * Reset to zero in generate_syscall_args() before sanitise runs
	 * so a prior dispatch's bit cannot leak into a call whose
	 * sanitise arm chooses to leave it clear.  Namespace is
	 * DISTINCT from entry->flags -- bit values here are defined
	 * alongside REEXEC_OK below and must not be tested against
	 * entry->flags.
	 */
	unsigned int flags;
};

#define REC_CANARY_MAGIC	0xdeadbeefcafebabeULL

/*
 * True when the AFTER record is an ordinary errno'd failure: retval -1
 * with errno set.  The "this syscall cannot fail" oracles must stand
 * down on this shape -- a -1 there is not evidence of a kernel ABI
 * violation.  --dry-run synthesizes retval -1 / ENOSYS for every call
 * without entering the kernel, and on a live run a fuzzed seccomp
 * filter carrying SECCOMP_RET_ERRNO produces the same pair from the
 * kernel itself.  Neither says anything about the syscall's contract.
 */
static inline bool syscall_errno_failure(const struct syscallrecord *rec)
{
	return rec->retval == (unsigned long) -1L && rec->errno_post != 0;
}

enum argtype {
	ARG_UNDEFINED,
	ARG_FD,
	ARG_LEN,
	ARG_ADDRESS,
	ARG_MODE_T,
	ARG_NON_NULL_ADDRESS,
	ARG_PID,
	ARG_KEY_SERIAL,	/* kernel keyring key_serial_t (signed 32-bit) */
	ARG_TIMERID,	/* POSIX per-process timer_t */
	ARG_AIO_CTX,	/* Linux AIO aio_context_t (opaque kernel u64) */
	ARG_SEM_ID,	/* SysV semaphore set id from semget (signed int) */
	ARG_MSG_ID,	/* SysV message queue id from msgget (signed int) */
	ARG_SYSV_SHM,	/* SysV shared memory id from shmget (signed int) */
	ARG_RANGE,
	ARG_OP,
	ARG_LIST,
	ARG_CPU,
	ARG_NUMA_NODE,
	ARG_PATHNAME,
	ARG_XATTR_NAME,	/* writable pool buffer filled with a namespace-shaped xattr name */
	ARG_FSTYPE_NAME,	/* writable pool buffer filled with a filesystem-type name */
	ARG_TIMESPEC,	/* writable pool buffer filled with a bucketed struct timespec */
	ARG_ITIMERVAL,	/* writable pool buffer filled with a bucketed struct itimerval (setitimer) */
	ARG_ITIMERSPEC,	/* writable pool buffer filled with a bucketed struct itimerspec (timer_settime) */
	ARG_TIMEVAL,	/* writable pool buffer filled with a bucketed struct timeval (settimeofday/adjtime) */
	ARG_NODEMASK,	/* writable pool buffer filled with a valid-ish NUMA nodemask bitmap */
	ARG_CPUMASK,	/* writable pool buffer filled with a valid-ish CPU affinity mask (cpu_set_t) */
	ARG_BUF_SIZED,	/* writable pool buffer + coherent paired byte length */
	ARG_BUF_LEN,	/* paired byte-length sibling of ARG_BUF_SIZED */
	ARG_IOVEC,
	ARG_IOVEC_IN,
	ARG_IOVECLEN,
	ARG_SOCKADDR,
	ARG_SOCKADDRLEN,
	ARG_MMAP,
	ARG_SOCKETINFO,
	ARG_STRUCT_PTR_IN,
	ARG_STRUCT_PTR_OUT,
	ARG_STRUCT_PTR_INOUT,
	ARG_STRUCT_SIZE,
	ARG_FD_BPF_BTF,
	ARG_FD_BPF_LINK,
	ARG_FD_BPF_MAP,
	ARG_FD_BPF_PROG,
	ARG_FD_EPOLL,
	ARG_FD_EVENTFD,
	ARG_FD_FANOTIFY,
	ARG_FD_FS_CTX,
	ARG_FD_INOTIFY,
	ARG_FD_IO_URING,
	ARG_FD_LANDLOCK,
	ARG_FD_MEMFD,
	ARG_FD_MOUNT,
	ARG_FD_MQ,
	ARG_FD_PERF,
	ARG_FD_PIDFD,
	ARG_FD_PIPE,
	ARG_FD_SIGNALFD,
	ARG_FD_SOCKET,
	ARG_FD_TIMERFD,
};

static inline bool is_typed_fdarg(enum argtype type)
{
	return type >= ARG_FD_BPF_BTF && type <= ARG_FD_TIMERFD;
}

static inline bool is_fdarg(enum argtype type)
{
	return type == ARG_FD || is_typed_fdarg(type);
}

struct arglist {
	unsigned int num;
	unsigned long *values;
	/* OR of values[0..num).  Populated once at table init by
	 * populate_arglist_all_bits() from copy_syscall_table(); zero
	 * before that pass runs and zero on arg slots whose argtype is
	 * not ARG_OP/ARG_LIST (those slots use the .range union member
	 * and never read this field). */
	unsigned long all_bits;
};

#define ARGLIST(vals)		\
{				\
	.num = ARRAY_SIZE(vals),\
	.values = vals,		\
}

#define NR_ERRNOS 133	// Number in /usr/include/asm-generic/errno.h

/* Per-(syscall,argnum) scoreboard of low-numbered fds (0..255) that have
 * survived a successful call.  Inline 32-byte bitmap so the whole struct
 * stays POD and lives in alloc_shared() memory -- no per-process pointers. */
#define SUCCESS_FD_SCOREBOARD_BITS	256
#define SUCCESS_FD_SCOREBOARD_BYTES	(SUCCESS_FD_SCOREBOARD_BITS / 8)

/* Packed views of the ARG_LEN scoreboard (min, max) and the failed-fd
 * run-length tracker (fd, count).  Both are updated lock-free via CAS
 * loops on the raw word -- len_score by store_successful_len(), fail_run
 * by store_failed_fd() (bump) and store_successful_fd() (clear). */
union len_score_u {
	uint64_t raw;
	struct {
		uint32_t min;
		uint32_t max;
	} u;
};
union fail_run_u {
	uint32_t raw;
	struct {
		uint8_t fd;
		uint8_t count;
		uint16_t pad;
	} u;
};

struct results {
	/* Lockless: all scoreboard updates use atomic ops -- the fd bitmaps
	 * are set/cleared via __atomic on the byte, len_score is RMW'd via
	 * CAS on the packed 64-bit word, and fail_run is RMW'd via CAS on
	 * the packed 32-bit word.  No mutex is taken on any update path. */
	/* ARG_FD / typed-fd: bit `fd` set if get_random_fd / get_typed_fd
	 * returned that low fd for this slot and the call succeeded. */
	unsigned char success_fds[SUCCESS_FD_SCOREBOARD_BYTES];
	/* ARG_FD / typed-fd: bit `fd` set after the same fd has failed
	 * FAIL_RUN_THRESHOLD times in a row on this slot.  fill_arg() uses
	 * it to bias re-rolls away from (slot, fd) pairs the kernel keeps
	 * rejecting (EBADF/EINVAL/etc).  Cleared by store_successful_fd(). */
	unsigned char failed_fds[SUCCESS_FD_SCOREBOARD_BYTES];
	/* ARG_LEN: range of successful length values, folded into one
	 * 64-bit word so store_successful_len() can RMW it with a single
	 * CAS.  min == UINT32_MAX && max == 0 is the not-seen sentinel
	 * (stamped by results_init_one() in results.h); readers must
	 * treat min > max as never-seen before consuming min/max. */
	union len_score_u len_score;
	/* Run-length tracking for the failed_fds bitmap.  Only the most
	 * recently-failing fd is tracked (full per-fd counters would cost
	 * 256 bytes per slot); good enough since we only care about long
	 * consecutive runs against a single fd, which is the actual symptom
	 * of a permanently-broken (slot, fd) pair.  count == 0 means no
	 * run in flight (so static-zero init "just works").  Mutated
	 * lock-free via CAS on fail_run.raw. */
	union fail_run_u fail_run;
};

#define FAIL_RUN_THRESHOLD	3
#define FAILED_FD_REROLL_LIMIT	16

/*
 * Per-syscallentry runtime-mutable state, kept out of struct
 * syscallentry so the descriptor itself can be made RO (mprotect
 * PROT_READ) after construction.  Lives in a parallel RW array
 * allocated alongside each per-arch descriptor copy in
 * copy_syscall_table(); every entry gets a write-once pointer
 * (entry->rt) into its own slot.
 *
 * See the individual field comments for the lock (or atomic order)
 * that covers each mutation.
 */
struct syscall_runtime {
	/*
	 * Back-index into shm->active_syscalls*[] (val = idx + 1, 0 == not
	 * live).  Mutated only under shm->syscalltable_lock, at the
	 * activate / deactivate sites in tables/tables.c.
	 */
	unsigned int active_number;
	/*
	 * Per-cost-pool back-index, mirroring active_number's role in the
	 * flat shm->active_syscalls[] array.  Zero when the entry is not
	 * live in any pool; when the entry is active, pool_number is 1 +
	 * its slot in the cost-appropriate shm->active_cheap*[] or
	 * shm->active_expensive*[] array, letting the pool-side
	 * swap-with-last update run in O(1) alongside the existing
	 * active_number back-index maintained for the flat array.
	 *
	 * Cost classification is authoritative from syscall_is_expensive()
	 * (which reads the read-only EXPENSIVE bitmap built once at
	 * select_syscall_tables() time), never inferred from array
	 * contents or from a live-mutable shm counter -- see
	 * tables/table-activate.c.  Mutated only under
	 * shm->syscalltable_lock.
	 */
	unsigned int pool_number;
	/*
	 * Per-arg-slot scoreboard.  Lock-free RMWs from the syscall-return
	 * path: fd bitmaps via __atomic_fetch_or / _fetch_and, len_score via
	 * CAS on the packed 64-bit word, fail_run via CAS on the packed
	 * 32-bit word.  See struct results above for the field-level
	 * synchronisation notes.
	 *
	 * Zero-initialised by the memset on the parallel runtime array in
	 * copy_syscall_table(); results_init_one() is then called per slot
	 * to stamp the len_score not-seen sentinel (min=UINT32_MAX, max=0)
	 * so a reader that observes min > max treats the slot as never-seen
	 * rather than mis-decoding the zero range.
	 */
	struct results results[6];
	/*
	 * Per-syscall dispatch counters.  Bumped from the syscall-return
	 * path in dispatch/syscall-return.c via __atomic_add_fetch with
	 * __ATOMIC_RELAXED (the only writers); readers in stats/dump/,
	 * stats/json/, and stats/log.c consume them unlocked.  attempted
	 * counts every dispatched invocation (including EXTRA_FORK
	 * grandchildren that never reached AFTER, validator-rejected, and
	 * --dry-run synthesised ENOSYS); successes / failures gate on
	 * state == AFTER.
	 */
	unsigned int successes, failures, attempted;
	/*
	 * Per-errno histogram bumped alongside failures on the failure
	 * branch of syscall_ret_dispatch_phase().  Same __ATOMIC_RELAXED
	 * discipline; indexed by errno_post in [0..NR_ERRNOS].
	 */
	unsigned int errnos[NR_ERRNOS + 1];
};

struct syscallentry;
static inline struct syscall_runtime *syscall_rt(const struct syscallentry *entry);

struct syscallentry {
	void (*sanitise)(struct syscallrecord *rec);
	/*
	 * The entry's rule for the slots the kernel is about to read.  Chain
	 * substitution and a RedQueen pin rewrite slots after .sanitise has
	 * run, so what the sanitiser vetted has to be held again on the
	 * final slots.  validate_arg_coupling() calls this once per dispatch,
	 * after the second blanket_address_scrub() and ahead of its generic
	 * rules, which then judge any slot it repaired.  @rec is the
	 * dispatcher's private copy of the record's head, whose slots are
	 * the ones the kernel gets: the hook reads no field past the head.
	 * It may repair a slot in place and refresh the call's own
	 * post_state snapshot to the final slots.  Returns 0 to dispatch;
	 * non-zero refuses the call,
	 * which then fails with EINVAL without entering the kernel, and the
	 * hook says why with outputerr().  @entry is the one the dispatcher
	 * passed, the hook's own or a sibling's sharing it: a hook names the
	 * call and tells variants apart by it, never by rec->entry, which a
	 * stray write to the record can repoint.  NULL for an entry with no
	 * rule.
	 */
	int (*vet_final)(struct syscallrecord *rec,
			 const struct syscallentry *entry);
	void (*post)(struct syscallrecord *rec);
	/*
	 * Unconditional per-syscall teardown hook.  Runs exactly once per
	 * dispatched call, from the tail of handle_syscall_ret(), AFTER
	 * .post and BEFORE generic_free_arg() recycles the argtype-owned
	 * buffers.  Unlike .post, .cleanup does NOT gate on state == AFTER
	 * or on the retfd / rzs rejection flags: it fires on success, on
	 * failure, on either pre-kernel-exit path (validator_rejected
	 * early-EINVAL skip or --dry-run; rec->kernel_entered is the
	 * canonical flag for this distinction), and on the EXTRA_FORK
	 * grandchild that died before reaching AFTER.  This is the home for
	 * sanitiser-owned frees -- buffers the sanitiser allocated and
	 * stashed in rec (typically via rec->post_state, which is private
	 * to the post / cleanup pair and less stomp-prone than the rec->aN
	 * syscall slots).  Moving these frees out of pre-dispatch
	 * deferred_free_enqueue_or_leak() and out of .post lets .post stay
	 * a pure successful-result inspector (close the returned fd,
	 * publish_resource(), mq_unlink the named queue, ...) while
	 * .cleanup owns the deterministic teardown.
	 *
	 * Implementation pattern: stash the canonical pointer in
	 * rec->post_state at sanitise time, defend the cleanup-time deref
	 * with looks_like_corrupted_ptr() (or a *_POST_STATE_MAGIC cookie
	 * compare for snap structs), and call tracked_free_now() rather
	 * than raw free() for zmalloc_tracked() pointers so the alloc-track
	 * side-set stays in lock-step with the heap.
	 */
	void (*cleanup)(struct syscallrecord *rec);
	int (*init)(void);
	char * (*decode)(struct syscallrecord *rec, unsigned int argnum);

	unsigned int number;

	/*
	 * 1-based slot of the byte count of a call that fills the buffer
	 * in the slot before it with up to that many bytes, whatever the
	 * source has to give, as read() from /dev/zero does.  0 for every
	 * other entry.  The sanitiser sizes the count to the buffer and
	 * moves the buffer off trinity's regions; validate_arg_coupling()
	 * keeps a rewritten count from running the write past the buffer
	 * into them.  Fills the alignment hole after number.
	 */
	uint8_t buf_count_slot;

	/*
	 * Cached identity of pkey_mprotect, one more of the per-discriminator
	 * flags below: it shares mprotect's sanitiser, which draws a live key
	 * for the fourth slot only for it.  Records point at the shared copy
	 * of the descriptor, so the sanitiser cannot tell the two apart by
	 * address.  Kept in the rest of the hole after buf_count_slot.
	 */
	bool is_pkey_mprotect;

	/*
	 * A buffer whose length or count the kernel takes from another slot,
	 * which validate_arg_coupling() holds together: a NULL buffer with a
	 * non-zero length is refused, and a length running past the tracked
	 * region the buffer lies in is cut to it, three times in four.
	 * 1-based slots; elem_size is the bytes one counted unit takes, 1 for
	 * a byte count, and compat_elem_size the same for a compat call, 0
	 * when it is elem_size.  Zero slots for every other entry: a length
	 * another argument's sanitiser sized (mincore's, mbind's and
	 * recvfrom's, which name a buffer they do not size) is that
	 * sanitiser's and its .vet_final's to hold.
	 */
	struct {
		uint8_t addr_slot;
		uint8_t len_slot;
		uint8_t elem_size;
		uint8_t compat_elem_size;
	} coupled_len;

	/*
	 * Write-once at copy_syscall_table() time; points at this entry's
	 * slot in the parallel RW syscall_runtime array.  All
	 * runtime-mutable per-entry state (activation back-indices,
	 * dispatch counters, results scoreboard) lives behind this pointer,
	 * never in the descriptor, so the descriptor can stay RO.
	 */
	struct syscall_runtime *rt;
	const char *name;
	const unsigned int num_args;
	unsigned int flags;

	enum argtype argtype[6];

	const char *argname[6];

	/*
	 * Per-argument type-specific parameters, indexed [0..5] for args 1..6.
	 * ARG_RANGE uses .range.{low,hi}; ARG_OP/ARG_LIST uses .list.
	 * An argument can only ever be one type, so these are unioned.
	 */
	struct arg_param {
		union {
			struct { unsigned int low, hi; } range;
			struct arglist list;
		};
	} arg_params[6];

	const unsigned int group;
	const int rettype;

	/*
	 * Object type for the fd this syscall returns, or OBJ_NONE if
	 * the syscall does not return a trackable fd.  Set once in the
	 * syscallentry; the generic post-hook in handle_syscall_ret()
	 * uses it to register the returned fd into the per-type pool
	 * automatically, without each new fd-creating syscall having
	 * to write its own .post handler.
	 */
	enum objecttype ret_objtype;

	/*
	 * Post-derived secondary-object registrar.  ret_objtype covers
	 * the single-fd case where the syscall's primary retval IS the
	 * trackable object (open, socket, accept, ...).  Some syscalls
	 * instead return their object(s) out of band: through a user
	 * out-pointer (io_setup's ctxp, timer_create's created_timer_id,
	 * name_to_handle_at's handle/mnt_id) or as a multi-fd pair
	 * written into a user int[2] (pipe, pipe2, socketpair).  The
	 * static enum slot above cannot express "two pipe fds at
	 * fildes[0..1]" or "an aio_context_t dereferenced from rec->aN",
	 * so the registration logic for those syscalls lives in a
	 * per-syscall hook that reads the relevant scratch slot
	 * (rec->post_state, rec->aN) and calls the appropriate
	 * register_*()/publish_*() helper.  Invoked from
	 * handle_syscall_ret() ahead of entry->post(); .post may clear
	 * rec->post_state during its cleanup pass, and reading the
	 * scratch slot from the hook after that point would see zero.
	 * The hook is responsible for its own retval check and shape
	 * validation -- success criteria differ per syscall (== 0 for
	 * pipe/socketpair/io_setup, >= 0 for timer_create) and the
	 * dispatcher cannot uniformly gate the call.
	 */
	void (*ret_objtype_via_post)(struct syscallrecord *rec);

	/*
	 * Cached coarse syscall category (enum syscall_category, fits in a
	 * byte).  Resolved once from .name at table-init time in
	 * copy_syscall_table() so the dispatch path can index
	 * syscall_category_count[] directly instead of re-running the
	 * ~70-entry strncmp prefix scan in stats_syscall_category() on
	 * every call.
	 */
	unsigned char syscall_category;

	/*
	 * Cached enum cred_class, CRED_CLASS_NR outside the credential set.
	 * Resolved once from .name at table-init time in copy_syscall_table()
	 * so the oracle on every completed call and the picker's throttle
	 * read a byte instead of comparing names.
	 */
	unsigned char cred_class;

	/*
	 * Cached "is this the close(2) syscall?" flag.  Resolved once from
	 * .name at table-init time in copy_syscall_table() so the dispatch
	 * fd-leak accounting in random_syscall/fd-group.c can branch on a
	 * single byte load instead of running strcmp(entry->name, "close")
	 * on every syscall invocation.
	 */
	bool is_close_syscall;

	/*
	 * Cached per-discriminator flags for the handful of shared
	 * .sanitise / .post hooks that serve two syscallentries and need
	 * to tell which variant they were called for (mmap vs mmap2,
	 * sync_file_range vs sync_file_range2, inotify_init vs
	 * inotify_init1, epoll_create vs epoll_create1, execve vs
	 * execveat).  Resolved once from .name at table-init time in
	 * copy_syscall_table() so the discriminator collapses to a single
	 * byte load instead of a lookup-and-strcmp on every probe.  Packed
	 * adjacent to is_close_syscall so the whole cluster fits in the
	 * existing alignment hole in front of bound_arg without growing the
	 * struct.
	 */
	bool is_mmap2;
	bool is_sync_file_range2;
	bool is_inotify_init1;
	bool is_epoll_create1;
	bool is_execve;

	/*
	 * Opt-in flag for the userns-admin lane.  When any active entry
	 * sets it, init_child_setup_sandbox() performs
	 * unshare(CLONE_NEWUSER|CLONE_NEWNET|CLONE_NEWNS) and writes an
	 * identity uid/gid map after the capset(empty) drop.  The child
	 * then holds full capabilities inside its own user namespace,
	 * making ns_capable(net->user_ns, cap) gates reachable for
	 * GENL_UNS_ADMIN_PERM commands sent on sockets opened in the
	 * child's private netns, which holds only lo, and making the
	 * mount namespace the unshare copied one the child administers.
	 * Gates that check capable() against init_user_ns instead --
	 * sockopt_capable() for SO_RCVBUFFORCE, the bpf KPROBE-load
	 * check -- stay unreachable: the lane grants nothing there.
	 * The capset(empty) drop
	 * still runs first; the child holds no capabilities in
	 * init_user_ns.  Gated on
	 * /proc/sys/user/max_user_namespaces > 0 via shm->no_userns_lane.
	 *
	 * Default false.  Set only on entries whose sanitiser sends
	 * the gated requests: sendmsg, the sole entry whose
	 * sanitiser builds structured netlink messages.  Because the
	 * lane decision walks the run's whole active set, a set
	 * entry engages the lane for every child of the run, not
	 * only for children sending that call.
	 */
	bool userns_admin_lane;

	/*
	 * Cached bitmap of arg slots (1..6) whose argtype legitimately
	 * accepts a numeric substitute -- bit k set means slot (k+1) is a
	 * legal target for the sequence-chain executor's retval-substitute
	 * stomp.  Resolved once from .argtype[] at table-init time in
	 * copy_syscall_table() via compute_numeric_substitute_mask() so
	 * apply_chain_substitution() in random_syscall/chain-subst.c can dispatch via a
	 * single masked-rand + __builtin_ctz instead of re-walking the
	 * argtype array and re-running the 23-case
	 * argtype_accepts_numeric_substitute() switch on every chain step.
	 * 6 bits used; upper 2 bits always zero.
	 */
	uint8_t numeric_substitute_mask;

	/*
	 * Cached bitmaps of arg slots (1..6) that participate in the per-call
	 * hot loops -- lets those loops skip non-participating slots instead
	 * of walking the full argtype[] table on every dispatch.
	 * Bit k (k=0..5) set means slot (k+1) qualifies:
	 *
	 *   address_scrub_mask  -- argtype_get_ops()->default_address_scrub
	 *                          eligible slot (blanket_address_scrub() in
	 *                          generate-args.c).
	 *   cleanup_arg_mask    -- argtype_get_ops()->cleanup is non-NULL
	 *                          (generic_free_arg() in generate-args.c).
	 *   fd_arg_mask         -- is_fdarg(argtype) -- ARG_FD or any typed-fd
	 *                          argtype (handle_success/handle_failure in
	 *                          results.c).
	 *   len_arg_mask        -- argtype == ARG_LEN (handle_success in
	 *                          results.c).
	 *
	 * Resolved once at table-init time in copy_syscall_table() via the
	 * matching compute_*_mask() helpers so the hot loops can early-return
	 * on a zero mask and dispatch via __builtin_ctz instead of walking
	 * the argtype array and re-running argtype_get_ops() / is_fdarg() per
	 * slot.  6 bits used per mask; upper 2 bits always zero.
	 */
	uint8_t address_scrub_mask;
	uint8_t cleanup_arg_mask;
	uint8_t fd_arg_mask;
	uint8_t len_arg_mask;

	/*
	 * Bitmap of arg slots whose argtype is ARG_STRUCT_PTR_IN/OUT/INOUT
	 * AND whose cataloged struct reaches an FT_ADDRESS field via the
	 * pointer chain (direct, FT_PTR_STRUCT target, or FT_PTR_ARRAY
	 * element struct).  blanket_address_scrub() walks the struct buffer
	 * for these slots and applies avoid_shared_buffer_out() to every
	 * FT_ADDRESS field discovered, so address-like fields nested inside
	 * cataloged structs get the same wild-write defense as top-level
	 * ARG_ADDRESS slots.  Zero for the bulk of syscalls -- the dispatch
	 * short-circuits on the cached zero without a struct walk.
	 */
	uint8_t nested_address_scrub_mask;

	/*
	 * Trinity 1-based index (1..6) of the syscall argument whose value
	 * upper-bounds rec->retval -- typically the "count" / "size" / "len"
	 * argument of read/write/send-class syscalls.  Consumed at the
	 * do_syscall layer by enforce_count_bound() in syscall.c, which logs
	 * any retval > rec->aN as structural ABI corruption (sign-extension
	 * tear in the return path, sibling-stomp of rec->retval, -errno
	 * leaking through the success slot, kernel write past the user
	 * bound).  Default 0 means "no bound" -- the helper short-circuits.
	 * Only annotate syscalls whose retval semantics are exactly
	 * "bytes/items processed in [0, aN] || -1" with no zero-as-query
	 * exception; iov-sum, zero-as-query and MSG_TRUNC (recv, recvfrom)
	 * syscalls stay per-syscall.
	 */
	int bound_arg;

	/*
	 * Per-syscall opt-in bitmap of arg slots (1..6) whose value the
	 * post handler reads to validate rec->retval.  Bit k (k=0..5) set
	 * means slot (k+1) gets snapshotted into rec->arg_shadow[k] in
	 * __do_syscall(), from the value the kernel is handed, after chain
	 * substitution, a RedQueen pin and validate_arg_coupling() have had
	 * their say, and must be consumed via get_arg_snapshot(rec, k+1)
	 * from the post handler.  Tripwire-armed:
	 * a mismatch between shadow and live rec->aN at read time bumps
	 * parent_stats.arg_shadow_stomp via the per-child stats_ring,
	 * surfacing sibling stomps that the canary check misses because
	 * they only scribble a single integer slot.  Default 0 -- the
	 * snapshot hook short-circuits on a zero mask; the accessor falls
	 * back to the live rec->aN read for non-opted-in slots.  Mirror of
	 * the address_scrub_mask convention: bit i corresponds to slot (i+1).
	 */
	uint8_t arg_snapshot_mask;

	/*
	 * Per-syscall opt-in bitmap of arg slots (1..6) that .sanitise
	 * writes on every path without reading the generated value first.
	 * generic_sanitise() zeroes these slots instead of calling
	 * fill_arg(), so a struct-pointer slot no longer pays for an
	 * allocation, a schema fill and a deferred-free enqueue that the
	 * sanitiser throws away, again on every RedQueen re-exec that
	 * regenerates the args.  Any sanitiser path that keeps or reads
	 * the generated value disqualifies the slot.  sanity_check_tables()
	 * refuses a mask with no .sanitise or a bit at or past num_args.
	 * Same bit convention as arg_snapshot_mask: bit i corresponds to
	 * slot (i+1).
	 */
	uint8_t sanitiser_owned_mask;
};

static inline struct syscall_runtime *syscall_rt(const struct syscallentry *entry)
{
	return entry->rt;
}

#define RET_BORING		-1
#define RET_NONE		0
#define RET_ZERO_SUCCESS	1
#define RET_FD			2
#define RET_KEY_SERIAL_T	3
#define RET_PID_T		4
#define RET_PATH		5
#define RET_NUM_BYTES		6
#define RET_GID_T		7
#define RET_UID_T		8
#define RET_ADDRESS		9
/* Highest defined RET_* tag.  Used to size the ret_bounds[] table in
 * syscall.c that drives the table-driven generic return-bound validator;
 * keep in sync when adding a new RET_* above. */
#define RET_LAST		RET_ADDRESS

/*
 * Source of truth for the per-syscall return-type contract consumed by
 * dispatch/syscall-*.c (reject_corrupt_retfd, RZS gate, validate_ret_bound)
 * and by non-dispatch consumers that need to reason about the effective
 * rettype (random_syscall/fd-group.c fd accounting).
 *
 * Prefer entry->rettype: it is stamped once at table-init time in
 * copy_syscall_table() and never rewritten after, so a sibling stomp
 * targeting per-rec slots in shm cannot drift it.  rec->rettype lives
 * inside struct syscallrecord alongside rec->retval / rec->errno_post,
 * is rewritten on every dispatch from generate_syscall_args(), and is
 * directly exposed to the same value-result sibling-stomp class the
 * rzs/retfd validators are meant to catch against rec->retval.  Sourcing
 * from entry sidesteps that class for every syscall that declares a
 * static rettype.
 *
 * Op-multiplexed entries (fcntl, futex, bpf, seccomp, ioctl) leave
 * entry->rettype unset (RET_NONE) and rely on their .sanitise hook to
 * publish rec->rettype per cmd at dispatch time.  Fall through to rec for
 * those so the per-cmd contract still drives the gate.
 */
static inline int effective_rettype(const struct syscallentry *entry,
				    const struct syscallrecord *rec)
{
	if (entry->rettype != RET_NONE)
		return entry->rettype;
	return rec->rettype;
}

#define GROUP_NONE	0
#define GROUP_VM	1
#define GROUP_VFS	2
#define GROUP_NET	3
#define GROUP_IPC	4
#define GROUP_PROCESS	5
#define GROUP_SIGNAL	6
#define GROUP_IO_URING	7
#define GROUP_BPF	8
#define GROUP_SCHED	9
#define GROUP_TIME	10
#define GROUP_XATTR	11
#define GROUP_VFS_PATH	12
#define GROUP_VFS_STAT	13
#define GROUP_VFS_MOUNT	14
#define GROUP_VFS_SYNC	15
#define GROUP_VFS_IO	16
#define GROUP_CRED	17
#define GROUP_NS	18
#define NR_GROUPS	19

struct syscalltable {
	struct syscallentry *entry;
};

#define AVOID_SYSCALL		(1<<0)
#define NI_SYSCALL		(1<<1)
#define BORING			(1<<2)
#define ACTIVE			(1<<3)
#define TO_BE_DEACTIVATED	(1<<4)
#define NEED_ALARM		(1<<5)
#define EXTRA_FORK		(1<<6)
#define IGNORE_ENOSYS		(1<<7)
#define EXPENSIVE		(1<<8)
#define NEEDS_ROOT		(1<<9)
/*
 * KCOV_REMOTE_HEAVY: this syscall does most of its interesting kernel
 * work in a deferred context only KCOV_REMOTE_ENABLE sees.  That is
 * kernel code annotated with kcov_remote_start_common() -- io_uring's SQ
 * poll and io-wq workers, vhost workers, usbip's vhci receive, and the
 * bluetooth, mac80211 and nfc receive paths; other kthreads, workqueues
 * and softirqs are not traced at all (see KCOV_SUBSYSTEM_COMMON).  Only
 * the io_uring syscalls carry it: the other sections are reached
 * through an ioctl, a sysfs write or sockets of particular families
 * and devices, and the flag on those calls would sample every other
 * use of them too.  When
 * the random-syscall dispatcher decides whether to enter remote mode for
 * the upcoming call it picks the heavier 1-in-KCOV_REMOTE_RATIO_HEAVY
 * sample rate for syscalls flagged here, instead of the default
 * 1-in-KCOV_REMOTE_RATIO trickle that's calibrated for synchronous,
 * caller-thread-only syscalls.  Used by PC-mode children only;
 * CMP-mode children never enter remote mode.
 */
#define KCOV_REMOTE_HEAVY	(1<<10)
/*
 * SKIP_BLANKET_SCRUB: opt this syscall out of blanket_address_scrub() in
 * generate-args.c.  The blanket walks every default_address_scrub slot
 * after the per-syscall sanitiser has run and redirects pointers that
 * overlap shared_regions[] or the libc heap arena to a fresh
 * get_writable_address() page.  That is the correct defense-in-depth
 * default for the bulk of syscalls, where any aliasing into trinity's
 * own bookkeeping is incidental and the kernel-side write/read at the
 * pointer carries no curated payload.
 *
 * A handful of syscalls invert this contract: the sanitiser deliberately
 * places a pointer at an address whose bytes the kernel must observe
 * unchanged, and whose VA must remain stable across the dispatch.  For
 * those the blanket scrub silently substitutes an unrelated writable
 * page underneath the kernel, dropping the comparison / hashing semantics
 * the sanitiser carefully set up.  Setting this bit at the entry zeroes
 * address_scrub_mask at table-init time in copy_syscall_table(), so the
 * hot-path early-return in blanket_address_scrub() short-circuits with
 * zero per-dispatch cost.
 */
#define SKIP_BLANKET_SCRUB	(1<<11)
/*
 * AVOID_REEXEC: opt this syscall out of the CMP RedQueen greedy re-exec
 * step in dispatch_step's tail (redqueen_reexec_step).  The re-exec gate
 * already excludes every sanitise-bearing syscall (same gate
 * replay_syscall_step uses, for the same reason -- generic_sanitise
 * re-runs would either resurrect freed pointer slots or stomp the
 * captured slot pin); AVOID_REEXEC is the auditable layer on top for the
 * handful of sanitise-free syscalls whose effects are still destructive
 * to the calling child (process termination, irreversible global state).
 * Today's denylist is the exit family -- belt-and-braces alongside the
 * pre-existing AVOID_SYSCALL on those entries, so a future flag rework
 * that drops AVOID_SYSCALL doesn't silently expose them to re-exec --
 * with headroom for future sanitise-free additions discovered by the
 * reexec_skipped_destructive counter.
 */
#define AVOID_REEXEC		(1<<12)
/*
 * REEXEC_SANITISE_OK: opt this entry IN to the CMP RedQueen re-exec step
 * even though it carries a .sanitise.  The blanket destructive-syscall
 * gate in redqueen_reexec_step() excludes every sanitise-bearing entry
 * because a generic .sanitise re-run can resurrect freed pointer slots
 * or stomp the captured slot pin; this flag is the auditable opt-in for
 * the small set of sanitisers whose non-arg-generation side effects are
 * either absent or safely re-runnable.  The bar is NOT "fixed-size input
 * structs only" -- generate_syscall_args() re-runs in full for the
 * re-exec, resetting rec->post_state / owned_count / arg_snapshot_mask /
 * rec->flags to zero and re-invoking the entry's sanitise from a clean
 * slate, so INOUT buffers, output buffers, shared-buffer relocation
 * (avoid_shared_buffer_*), rec_own registrations, and post_state oracles
 * are all fine: each re-exec allocates its own set and the inner
 * dispatch_step's cleanup path drains them independently of the parent's
 * already-drained owned[] / released post_state.  The disqualifiers are
 * side effects that DO NOT belong to the args and cannot be replayed
 * without observable consequence -- global registrations, one-shot
 * resource claims, helper-process spawns, external-state mutations --
 * or a sanitise whose slot layout perturbs the RedQueen pin target
 * across runs.
 *
 * NEEDS_ROOT does not disqualify on its own: the privilege requirement
 * is orthogonal to the re-exec shape.  A .cleanup that issues an
 * idempotent host-global teardown -- e.g. acct(NULL), which is a no-op
 * when BSD accounting is already off -- is also acceptable: the teardown
 * fires on every re-exec but a no-op teardown carries no new observable
 * consequence.  The disqualifier is a one-shot enable without a
 * matching teardown: a .cleanup (or .sanitise side effect) that enables
 * a kernel feature or registers a resource without a deregister would
 * compound across re-exec iterations and must not carry this flag.
 *
 * The re-exec contract for a flagged entry is unchanged from the
 * sanitise-free path: generate_syscall_args() runs in full so the
 * re-exec gets FRESH OWNED pointers, the parent's a1..a6 pointer values
 * are NEVER reused in the child record, the RedQueen pin (slot or field)
 * is applied AFTER sanitise so the pin lands on known input fields, and
 * the inner dispatch_step's cleanup path owns the re-exec'd args (no
 * manual free here).  The parent-record restore from the snapshot at the
 * tail of redqueen_reexec_step() runs unchanged.
 */
#define REEXEC_SANITISE_OK	(1<<13)
/*
 * rec->flags bits (NOT entry->flags -- separate namespace on the
 * per-invocation syscallrecord.flags word, so bit values here may
 * overlap the entry->flags values above without conflict).  Set from
 * a sanitise arm to communicate per-call metadata to downstream
 * dispatcher stages.
 *
 * REEXEC_OK: this specific invocation is safe for the CMP RedQueen
 * re-exec step even when the syscall entry lacks the static
 * REEXEC_SANITISE_OK opt-in.  The dispatch gate at
 * random_syscall/dispatch-step.c:redqueen_reexec_step() ORs this bit into
 * the sanitise-bearing exclusion so op-multiplexed sanitisers can
 * light it from arms whose payload is a fixed-size scalar (int /
 * bool / string) with no nested pointer chains, no INOUT / output
 * buffers, no shared-buffer relocation, and no bespoke deferred-free
 * / post_state oracle -- the same contract REEXEC_SANITISE_OK
 * documents, but applied per-call rather than per-entry.  Read AFTER
 * the parent sanitise has run and BEFORE generate_syscall_args() is
 * re-invoked for the re-exec's fresh args, so the bit reflects the
 * arm that actually shaped the original dispatched call.
 */
#define REEXEC_OK		(1u << 0)
/*
 * EXPLICITLY_EXCLUDED: this entry was named in -x at parse time and the
 * exclusion must outlive deactivate_disabled_syscalls(), which clears
 * ACTIVE|TO_BE_DEACTIVATED off the entry once it has been removed from
 * the active table.  syscall_nr_is_excluded() (tables.c) consults this
 * bit at every trinity_raw_syscall(__NR_X) site to honor -x even when a
 * targeting selector (-c / -r / -g) is also active -- under those modes
 * a non-targeted entry is "inactive" because it was never enabled, so
 * inferring exclusion from the ACTIVE bit alone cannot distinguish
 * never-enabled (false positive) from explicitly -x'd (false negative);
 * this flag records the -x intent separately so it survives the
 * targeting/exclusion interaction.
 * Set in toggle_syscall_n() / toggle_syscall_biarch_n() alongside TO_BE_DEACTIVATED, and
 * never cleared -- the deactivate paths in tables-{uni,bi}arch.c mask
 * only ACTIVE|TO_BE_DEACTIVATED so this bit survives.
 */
#define EXPLICITLY_EXCLUDED	(1<<14)

struct kcov_child;
struct childdata;

void do_syscall(struct syscallrecord *rec, struct syscallentry *entry,
		struct kcov_child *kc, struct childdata *child);

/* Close the --frontier-noise-sample window do_syscall() opened for a
 * sampled call; dispatch_step() calls it once kcov_collect() is done.
 * A no-op when no window is open. */
void syscall_noisy_sample_finish(void);

/*
 * Uniform-random syscall picker.  Public so any future strategy with a
 * "no usable signal here" branch can delegate to the canonical
 * uniform-pick + correctness-gate implementation rather than
 * re-implementing it.
 */
bool set_syscall_nr_random(struct syscallrecord *rec, struct childdata *child);

/*
 * Per-call arch picker for biarch builds.  Returns do32 and stamps the
 * child's active_syscalls pointer / nr_syscalls slot so the caller's
 * subsequent loop indexes the correct table.  *nr_syscalls_out is the
 * current shm->nr_active_*bit_syscalls snapshot — the picker samples
 * the compact active prefix, not the max table.  Uniarch callers
 * should not call this.
 */
bool choose_syscall_table(struct childdata *child, unsigned int *nr_syscalls_out);
void handle_syscall_ret(struct syscallrecord *rec, struct syscallentry *entry);
void generic_post_close_fd(struct syscallrecord *rec);
void post_mount_fd(struct syscallrecord *rec);
void post_fs_ctx_fd(struct syscallrecord *rec);
void post_open_fd(struct syscallrecord *rec);

/*
 * The .vet_final hook epoll_wait shares with epoll_pwait and epoll_pwait2,
 * which take the events buffer and maxevents in the same slots.  Defined
 * in syscalls/poll/epoll_wait.c.
 */
int vet_final_epoll_wait(struct syscallrecord *rec,
			 const struct syscallentry *entry);

/*
 * The .vet_final hook wait4 shares with waitpid, which takes the pid and
 * the options in the same slots.  Defined in syscalls/process/wait4.c.
 */
int vet_final_wait4(struct syscallrecord *rec,
		    const struct syscallentry *entry);

uint8_t compute_numeric_substitute_mask(const struct syscallentry *entry);
uint8_t compute_address_scrub_mask(const struct syscallentry *entry);
uint8_t compute_cleanup_arg_mask(const struct syscallentry *entry);
uint8_t compute_fd_arg_mask(const struct syscallentry *entry);
uint8_t compute_len_arg_mask(const struct syscallentry *entry);
uint8_t compute_nested_address_scrub_mask(const struct syscallentry *entry);
void populate_arglist_all_bits(struct syscallentry *entry);

/*
 * Seed rec->arg_meta[] from entry->argtype[] just before
 * blanket_address_scrub(); a slot in entry->sanitiser_owned_mask is
 * owned by the sanitiser.  SHADOW telemetry: writes the per-slot
 * dir/owner/flags/generation descriptor but does not feed any decision.
 */
void arg_meta_init(struct syscallentry *entry, struct syscallrecord *rec);

/*
 * Tripwire bump for get_arg_snapshot() mismatches.  Out-of-line so the
 * accessor stays a small inline on the common path (mask cleared or
 * shadow == live).  Defined in utils.c.
 */
void arg_shadow_stomp_bump(struct syscallrecord *rec, unsigned int argnum,
			   unsigned long shadow, unsigned long current);

/*
 * Verify-and-read accessor for arg-shadow snapshotted slots.  Opted-in
 * post handlers call this in place of reading rec->aN directly.  If the
 * slot is not in this rec's snapshot mask (defensive -- a non-opted call
 * site should not be reaching for the accessor), returns the live slot
 * value unchanged so the handler still sees something usable.  When the
 * slot IS shadowed, compares shadow vs live, bumps the tripwire on
 * mismatch (sibling stomp landing after the dispatch-time snapshot in
 * __do_syscall() and before the post handler runs), and returns the
 * stable shadow value so the handler's retval-vs-bound check operates
 * on the value the kernel actually saw rather than the post-stomp value.
 */
static inline unsigned long get_arg_snapshot(struct syscallrecord *rec,
					     unsigned int argnum)
{
	unsigned long *slot;
	unsigned long shadow, current;

	switch (argnum) {
	case 1: slot = &rec->a1; break;
	case 2: slot = &rec->a2; break;
	case 3: slot = &rec->a3; break;
	case 4: slot = &rec->a4; break;
	case 5: slot = &rec->a5; break;
	case 6: slot = &rec->a6; break;
	default: return 0;
	}

	current = *slot;
	if ((rec->arg_snapshot_mask & (uint8_t)(1u << (argnum - 1))) == 0)
		return current;

	shadow = rec->arg_shadow[argnum - 1];
	if (shadow != current)
		arg_shadow_stomp_bump(rec, argnum, shadow, current);
	return shadow;
}

#define for_each_arg(_e, _i) \
	for (_i = 1; _i <= (_e)->num_args; _i++)

