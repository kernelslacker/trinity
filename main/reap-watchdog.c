#include <errno.h>
#include <signal.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "child.h"
#include "debug.h"
#include "fd.h"
#include "grandchild.h"
#include "kcov.h"
#include "objects.h"
#include "params.h"
#include "pids.h"
#include "proc-status.h"
#include "random.h"
#include "shm.h"
#include "stats.h"
#include "stats_ring.h"
#include "syscall.h"
#include "syscall_record.h"
#include "sysrq-lockup.h"
#include "tables.h"
#include "trinity.h"
#include "utils.h"
#include "main-internal.h"
#include "reap-internal.h"
#include "reap-thresholds.h"

unsigned long hiscore = 0;

/*
 * SIGALRM's bit in the /proc SigBlk word.  The kernel renders the mask
 * with signal N at bit N-1, so SIGALRM (14) is bit 13.
 */
#define SIGBLK_BIT(sig)		(1ULL << ((sig) - 1))

/*
 * Read a child's blocked-signal mask out of /proc/<pid>/status.
 *
 * Why the watchdog cares: every syscall that shows up wedged past the
 * stall threshold carries NEED_ALARM, which means the dispatcher armed
 * alarm(1) immediately before the call and installed SIGALRM without
 * SA_RESTART precisely so the call returns EINTR after a second.  A
 * child that is still in that syscall 30 seconds later did not get its
 * alarm.  The mask is the first place to look, because the child fuzzes
 * rt_sigprocmask(2) against itself.  watchdog_signals_rearm() now
 * repairs both the disposition and the mask before each arm, so a
 * SIGALRM-blocked wedge recorded here means the mask was re-blocked
 * after the arm -- during the syscall itself -- rather than before it.
 *
 * SigBlk sits late in the file, after Groups: -- which a child that
 * called setgroups() can inflate -- so this slurps rather than trusting
 * a fixed buffer to reach it.  Returns false on any failure, including
 * "read the file but the field was not in it", which is the truncation
 * case worth not silently reporting as a zero mask.
 */
static bool read_pid_sigblk(pid_t pid, uint64_t *out)
{
	char path[64];
	char buf[16384];
	const char *value;
	size_t total = 0;
	ssize_t n;
	int fd;

	snprintf(path, sizeof(path), "/proc/%d/status", pid);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return false;

	for (;;) {
		size_t space = sizeof(buf) - 1 - total;

		if (space == 0)
			break;

		n = TEMP_FAILURE_RETRY(read(fd, buf + total, space));
		if (n <= 0)
			break;

		total += (size_t)n;
	}
	close(fd);

	if (total == 0)
		return false;
	buf[total] = '\0';

	value = proc_status_find_field(buf, "SigBlk");
	if (value == NULL)
		return false;

	return proc_status_parse_hex_mask(value, out);
}

/*
 * The "STUCK CHILD:" line: one greppable summary of a wedged child
 * (pid, childno, op, wedge duration, state, wchan, blocked-signal mask)
 * plus its kernel stack when /proc/<pid>/stack is readable.  It is the
 * single "which pid, where, how long" line, distinct from the
 * "watchdog: kill" line and the multi-line "D-state diag" dump.
 *
 * Runs before the SIGKILL, while /proc still shows the wedge.  Every
 * read tolerates the pid having exited (open/read failure prints "?" or
 * no stack).  The caller gates it on dstate_diag_dumped, so it fires
 * once per stuck child, not every watchdog tick.
 */
static void scream_stuck_child(struct childdata *child, int childno,
			       pid_t pid, time_t wedge_seconds,
			       bool sigblk_ok, uint64_t sigblk)
{
	char sigblkstr[64];
	char wchan[128];
	char stamp[192] = "";
	char stackbuf[2048];
	char filename[80];
	ssize_t stack_n = 0;
	const char *opname;
	char state;
	int fd;
	int open_errno = 0;
	int read_errno = 0;

	state = get_pid_state(childno);

	if (read_pid_wchan(pid, wchan, sizeof(wchan)) <= 0)
		snprintf(wchan, sizeof(wchan), "?");

	/*
	 * Blocked mask, with SIGALRM called out by name: the inner
	 * 1-second alarm is the mechanism that should have ended this
	 * wedge, and "SIGALRM blocked" is the one-word explanation of
	 * why it did not.
	 */
	if (!sigblk_ok)
		snprintf(sigblkstr, sizeof(sigblkstr), "?");
	else
		snprintf(sigblkstr, sizeof(sigblkstr), "0x%016" PRIx64 "%s",
			 sigblk,
			 (sigblk & SIGBLK_BIT(SIGALRM)) ? " (SIGALRM BLOCKED)" : "");

	snprintf(filename, sizeof(filename), "/proc/%d/stack", pid);
	fd = open(filename, O_RDONLY | O_CLOEXEC);
	if (fd >= 0) {
		stack_n = TEMP_FAILURE_RETRY(read(fd, stackbuf,
						  sizeof(stackbuf) - 1));
		if (stack_n < 0) {
			/* Latch read's errno before close(2), which can
			 * clobber it on failure. */
			read_errno = errno;
			stack_n = 0;
		}
		close(fd);
	} else {
		open_errno = errno;
	}
	stackbuf[stack_n] = '\0';

	if (child->op_type == CHILD_OP_SYSCALL) {
		struct syscallrecord *rec = &child->syscall;
		struct syscallentry *entry;
		unsigned int callno;
		bool do32;
		bool got;

		SREC_SNAPSHOT(rec, {
			do32 = rec->do32bit;
			callno = rec->nr;
		}, got);
		if (got) {
			entry = get_syscall_entry(callno, do32);
			opname = (entry != NULL) ? entry->name : "?";
		} else {
			opname = "?";
			parent_stats.srec_snapshot_giveups++;
		}
	} else {
		opname = alt_op_name(child->op_type);
	}

	/* This unbudgeted line may be the only one a wedged race child
	 * gets, and its grandchild is in no /proc file read here.  Only
	 * while the op is race, as in the D-state dump. */
	if (child->op_type == CHILD_OP_RACE_GRANDCHILD &&
	    race_stamp_snprintf(stamp, sizeof(stamp), child) <= 0)
		stamp[0] = '\0';

	if (stack_n > 0) {
		char *line, *save = NULL;

		output(0,
		       "STUCK CHILD: pid=%d childno=%d op=%s wedged %lds state=%c wchan=%s sigblk=%s%s\nkernel stack:\n",
		       pid, childno, opname, (long)wedge_seconds, state, wchan,
		       sigblkstr, stamp);
		/* One output() call formats at most 1KB and the stack can
		 * fill stackbuf, so it goes out a line at a time. */
		for (line = strtok_r(stackbuf, "\n", &save); line != NULL;
		     line = strtok_r(NULL, "\n", &save))
			output(CONT, "%s\n", line);
	} else {
		/* Distinguish open-gate (EPERM: ptrace_may_access on a
		 * non-dumpable child; EACCES: CAP_SYS_ADMIN missing;
		 * ENOENT: pid exited) from read-gate from a successful
		 * empty unwind (no errno captured). */
		char errtag[48] = "";

		if (open_errno) {
			const char *n = strerrorname_np(open_errno);
			snprintf(errtag, sizeof(errtag), ": open=%s",
				 n ? n : "?");
		} else if (read_errno) {
			const char *n = strerrorname_np(read_errno);
			snprintf(errtag, sizeof(errtag), ": read=%s",
				 n ? n : "?");
		}
		output(0,
		       "STUCK CHILD: pid=%d childno=%d op=%s wedged %lds state=%c wchan=%s sigblk=%s%s (kernel stack unavailable%s)\n",
		       pid, childno, opname, (long)wedge_seconds, state, wchan,
		       sigblkstr, stamp, errtag);
	}
}

struct stuck_fds {
	int fds[6];
	unsigned int n;
	uint8_t inherited;	/* the child's rec->inherited_fd_args */
};

/* An fd argument the child did not stamp as inherited names an fd of its
 * own, and the parent's object under that number is an unrelated one. */
static void stuck_collect_fd(int fd, unsigned int slot, void *ctx)
{
	struct stuck_fds *held = ctx;

	if (!(held->inherited & (1U << slot)))
		return;
	if (held->n < ARRAY_SIZE(held->fds))
		held->fds[held->n++] = fd;
}

/*
 * Retire the fds the stuck syscall inherited from the pool so the pool
 * does not hand them to the next child.  A call the 1-second alarm
 * interrupts only drops its fds from that child's own view
 * (__do_syscall()), as blocking is what many pooled fds do; a wedge
 * that got this far had no alarm, or one that could not interrupt it.
 * This decides which fds the fleet keeps fuzzing, so it does not depend
 * on -D.
 *
 * Run it after the SIGKILL: removing the object closes the parent's
 * copy, and close() calls the file's ->flush on every close, which
 * FUSE, NFS and CIFS answer through the server, so it can block on the
 * very wedge that holds the child.  The caller skips it for a task in
 * D state, where that is most likely, and for one whose state it could
 * not read, which may be in D all the same.
 */
static void stuck_evict_fds(struct childdata *child,
			    const struct stuck_fds *held)
{
	unsigned int i;

	if (held->n == 0)
		return;

	for (i = 0; i < held->n; i++)
		remove_object_by_fd(held->fds[i]);
	child->fd_lifetime = 0;
	__atomic_add_fetch(&shm->stats.fd.watchdog_evict_count, held->n,
			   __ATOMIC_RELAXED);
}

/*
 * Report the wedged syscall before the kill, while /proc still shows
 * it.  @pstate is the task's /proc state at the stall; its fd arguments
 * that hold an fd inherited from the pool go to @held for the caller to
 * evict.
 */
static void stuck_syscall_info(struct childdata *child, int childno,
			       char pstate, struct stuck_fds *held)
{
	struct syscallrecord *rec;
	struct syscallentry *entry = NULL;
	unsigned long args[6] = { 0 };
	unsigned int callno;
	char fdstr[80];
	pid_t pid;
	bool do32;
	enum syscallstate state;
	uint8_t inherited;
	bool got;

	pid = __atomic_load_n(&pids[childno], __ATOMIC_RELAXED);

	rec = &child->syscall;

	/* Lockless snapshot via the sequence counter.  Writers bracket
	 * coherent mutations with srec_publish_begin/end (no rec->lock
	 * involved post-strengthen); the SREC_SNAPSHOT spin pattern
	 * gives this parent-side diagnostic a coherent multi-field view
	 * without contending with the child's writer path under fleet
	 * conditions where many children wedge simultaneously. */
	SREC_SNAPSHOT(rec, {
		do32 = rec->do32bit;
		callno = rec->nr;
		state = __atomic_load_n(&rec->state, __ATOMIC_RELAXED);
		args[0] = rec->a1;
		args[1] = rec->a2;
		args[2] = rec->a3;
		args[3] = rec->a4;
		args[4] = rec->a5;
		args[5] = rec->a6;
		inherited = rec->inherited_fd_args;
	}, got);

	if (!got) {
		output(0, "  (snapshot give-up: writer churn)\n");
		parent_stats.srec_snapshot_giveups++;
		return;
	}

	/* The name lookup is a pure table index and is meaningful in
	 * any state -- without it AFTER-state kills print cmd:? and we
	 * lose all visibility into which syscall's post-handler path
	 * stuck the child. */
	entry = get_syscall_entry(callno, do32);

	/* Always-on kill diag: the caller is about to SIGKILL this child,
	 * and without this line non-debug runs just see a child vanish.
	 * The /proc stack dump below stays gated. */
	outputerr("watchdog: kill pid:%d childno:%d nr:%u cmd:%s state:%d\n",
		  pid, childno, callno,
		  entry ? entry->name : "?", state);

	{
		/* Structured one-liner that mirrors the kill line's
		 * key:value shape and carries the fields the bare line
		 * omits: the killed child's kcov dedup generation, a
		 * boolean recording whether the stuck op was a
		 * currently-promoted canary, and the kernel wchan when
		 * /proc still exposes it.  Post-run analysis of
		 * unkillable / D-state populations grep this line to
		 * attribute wedged tasks to a (op, kcov-generation,
		 * canary-state, wchan) tuple rather than only the
		 * syscall name from the kill line above.  This does NOT
		 * change any kill/evict decision -- it is purely a
		 * record-shape extension. */
		char wbuf[128];
		const char *opname;
		bool promoted;
		bool is_syscall;

		is_syscall = (child->op_type == CHILD_OP_SYSCALL);
		if (is_syscall)
			opname = entry ? entry->name : "?";
		else
			opname = alt_op_name(child->op_type);

		promoted = canary_op_is_promoted(child->op_type);

		if (read_pid_wchan(pid, wbuf, sizeof(wbuf)) > 0)
			outputerr("watchdog: record pid:%d nr:%u op:%s"
				  " fd_gen:%" PRIu64 " canary_promoted:%d"
				  " wchan:%s\n",
				  pid, callno, opname,
				  child->kcov.current_generation,
				  promoted ? 1 : 0, wbuf);
		else
			outputerr("watchdog: record pid:%d nr:%u op:%s"
				  " fd_gen:%" PRIu64 " canary_promoted:%d\n",
				  pid, callno, opname,
				  child->kcov.current_generation,
				  promoted ? 1 : 0);
	}

	held->inherited = inherited;
	if (state == BEFORE && entry != NULL)
		for_each_fd_arg(entry, args, stuck_collect_fd, held);

	if (shm->debug == false)
		return;

	fdstr[0] = '\0';

	if (state == BEFORE && entry != NULL) {
		/* Same gate as the child-side watchdog in __do_syscall():
		 * fd_arg_mask plus the ARG_SOCKETINFO-in-slot-0 mirror.
		 * Outside that gate the syscall has no fd-bearing args at
		 * all, so leave fdstr empty rather than print "(no pooled
		 * fds)" for every stuck non-fd syscall. */
		uint8_t gate = entry->fd_arg_mask;
		if (entry->argtype[0] == ARG_SOCKETINFO)
			gate |= 0x01;

		if (gate != 0) {
			if (held->n == 0) {
				snprintf(fdstr, sizeof(fdstr), "(no pooled fds)");
			} else if (held->n == 1) {
				snprintf(fdstr, sizeof(fdstr), "(fd = %d)",
					 held->fds[0]);
			} else {
				int off = snprintf(fdstr, sizeof(fdstr),
						   "(fds = ");
				unsigned int i;

				for (i = 0; i < held->n && off < (int)sizeof(fdstr); i++)
					off += snprintf(fdstr + off,
							sizeof(fdstr) - off,
							"%s%d", i ? "," : "",
							held->fds[i]);
				if (off < (int)sizeof(fdstr))
					snprintf(fdstr + off,
						 sizeof(fdstr) - off, ")");
			}
		}
	}

	output(0, "child %d (pid %u. state:%d) Stuck in syscall %d:%s%s%s%s.\n",
		childno, pid, state, callno,
		print_syscall_name(callno, do32),
		do32 ? " (32bit)" : "",
		fdstr,
		(pstate == 'D' && held->n != 0) ?
			", not evicted: task in D state" : "");
	if (state >= BEFORE)
		dump_pid_stack(pid);
}

/*
 * SHADOW-ONLY wedge accounting: count a wedge once on the per-syscall
 * (syscall_wedge.count[]) and per-childop (childop.wedge_count[]) axes.
 * wedge_accounted latches it, so a child that stays wedged across many
 * watchdog ticks is one event; reap_child() closes it out with the
 * elapsed time.  See the wedge_accounted field in child.h.
 *
 *  - The syscall nr comes from a lockless SREC_SNAPSHOT.  A give-up
 *    under writer churn skips the bump and leaves the latch unset, so a
 *    later tick retries.
 *  - The bump needs state >= BEFORE: a child wedged before it published
 *    its first syscall record has no nr, and counting it against nr=0
 *    would alias every such wedge to table index 0.
 *  - wedge_start_tp is seeded from child->tp, the child's last-progress
 *    timestamp (CLOCK_MONOTONIC), not from the detection moment, so the
 *    duration covers the whole window the slot was unreusable,
 *    REAP_STALL_THRESHOLD_S included.  is_child_making_progress()
 *    returns early on tv_sec == 0, so the seed is never the zero
 *    sentinel.
 *  - op_type is captured now so the close-out charges the childop that
 *    was running when the stall began, even if the slot is reused by a
 *    different one afterwards.  The latch and the post-fork
 *    clean_childdata() both run on the parent, so they cannot
 *    interleave.
 */
static void latch_wedge_accounting(struct childdata *child)
{
	struct syscallrecord *wrec = &child->syscall;
	unsigned int wnr;
	bool wdo32;
	enum syscallstate wstate;
	bool wgot;

	if (child->wedge_accounted)
		return;

	SREC_SNAPSHOT(wrec, {
		wdo32 = wrec->do32bit;
		wnr = wrec->nr;
		wstate = __atomic_load_n(&wrec->state, __ATOMIC_RELAXED);
	}, wgot);

	if (!wgot)
		parent_stats.srec_snapshot_giveups++;

	if (wgot && wstate >= BEFORE && wnr < MAX_NR_SYSCALL) {
		enum child_op_type wop = child->op_type;

		if ((unsigned int)wop >= NR_CHILD_OP_TYPES)
			wop = CHILD_OP_SYSCALL;

		child->wedge_nr = wnr;
		child->wedge_do32 = wdo32;
		child->wedge_op_type = wop;
		/* Same torn-read pattern as the tv_sec load in
		 * is_child_making_progress: the child writes child->tp
		 * with a non-atomic clock_gettime() store every ~16
		 * iterations, so a plain struct copy of child->tp races
		 * the writer and can latch a mismatched (tv_sec, tv_nsec)
		 * pair.  The reap-time elapsed-us clamp already tolerates
		 * torn reads, so consistency matters more than freshness.
		 * Load each field with __ATOMIC_RELAXED so the compiler
		 * cannot split or reorder the reads. */
		child->wedge_start_tp.tv_sec =
			__atomic_load_n(&child->tp.tv_sec,
					__ATOMIC_RELAXED);
		child->wedge_start_tp.tv_nsec =
			__atomic_load_n(&child->tp.tv_nsec,
					__ATOMIC_RELAXED);
		child->wedge_accounted = true;
		/* Gate the per-syscall axis on CHILD_OP_SYSCALL: for
		 * non-syscall childops child->syscall.nr is stale
		 * (childops issue syscalls directly without updating
		 * child->syscall), so wnr would poison the per-syscall
		 * counter with childop-wedge noise.  The per-childop
		 * axis is authoritative for those. */
		if (wop == CHILD_OP_SYSCALL)
			__atomic_add_fetch(&shm->stats.syscall_wedge.count[wnr][wdo32],
					   1UL, __ATOMIC_RELAXED);
		__atomic_add_fetch(&shm->stats.childop.wedge_count[wop],
				   1UL, __ATOMIC_RELAXED);
	}
}

/*
 * Is this wedge one we asked for?
 *
 * Most of what the watchdog reports as STUCK is a child sitting in a
 * syscall whose whole job is to sit: read() on an empty pipe,
 * clock_nanosleep(), rt_sigtimedwait(), semtimedop().  Each report costs
 * a multi-line scream plus a /proc stack and an fd-topology dump, which
 * is a lot of log for "the child did exactly what the syscall says".
 *
 * The tree already knows which syscalls block: NEED_ALARM is the flag
 * that makes the dispatcher arm its 1-second inner alarm before the
 * call.  Reuse that judgement rather than inventing a second list --
 * one that would immediately drift from the first.
 *
 * Three conditions, all required:
 *   - interruptible sleep.  A 'D' state task is a different animal and
 *     keeps the full report; so does 'R', which is not blocking at all.
 *   - CHILD_OP_SYSCALL.  A childop wedge is not attributable to
 *     child->syscall.nr (childops issue syscalls directly without
 *     updating the record), so the flag lookup would be reading a
 *     stale number.
 *   - the syscall carries NEED_ALARM.
 *
 * A quiet wedge is still killed, still counted, and still latched into
 * the per-syscall wedge accounting -- the only thing suppressed is the
 * narrative.  If the aggregate counter starts climbing in a way that
 * looks wrong, that is the signal to go looking, and the top-N wedge
 * table at shutdown still names the syscalls.
 */
static bool wedge_is_expected_block(struct childdata *child, char state)
{
	struct syscallrecord *rec = &child->syscall;
	struct syscallentry *entry;
	enum syscallstate sstate;
	unsigned int callno;
	bool do32;
	bool got;

	if (state != 'S')
		return false;

	if (child->op_type != CHILD_OP_SYSCALL)
		return false;

	SREC_SNAPSHOT(rec, {
		do32 = rec->do32bit;
		callno = rec->nr;
		sstate = __atomic_load_n(&rec->state, __ATOMIC_RELAXED);
	}, got);

	/*
	 * A snapshot give-up or a record that has not reached BEFORE means
	 * we do not know what the child is in.  Report it: an unexplained
	 * wedge is exactly the case the loud path exists for.
	 */
	if (!got) {
		parent_stats.srec_snapshot_giveups++;
		return false;
	}
	if (sstate < BEFORE || callno >= MAX_NR_SYSCALL)
		return false;

	entry = get_syscall_entry(callno, do32);
	if (entry == NULL)
		return false;

	return (entry->flags & NEED_ALARM) != 0;
}

/*
 * Check that a child is making forward progress by comparing the timestamps it
 * recorded before making its last syscall.
 * If no progress is being made, send SIGKILLs to it.
 */
static bool is_child_making_progress(struct childdata *child, int childno)
{
	struct syscallrecord *rec;
	struct timespec tp;
	time_t diff, old, now;
	uint64_t sigblk = 0;
	bool sigblk_ok = false;
	pid_t pid;
	char state;

	pid = __atomic_load_n(&pids[childno], __ATOMIC_RELAXED);

	if (pid == EMPTY_PIDSLOT)
		return true;
	// bail if we've not done a syscall yet, we probably just haven't
	// been scheduled due to other pids hogging the cpu
	rec = &child->syscall;
	if (__atomic_load_n(&rec->state, __ATOMIC_RELAXED) < BEFORE)
		return true;

	/* The child writes child->tp every ~16 syscall iterations with a
	 * non-atomic clock_gettime() store; an unqualified load here races
	 * with that store and (per the C memory model) can observe a torn
	 * value even when the underlying 8-byte access is atomic on the
	 * hardware.  Use an explicit relaxed atomic load of tv_sec so the
	 * compiler cannot reorder or split the read. */
	old = __atomic_load_n(&child->tp.tv_sec, __ATOMIC_RELAXED);

	/* haven't done anything yet. */
	if (old == 0)
		return true;

	clock_gettime(CLOCK_MONOTONIC, &tp);
	now = tp.tv_sec;

	/* A timestamp in the future is impossible on CLOCK_MONOTONIC: the
	 * child stamped tp before we sampled now, so old <= now must hold.
	 * If we ever observe old > now it means the load raced with the
	 * child's store and returned a bogus value, not that the child is
	 * stalled.  Treat it as zero elapsed rather than taking abs(old-now)
	 * — the latter turns a transient race into a huge diff and SIGKILLs
	 * a healthy child. */
	if (old > now)
		diff = 0;
	else
		diff = now - old;

	/* hopefully the common case. */
	if (diff < REAP_STALL_THRESHOLD_S)
		return true;

	/* After too many kill attempts, the child is truly stuck (D state,
	 * frozen cgroup, etc).  Hand the slot to the zombie-pending list:
	 * we will reuse it once waitpid confirms the kernel released the
	 * task.  Reusing immediately would let the still-alive D-state task
	 * write into the replacement child's childdata as soon as it wakes.
	 *
	 * This check must come before the D-state early return below,
	 * otherwise unkillable D-state children never get reaped. */
	if (__atomic_load_n(&child->kill_count, __ATOMIC_RELAXED) >= 10) {
		register_zombie_slot(childno, pid, "unkillable (D-state)");
		return true;
	}

	/* Uninterruptible sleep: SIGKILL cannot preempt a D-state task,
	 * but queueing it ensures the kernel delivers it the moment the
	 * task wakes from D and the syscall returns to the signal-check
	 * path.  Without this, kill_count saturates at 10 purely from
	 * passive D-state observations and register_zombie_slot fires
	 * for a task that has never had a SIGKILL pending — letting it
	 * resume execution (and write into childdata) the moment the
	 * kernel finally schedules it.  Pair every kill_count++ with an
	 * actual queued kill so the >= 10 threshold means "we tried." */
	state = get_pid_state(childno);

	/* First-detection-only forensic for ANY stalled child (beyond
	 * REAP_STALL_THRESHOLD_S), D or interruptible.  The epoll/ep_item_poll
	 * wedge holder blocks in interruptible sleep on the polled fd's
	 * waitqueue, not 'D', so gating this on 'D' alone skipped exactly the
	 * task whose fd-topology names the blocking fd.  A task with zero
	 * progress for REAP_STALL_THRESHOLD_S s is parked in its wait, so
	 * /proc/<pid>/stack is stable either
	 * way.  Read-only + latched, so no change to the kill logic. */
	if (!child->dstate_diag_dumped) {
		/*
		 * One /proc/<pid>/status read per wedge EVENT (the whole
		 * block is latched), shared by both arms below.
		 */
		sigblk_ok = read_pid_sigblk(pid, &sigblk);
	}

	if (!child->dstate_diag_dumped &&
	    wedge_is_expected_block(child, state)) {
		/*
		 * Blocked in a syscall that blocks.  Count it and kill it;
		 * do not narrate it.  Latched like the loud path so the
		 * counter tracks wedge EVENTS, not watchdog ticks.
		 */
		__atomic_add_fetch(&shm->stats.syscall_wedge.expected_block_kills,
				   1UL, __ATOMIC_RELAXED);
		/*
		 * The quiet arm is where the alarm question actually
		 * lives: these are all NEED_ALARM syscalls that should
		 * have been EINTR'd at one second.  Counting how many of
		 * them had SIGALRM blocked answers "is a fuzzed
		 * rt_sigprocmask defeating the inner watchdog" without
		 * printing anything.
		 */
		if (sigblk_ok && (sigblk & SIGBLK_BIT(SIGALRM)))
			__atomic_add_fetch(&shm->stats.syscall_wedge.expected_block_sigalrm_blocked,
					   1UL, __ATOMIC_RELAXED);
		child->dstate_diag_dumped = true;
	}

	if (!child->dstate_diag_dumped) {
		char wchan[128];

		__atomic_add_fetch(&shm->stats.syscall_wedge.unexpected_wedges,
				   1UL, __ATOMIC_RELAXED);
		scream_stuck_child(child, childno, pid, diff,
				   sigblk_ok, sigblk);
		/* Gate the verbose snapshot behind the global budget.  wchan
		 * is re-read here (scream_stuck_child does its own read) so
		 * dstate_diag_budget_take can key its per-signature cap on
		 * the real sleep symbol; on read failure the signature keys
		 * on "?" and shares a slot with other unreadable-wchan
		 * wedges, which is the intended aggregation. */
		if (read_pid_wchan(pid, wchan, sizeof(wchan)) <= 0)
			snprintf(wchan, sizeof(wchan), "?");
		if (dstate_diag_budget_take(child, wchan))
			dump_dstate_diagnostics(child, childno, pid);
		child->dstate_diag_dumped = true;
	}

	latch_wedge_accounting(child);

	if (state == 'D') {
		struct stuck_fds held = { .n = 0 };

		/* A task asleep in D state keeps its fds in the pool: see
		 * stuck_evict_fds(). */
		if (!child->kill_in_flight)
			stuck_syscall_info(child, childno, state, &held);
		kill_pid(pid);
		__atomic_add_fetch(&child->kill_count, 1, __ATOMIC_RELAXED);
		child->kill_in_flight = true;
		return false;
	}

	/* After REAP_STALL_THRESHOLD_S seconds of no progress, send a kill signal. */
	if (diff >= REAP_STALL_THRESHOLD_S) {
		struct stuck_fds held = { .n = 0 };

		if (!child->kill_in_flight)
			stuck_syscall_info(child, childno, state, &held);
		debugf("child %d (pid %u) hasn't made progress in %u seconds! Sending SIGKILL\n",
				childno, pid, REAP_STALL_THRESHOLD_S);
		__atomic_add_fetch(&child->kill_count, 1, __ATOMIC_RELAXED);
		child->kill_in_flight = true;
		kill_pid(pid);
		if (state != '?')
			stuck_evict_fds(child, &held);
	}

	/* if we're still around after 40s, repeatedly send SIGKILLs every second. */
	if (diff < 40)
		return false;

	debugf("sending another SIGKILL to child %u (pid:%u). [kill count:%u] [diff:%lu]\n",
		childno, pid,
		__atomic_load_n(&child->kill_count, __ATOMIC_RELAXED), diff);
	__atomic_add_fetch(&child->kill_count, 1, __ATOMIC_RELAXED);
	kill_pid(pid);

	return false;
}

/*
 * If we call this, all children are stalled. Randomly kill a few.
 */
static void stall_genocide(void)
{
	unsigned int want = max(1U, max_children / 4);
	unsigned int killed = 0;
	unsigned int i;

	for_each_child(i) {
		pid_t pid = __atomic_load_n(&pids[i], __ATOMIC_RELAXED);
		if (pid == EMPTY_PIDSLOT)
			continue;

		if ((rnd_u32() & 1U)) {
			if (pid_alive(pid) == true) {
				kill_pid(pid);
				killed++;
			}
		}
		if (killed == want)
			break;
	}
}

unsigned int stall_count;

void check_children_progressing(void)
{
	unsigned int i;
	unsigned int running;

	stall_count = 0;

	if (children == NULL)
		return;

	for_each_child(i) {
		struct childdata *child;
		unsigned long op_nr;

		child = __atomic_load_n(&children[i], __ATOMIC_ACQUIRE);
		if (child == NULL)
			continue;

		if (is_child_making_progress(child, i) == false)
			stall_count++;

		op_nr = __atomic_load_n(&child->op_nr, __ATOMIC_RELAXED);
		if (op_nr > hiscore)
			hiscore = op_nr;
	}

	running = count_running_children();

	/* Opt-in diagnostic.  Runs BEFORE stall_genocide so the kernel
	 * dump captures the wedge state before we start killing tasks;
	 * the fire helper short-circuits on the sysrq_on_lockup flag so
	 * a default run pays only the single flag test. */
	sysrq_lockup_check_and_fire(stall_count, running);

	if (stall_count == running)
		stall_genocide();
}
