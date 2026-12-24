/*
 * Parent side of the child fault beacon: surfaces the beacon the signal
 * handler stamped (signals-fault-handler.c) and accounts the bug log it
 * left (signals-precrash.c), reported as one FAULT-CAPTURE line.
 */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "child.h"
#include "debug.h"
#include "pids.h"
#include "pre_crash_ring.h"
#include "tmpdir.h"
#include "trinity.h"

/*
 * Beacon-capture accounting.  Written only from dump_child_fault_beacon()
 * and classify_child_buglog() (parent main-loop / reap context, no
 * concurrent writers), reported from print_stats() and finalize_and_exit()
 * via beacon_loss_report().
 *
 * total_beacon_dumps      -- incremented once per FAULT! beacon surfaced.
 * no_buglog_beacons       -- beacon fired but no per-pid bug log file
 *                            present (open() failed in child or child died
 *                            before reaching open_buglog_and_drain_stderr).
 * partial_buglog_beacons  -- log file present but BUGLOG-COMPLETE sentinel
 *                            absent; child re-faulted mid-handler.
 *                            Classified only after the child is reaped so
 *                            the per-tick poll path cannot produce false
 *                            positives (child publishes the beacon before
 *                            writing the log, so a mid-write check yields
 *                            a spurious partial for an otherwise-complete
 *                            log).  Partial counts are therefore a strict
 *                            lower bound: false negatives are possible
 *                            (unlikely; would require the child to finish
 *                            writing between reap and classify_child_buglog),
 *                            false positives are not.
 * unreadable_buglog_beacons -- log file present but open() or read() on
 *                              the parent side failed, or read returned 0
 *                              bytes (zero-byte log, e.g. child SIGKILLed
 *                              between open() and first write()).  Tracked
 *                              separately from partial to keep the
 *                              re-faulted-mid-write signal clean.
 * complete_buglog_beacons   -- log file present, readable, and
 *                              BUGLOG-COMPLETE sentinel found in the tail.
 *                              Counted directly so that
 *                              total - (no_log + partial + unreadable +
 *                              complete + skipped_timed_out) surfaces a
 *                              visible 'pending/lost' residual for beacons
 *                              that never reached classify_child_buglog().
 * skipped_timed_out_beacons -- beacon written but classify deliberately
 *                              skipped because the child was not confirmed
 *                              dead on the timed-out reap arm; the child
 *                              may still be writing its bug log.
 */
static unsigned int total_beacon_dumps;
static unsigned int no_buglog_beacons;
static unsigned int partial_buglog_beacons;
static unsigned int unreadable_buglog_beacons;
static unsigned int complete_buglog_beacons;
static unsigned int skipped_timed_out_beacons;

/*
 * Log the beacon-capture counters accumulated across the run, once at
 * least one beacon has been surfaced.  Called from print_stats() and
 * finalize_and_exit().  Safe to call from any parent context.
 *
 * total - (no_log + partial + unreadable + complete + skipped_timed_out)
 * gives the 'pending/lost' residual: beacons surfaced but never classified
 * because the owning child was killed (e.g. via kill_all_kids()) before
 * reap_child() ran classify_child_buglog().  classify_child_buglog() goes
 * by the child-written .written, though, so it can count a beacon that was
 * never surfaced: one a parked child stamped after its reap and that was
 * classified before a tick's poll got to it, or one behind a scribbled
 * fault_beacon_dumped.  The residual stops at zero then.
 */
void beacon_loss_report(void)
{
	unsigned int classified;

	if (total_beacon_dumps == 0)
		return;

	classified = no_buglog_beacons + partial_buglog_beacons +
		     unreadable_buglog_beacons + complete_buglog_beacons +
		     skipped_timed_out_beacons;
	output(0, "FAULT-CAPTURE: beacons=%u complete=%u partial=%u "
	       "unreadable=%u no_log=%u skipped_timed_out=%u "
	       "pending/lost=%u\n",
	       total_beacon_dumps, complete_buglog_beacons,
	       partial_buglog_beacons, unreadable_buglog_beacons,
	       no_buglog_beacons, skipped_timed_out_beacons,
	       classified < total_beacon_dumps ?
			total_beacon_dumps - classified : 0);
}

/*
 * Record one beacon that was skipped on the timed-out reap arm.  Written
 * only from process_zombie_pending() (parent main-loop context, no concurrent
 * writers); plain increment matches the other beacon-loss counters above.
 */
void beacon_loss_count_skipped_timed_out(void)
{
	skipped_timed_out_beacons++;
}

/* @childno as for dump_child_bug(). */
void dump_child_fault_beacon(struct childdata *child, unsigned int childno)
{
	struct child_fault_beacon *beacon;
	uint32_t written;
	const char *signame;
	int sig;

	if (child == NULL)
		return;

	beacon = &child->fault_beacon;

	/* Acquire-load on .written pairs with the child's release-store
	 * in child_fault_handler so the other beacon fields read here are
	 * the post-stamp values, not a torn snapshot the writer was
	 * mid-way through. */
	written = __atomic_load_n(&beacon->written, __ATOMIC_ACQUIRE);
	if (written == 0U)
		return;

	/* Idempotent once-only: fault_beacon_dumped cmpxchg gates the
	 * print so the per-tick poll and any future caller (zombie
	 * watchdog, reap path) surface the forensic exactly once.
	 * beacon->written stays set so post-reap diagnostics can still
	 * see this child died with a stamped beacon. */
	bool expected = false;
	if (!__atomic_compare_exchange_n(&child->fault_beacon_dumped,
					  &expected, true, 0,
					  __ATOMIC_ACQ_REL,
					  __ATOMIC_RELAXED))
		return;

	sig = (int)beacon->signo;
	switch (sig) {
	case SIGSEGV: signame = "SIGSEGV"; break;
	case SIGABRT: signame = "SIGABRT"; break;
	case SIGBUS:  signame = "SIGBUS";  break;
	case SIGILL:  signame = "SIGILL";  break;
	default:      signame = "?";       break;
	}

	outputerr("FAULT!: (child %u pid %d) %s (si_code=%d, si_addr=%p)\n",
		  childno, pids[childno], signame,
		  (int)beacon->sig_code, beacon->fault_addr);
	if (beacon->fault_ip != NULL || beacon->fault_sp != NULL) {
		outputerr("FAULT!:  ip=%p sp=%p\n",
			  beacon->fault_ip, beacon->fault_sp);
	} else {
		outputerr("FAULT!:  ip=? sp=? (no ucontext extractor on this arch)\n");
	}
	outputerr("FAULT!:  op_nr=%lu last_syscall_nr=%d\n",
		  beacon->op_nr, (int)beacon->last_syscall_nr);
	outputerr("FAULT!:  (signal-time beacon -- pre-libc capture; the in-handler backtrace may have re-faulted)\n");

	/*
	 * Structured aggregation key.  Stable one-line format parsed by the
	 * bugs.txt post-processor to produce distinct summary rows per crash
	 * class.  Key components:
	 *
	 *   <signame>/<si_code>/<fault_ip_class>/<breadcrumb_hash>
	 *
	 * fault_ip_class buckets the instruction pointer at signal delivery:
	 *   nil     -- NULL (extractor returned NULL or no ucontext)
	 *   nearnil -- tiny user address (< 4096; near-null deref)
	 *   kernel  -- kernel-space VA (bit 63 set on x86-64/arm64)
	 *   user    -- normal user-space address
	 *
	 * breadcrumb_hash is a 32-bit rotate-mix fold over the last <=8
	 * ring entries of any kind.  Every entry contributes its kind byte
	 * so that its existence and position are always visible in the hash.
	 * For PRE_CRASH_KIND_SYSCALL entries the syscall_nr (with bit 31 set
	 * when do32bit is true) is additionally mixed so that the same
	 * syscall on different ABIs hashes differently.
	 * PRE_CRASH_KIND_TAINT and PRE_CRASH_KIND_CANARY entries contribute
	 * only their kind: CANARY's syscall_nr fields are untrustworthy
	 * (copied from a stomped syscallrecord), and TAINT's syscall_nr is
	 * zero-initialised, so neither is mixed into the key.
	 * Each step rotates the accumulator left by 5 bits then XORs in the
	 * contribution: crumb = (crumb<<5 | crumb>>27) ^ value.  This is
	 * position-sensitive (order matters) and non-cancelling (a repeated
	 * value changes the accumulator rather than zeroing it), so crashes
	 * sharing the same {signal, si_code, fault_ip_class} bucket but
	 * arriving from distinct call sequences remain distinguishable.
	 *
	 * The key is appended to the FAULT! stream (outerr.log) so a simple
	 * grep/awk over the existing log format is sufficient to aggregate
	 * crashes; no binary format or separate file is needed.
	 */
	{
		const char *ip_class;
		uintptr_t fip = (uintptr_t)beacon->fault_ip;
		uint32_t crumb = 0;

		if (beacon->fault_ip == NULL)
			ip_class = "nil";
		else if (fip < 4096U)
			ip_class = "nearnil";
		else if (fip >= (uintptr_t)0x8000000000000000UL)
			ip_class = "kernel";
		else
			ip_class = "user";

		/* Rotate-mix fold over the last <=8 ring entries (any kind). */
		{
			struct pre_crash_ring *ring = &child->pre_crash;
			uint32_t head = __atomic_load_n(&ring->base.head,
							__ATOMIC_ACQUIRE);
			uint32_t look = head < 8U ? head : 8U;
			uint32_t i;

			for (i = 0; i < look; i++) {
				uint32_t slot = (head - look + i) &
						(PRE_CRASH_RING_SIZE - 1U);
				uint8_t kind = ring->entries[slot].kind;
				crumb = (crumb << 5 | crumb >> 27) ^ (uint32_t)kind;
				if (kind == PRE_CRASH_KIND_SYSCALL) {
					uint32_t nr = (uint32_t)ring->entries[slot].syscall_nr |
						      (ring->entries[slot].do32bit ? 0x80000000U : 0);
					crumb = (crumb << 5 | crumb >> 27) ^ nr;
				}
			}
		}

		outputerr("FAULT!:  key=%s/%d/%s/%08x\n",
			  signame, (int)beacon->sig_code, ip_class, crumb);
	}

	/*
	 * Count this beacon.  Log-file classification (no_log / partial /
	 * unreadable) is deferred to classify_child_buglog(), called from
	 * the reap path after the child has fully exited.  Deferring
	 * avoids false positives on this per-tick poll path: the child
	 * publishes the beacon *before* opening or writing the log
	 * (stamp_fault_beacon() in health/signals-fault-handler.c runs
	 * before open_buglog_and_drain_stderr() in
	 * health/signals-precrash.c), so a mid-write check here would
	 * spuriously charge partial for an otherwise-complete log.
	 */
	total_beacon_dumps++;
}

/*
 * Classify the on-disk bug log for a child whose beacon was surfaced by
 * dump_child_fault_beacon().  Must be called after the child has exited so
 * that the classification sees the final state of the log file rather than
 * a snapshot mid-write.  The pid is passed explicitly so zombie-deferred
 * callers in process_zombie_pending() can supply the original pid after
 * pids[child->num] has already been set to EMPTY_PIDSLOT; the bug-log
 * path is built here from that pid, not in dump_child_fault_beacon().
 *
 * Four outcomes, tracked as distinct counters:
 *
 *  no_log:      access() shows no trinity-bug-<pid>.log -- child's
 *               open_buglog_and_drain_stderr open() failed, or the child
 *               died before reaching the buglog open call.
 *
 *  unreadable:  log file is present but parent open() or read() failed,
 *               it is not a regular file (a planted FIFO or device), or
 *               read() returned 0 bytes (zero-byte log, e.g. child
 *               SIGKILLed between open() and first write()).  Worst-case
 *               truncation is the most dangerous outcome; tracked
 *               separately from partial to keep the re-faulted-mid-write
 *               signal clean.
 *
 *  partial:     log file is present and readable, but the BUGLOG-COMPLETE
 *               sentinel is absent from its tail.  Child re-faulted inside
 *               the in-handler write stages before writing the sentinel.
 *
 *  complete:    log file present, readable, BUGLOG-COMPLETE sentinel found.
 *               Counted directly via complete_buglog_beacons++ in the
 *               memmem()-found branch, not derived by subtraction, so
 *               that the residual
 *               total - (no_log + partial + unreadable + complete)
 *               surfaces beacons from children lost before reap_child()
 *               ran classify_child_buglog() (e.g. SIGKILL via
 *               kill_all_kids()).
 *
 * access() and open()/read() are safe here (parent context).
 */
void classify_child_buglog(struct childdata *child, pid_t pid)
{
	char logpath[PATH_MAX + 64];
	int pn;

	if (child == NULL)
		return;
	if (__atomic_load_n(&child->fault_beacon.written, __ATOMIC_ACQUIRE) == 0U)
		return;

	pn = snprintf(logpath, sizeof(logpath), "%s/trinity-bug-%d.log",
		      trinity_tmpdir_abs(), (int)pid);
	if (pn <= 0 || (size_t)pn >= sizeof(logpath))
		return;

	if (access(logpath, F_OK) != 0) {
		/* No log file at all.  The handler notes on the beacon why
		 * its open failed; with no errno there, the child died
		 * between the stamp and the open, or the file went since. */
		int32_t err = child->fault_beacon.buglog_errno;

		no_buglog_beacons++;
		if (err != 0)
			outputerr("FAULT!:  (no bug log at %s -- its open() "
				  "failed in the child: %s; no_log: %u/%u)\n",
				  logpath, strerror(err),
				  no_buglog_beacons, total_beacon_dumps);
		else
			outputerr("FAULT!:  (no bug log at %s -- no open() "
				  "failure noted: death before the open, or "
				  "the log was removed; no_log: %u/%u)\n",
				  logpath,
				  no_buglog_beacons, total_beacon_dumps);
		return;
	}

	/*
	 * Log file present: open and read the tail for the sentinel.  The
	 * tmp dir is world-writable, so the name can be a FIFO, whose
	 * blocking open waits for a writer for good, or a symlink to
	 * anything.  O_NONBLOCK and O_NOFOLLOW keep the open from either,
	 * and only a regular file is read.
	 */
	{
		int tfd = open(logpath,
			       O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW);
		struct stat st;

		if (tfd < 0) {
			/* Parent-side open() failure. */
			unreadable_buglog_beacons++;
			outputerr("FAULT!:  (unreadable bug log at %s -- "
				  "parent open() failed (errno %d); "
				  "unreadable: %u/%u)\n",
				  logpath, errno,
				  unreadable_buglog_beacons,
				  total_beacon_dumps);
		} else if (fstat(tfd, &st) != 0 || !S_ISREG(st.st_mode)) {
			close(tfd);
			unreadable_buglog_beacons++;
			outputerr("FAULT!:  (unreadable bug log at %s -- "
				  "not a regular file; unreadable: %u/%u)\n",
				  logpath, unreadable_buglog_beacons,
				  total_beacon_dumps);
		} else {
			enum { TAIL_BYTES = 64 };
			char tail[TAIL_BYTES];
			ssize_t nr;

			if (lseek(tfd, -(off_t)TAIL_BYTES, SEEK_END) < 0)
				(void)lseek(tfd, 0, SEEK_SET);
			nr = read(tfd, tail, sizeof(tail));
			close(tfd);

			if (nr <= 0) {
				/*
				 * Zero-byte log (nr == 0): child was killed
				 * between open() and first write() -- the
				 * worst truncation class, not a complete log.
				 * Read error (nr < 0): treat identically.
				 */
				unreadable_buglog_beacons++;
				outputerr("FAULT!:  (unreadable bug log at %s -- "
					  "%s; "
					  "unreadable: %u/%u)\n",
					  logpath,
					  (nr == 0) ? "zero-byte log (killed before first write)"
						    : "read() error",
					  unreadable_buglog_beacons,
					  total_beacon_dumps);
			} else if (memmem(tail, (size_t)nr,
					  "BUGLOG-COMPLETE", 15) == NULL) {
				partial_buglog_beacons++;
				outputerr("FAULT!:  (partial bug log -- "
					  "BUGLOG-COMPLETE absent; "
					  "handler likely re-faulted; "
					  "partial: %u/%u)\n",
					  partial_buglog_beacons,
					  total_beacon_dumps);
			} else {
				/* BUGLOG-COMPLETE sentinel present: full log captured. */
				complete_buglog_beacons++;
			}
		}
	}
}
