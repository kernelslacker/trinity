# health/signals-*.c design notes

Long-form design rationale extracted from the `health/signals-*.c`
files.  The `.c` files keep concise per-site summaries plus load-bearing
invariants (async-signal-safety notes, "don't revert this" guards,
per-declaration one-liners); this document holds the multi-paragraph
narratives explaining *why* each piece is shaped the way it is.

## Capturing glibc's `__abort_msg` per child

`capture_abort_msg_to_buglog()` writes glibc's `__abort_msg` directly into
the per-pid bug log via raw `syscall(SYS_write, ...)`, bypassing libc
stdio and `STDERR_FILENO` entirely.

Why not rely on the copy glibc's `malloc_printerr -> __libc_message`
writes to `STDERR_FILENO`, which the handler drains from the stderr
memfd?  Each child makes its own memfd in `init_child()`, but fd 2 is
still reachable from the child's fuzzed calls before the abort -- a
write, an `lseek()`, an `ftruncate()`, or a close the protected-fd
registry cannot see, an io_uring one, say -- and the child's extra-fork
grandchildren inherit the same open file, one offset, so the text may
not be where the drain looks for it.

`__abort_msg`, on the other hand, is per-process: glibc's
`__libc_message` `mmap()`s the backing buffer in the abort()ing child's
own address space and populates it before raising SIGABRT.  Nothing done
to fd 2 reaches it, and it has no offset state.  Writing it directly
into the per-pid `bug_fd` -- which the handler just `open()`ed for this
specific child with `O_APPEND` -- sidesteps the memfd entirely.

Async-signal-safe throughout:

- `syscall(SYS_write, ...)` is the raw syscall instruction; `write()`
  itself is on POSIX 2024 §2.4.3's safe list, and the wrapper does no
  extra libc work beyond setting up the registers.
- `strnlen()` walks memory looking for NUL; no allocation, no locale, no
  lock.  Bounded by `min(m->size, ABORT_MSG_MAX)` -- `m->size` is
  treated as advisory because `m` lives in the same glibc allocation
  we're salvaging post-corruption and may itself be scribbled.

The `m->msg[0] == '\0'` early-out catches the rare path where glibc
allocated the buffer but bailed before formatting (e.g. format failed
inside `vfprintf`-on-string).  Don't emit a bare `"abort_msg: \n"`.

The cached `glibc_abort_msg_p` pointer is resolved once at child init so
there is no link-time `GLIBC_PRIVATE` dependency: a glibc upgrade that
drops the symbol leaves the pointer NULL and the SIGABRT handler
silently skips the capture.  This mirrors gdb's pattern for reading the
same symbol.  Neither `dlvsym()` nor `dlsym()` is async-signal-safe;
both are called only from `init_abort_msg_capture()`.

`__abort_msg` points at a glibc-internal struct whose layout has been
stable since 2.34: a 4-byte size field followed by a NUL-terminated
message in a flexible array.  The struct is mirrored locally rather
than pulled from a private glibc header.

## Buffering child stderr in an anonymous memfd

`init_stderr_memfd()` buffers the child's stderr writes in an anonymous
in-memory file so glibc's `malloc_printerr` / `__libc_message` /
`__fortify_fail` / `__stack_chk_fail` family text -- which happens
BEFORE any trinity signal handler runs -- survives long enough for the
fault handler to flush it into the on-disk bug log.  Only on a real
crash: trinity's own `outputerr()` noise from healthy children is
silently discarded with the process at clean exit.

Paired with the drain block at the top of `child_fault_handler`: the
handler opens the bug log, `lseek()`s the memfd to 0, and splices
the buffered text into the log before its own writes.

`snprintf()` is NOT async-signal-safe, so the bug-log path is formatted
here at init time (under the inherited non-fuzzed locale state) and
stashed in the file-static `buglog_path[]`, with its basename in
`buglog_name[]`.  `trinity_tmpdir_abs()` is used so a fuzzed `chdir()`
can't move us off the writable tmp dir mid-run; `getpid()` is used
instead of `mypid()` because the `cached_pid` backing `mypid()` isn't
populated until `set_child_cache` runs later in
`init_child_rendezvous_parent`.  An `O_PATH|O_DIRECTORY` handle on the
tmp dir is opened here too, before the sandbox and the userns-admin
lane unshare, parked above `PROTECTED_FD_HIGH_BASE` and registered
with the protected fds: the handler opens the log through it with
`openat()`, so a fuzzed `chroot()` into the tmp dir or a lane
`mount_setattr()` making `/` read-only can't move the log off the dir
the parent watches.  If that open, or the handler's `openat()`, fails
the handler falls back to `open()`ing `buglog_path[]`.

On `memfd_create()` failure (`CONFIG_MEMFD_CREATE=n` or sandbox) stderr
stays at `/dev/null` per `init_child_isolate_io()`'s baseline: the
per-pid bug log still gets the in-handler backtrace + siginfo via the
handler's explicit open + dup2, only the pre-crash glibc text capture
is lost.

The fd is intentionally NOT closed after `dup2` onto `STDERR_FILENO` --
the handler reads it back from the same fd.

## Async-signal-safe siginfo dump (replacing `psiginfo`)

`write_siginfo_safely()` is the signal-safe siginfo dump shared by
`child_fault_handler` and `main_fault_handler`.

Don't use `psiginfo()` -- it calls `fmemopen()`, which calls `calloc()`,
which deadlocks if this signal was raised by glibc's own `abort()`
while malloc's arena lock is still held by us.  Same family as the
`libgcc_s`/backtrace deadlock fixed in ea96305aee21 ("signals: preload libgcc_s to keep backtrace() safe inside SIGABRT handler"), just one frame up.

Hand-roll a signal-safe equivalent: a lookup table covering every
signal either fault handler is installed for, formatting via the
`sigsafe_*` helpers (byte stores into a stack buffer), and a single
`write()`.  No allocator involvement, no stdio, no syslog.

Used by both the child fault handler (SIGSEGV/SIGABRT/SIGBUS/SIGILL)
and the parent's `main_fault_handler` (which adds SIGFPE/SIGQUIT/
SIGTRAP/SIGSYS -- see `setup_main_signals`).  Without this in the
parent path, a SIGSEGV or SIGABRT raised by glibc with the arena
lock held (e.g. heap corruption from shm scribble, or an internal
assertion) would `fmemopen`->`calloc` and wedge the parent's death
path forever -- the pool would then sit on a non-responsive trinity
main until something external SIGKILLed it.

## Guarding beacon writes against wild `me` pointers

`stamp_fault_beacon()` gates its first `me`-deref on `me` belonging to a
tracked shared region.  `this_child()` returns a raw pointer into
per-child shm childdata; a child whose shm childdata mapping has been
torn down or corrupted yields a non-NULL but unmapped pointer, so the
NULL check alone is insufficient -- the first plain load
(`me->syscall.state`, `&me->fault_beacon`, ...) re-faults inside this
very handler and the kernel escalates to SIGKILL, erasing the original
crash class entirely.

`range_in_tracked_shared()` walks `shared_regions[]` (and the overflow
tail) linearly -- no allocator, no stdio, no lock, no `this_child()`,
no `stats_ring` enqueue, no global mutation -- which is the async-
signal-safe property this handler requires.  `range_overlaps_shared()`
is NOT used here: on its confirmed-overlap path it calls
`this_child()`, `stats_ring_enqueue()` twice, `output()` under
verbosity, and writes the `last_reject_*` globals -- exactly the
re-entrant / async-signal-unsafe class this gate exists to keep out of
the fault handler.

Containment polarity (fully inside one tracked region) also matches the
shape of the probe: each childdata is registered as a single
`shared_regions[]` entry covering its full `sizeof`, so a valid `me`
passes; a wild `me` that merely shares a 2 MiB bitmap chunk with some
tracked region is correctly rejected here where `range_overlaps_shared()`
would over-accept.

This proves `me` lies in a TRACKED region; it does NOT prove the
underlying page is currently mapped/readable (a child that `munmap`'d
its own childdata while the region stays registered would still pass
this gate and re-fault on the deref).  That residual is a separate
root-cause concern; this gate cleanly catches the wild/stale/corrupt-
`me` class.  On a miss the beacon stamp is skipped (dropped-beacon,
surfaced by the parent's existing `written == 0` path) so the kernel-
side crash artefacts still land instead of a silent handler double-fault.

## Local-then-publish for the fault beacon

`stamp_fault_beacon()` builds the stamp on the stack first, then
publishes the whole record via a single struct assignment.

`fault_sa` in `mask_signals_child()` installs this handler with
`sa_mask = empty` and no `SA_NODEFER` on SIGABRT/SIGBUS/SIGILL, so a
different fatal signal delivered mid-stamp can run an inner copy of
this handler to completion.  If we stamped field-by-field directly into
the shared slot, the inner handler would publish a full record (its
own release-store of `.written = 1`) and the outer handler's resumed
plain stores would then overwrite the shared fields piecemeal, leaving
a torn forensic line (signo from one fault, ip/sp from another) for
the parent's acquire-load to read.

With local-then-publish: an inner handler that runs to completion
publishes its own self-consistent record; when the outer handler
resumes, the single struct assignment from this stack snapshot
rewrites the shared slot with a self-consistent outer record before
the trailing release-store of `.written = 1` seals it.  Either way the
parent never observes a mixed record.

`.written` is left zero in the local so the struct assignment
transiently clears the published bit; the release-store below is the
real publish edge.

## SIGTRAP handler for the writer-pinning canary

`writer_trap_handler()` is the SIGTRAP handler for the Stage-2 writer-
pinning canary (perf HW breakpoint armed by `writer-watch.c` with
`perf_event_attr.sigtrap=1`).  The kernel delivers SIGTRAP
SYNCHRONOUSLY in the writing thread with `si_code=TRAP_PERF`;
`info->si_addr` is the faulting instruction and the ucontext RIP is
the writer's instruction pointer (just past the write on x86 hardware-
data-breakpoints).  This handler dumps the writer's identity and
`_exit()`s so the trap does not re-fire when the kernel resumes the
interrupted thread.

Only a SIGTRAP that `fault_signal_is_real()` (include/signals.h) calls
real gets that far: the breakpoint's own, with its positive `si_code`,
any other the kernel raises, and one the child aims at itself with
`kill()` or `tgkill()`.  A `kill()`, `tgkill()` or `rt_sigqueueinfo()`
from a sibling, and a SIGIO that `F_SETSIG` routes here (`SI_SIGIO`,
with `si_band` where `si_pid` would be), are ignored: a sibling cannot
end the child by sending one.  There is no quiet drop as in
`child_fault_handler()`: a SIGTRAP the rule passes is reported and ends
the child, one it aimed at itself included.  tests/child_fault_test.c
delivers these shapes as it does for `child_fault_handler()`.

Synchronous delivery requires `perf_event_attr.sigtrap=1` (kernel >=
5.13).  The earlier `F_SETSIG`/SIGIO route is asynchronous and would
make `info->si_addr` meaningless -- explicitly NOT used.

STRICTLY ASYNC-SIGNAL-SAFE: only `write(2)`, the `sigsafe_*` helpers
(byte stores into caller-owned stack buffer), and pure inline reads
from caller-owned ucontext.  No libc malloc / stdio / locale / lock,
no symbolization (`dladdr` is unsafe -- the `WRITER-PINNED` line emits
the RAW PC; resolve it offline against the `[load-bases]` line
`log_load_bases()` prints at startup, same convention as the `FAULT!`
line).  The `this_child()` deref is gated by `range_in_tracked_shared`
exactly like `stamp_fault_beacon` does, so a wild/torn-down `me` does
not double-fault in this very handler.

Caveat (documented spec limit): for a kernel-side value-result write
(`copy_to_user` via a fuzzed pointer) the breakpoint may or may not
trap from user-mode debug registers on every arch --
`exclude_kernel=0` is the best the perf interface offers, but the
synchronous trap is not guaranteed for in-kernel writers on all
configurations.  Trinity-userspace writers ARE caught synchronously
with the exact RIP.

## Sanitiser copy-fault recovery (`asb_relocate`)

`child_fault_handler` runs the `asb_copy_active` recovery FIRST, before
the sibling-spoof gate and before the fault beacon stamp, because the
`longjmp` aborts the handler outright and must not leave any publish-
side side effects (a beacon record, a bug-log open) on a fault we're
about to retry-as-skip in the sanitiser.

Gated on:

- SIGSEGV or SIGBUS only (the `memcpy` faults the kernel raises for
  an unmapped/torn-down source; SIGILL/SIGABRT are not produced by
  the speculative read and are left to the normal crash path);
- `si_code > 0`, i.e. a real kernel-generated fault.  A sibling
  `kill`/`tkill` that happens to deliver SIGSEGV while the flag is
  set has `si_code <= 0` and would resume the `memcpy` on return
  anyway -- `siglongjmp`'ing on it would falsely mark the copy as
  faulted and lose accuracy in the counter;
- `asb_copy_active`, which `asb_relocate()` sets ONLY across the
  `memcpy` itself and clears immediately after.  Any other SIGSEGV/
  SIGBUS the child takes (real kernel bug found by fuzzing, crash
  in unrelated code) sees the flag clear and falls through to the
  existing diagnostic + `_exit` path.

`sigsetjmp` was installed with `savemask=1` so `siglongjmp` restores
the application's signal mask; the kernel's per-handler add-the-
current-signal mask is unwound as part of that restore so a subsequent
SIGSEGV in the same child still reaches this handler (no permanently-
blocked SEGV after recovery).

The identical shape repeats for the `cmp_hints_collect()` field-scoped
ARG_TIMESPEC deref (`cmp_field_read_active`) and (under
`CONFIG_GUARD_SHARED`) the `kcov_enable_trace()` `trace_buf[0] = 0`
reset (`kcov_protect_active`):
the same three-way gate on signo / `si_code` / active-flag, each flag
set only across the specific probe, so any unrelated fatal signal still
falls through to the normal crash path.

## Draining pre-crash stderr into the per-pid bug log

The fault handler opens the per-pid bug log and (if `init_stderr_memfd()`
succeeded for this child) drains the buffered pre-crash stderr text
into it BEFORE redirecting `STDERR_FILENO` at the file -- otherwise the
in-handler `write_siginfo_safely()` / `backtrace_symbols_fd()` output
would land before the glibc `malloc_printerr` text that explains why
we're here.

The drain captures every stderr write the child made before faulting:
glibc's `__libc_message` / `__fortify_fail` / `__stack_chk_fail`
formatted complaints (the whole point of pre-redirecting stderr), plus
every trinity `outputerr()` line accumulated this run.  The
`outputerr` noise is harmless here because the on-disk bug log only
materialises on a real crash -- clean exits discard the memfd with the
process.

`buglog_path[]` / `buglog_name[]` were pre-formatted in
`init_stderr_memfd()` so the `snprintf()` doesn't happen in this
handler (not async-signal-safe per POSIX 2024 §2.4.3).  `open` /
`openat` / `lseek` / `read` / `write` / `dup2` / `close` ARE all on
the POSIX safe list.  The log is opened via `openat()` on the parked
tmp-dir handle, with `open()` of the absolute path as fallback when
the handle was never opened or the `openat()` fails.

If `init_stderr_memfd()` failed (`CONFIG_MEMFD_CREATE=n`) or this is a
child that started before that init step, `stderr_memfd` is `-1` and
we skip the drain -- the bug log still gets the in-handler backtrace +
siginfo, just without the pre-crash glibc text.  If the `open()`
itself fails (fuzzed unlink of the tmp dir, ENOSPC, ...) there is
nothing to be done; the child dies silently as it would have anyway.

The drain is capped at 1 MiB: a fuzzed child can extend the stderr
memfd to a huge sparse size, and an uncapped copy loop would
materialise the NUL holes as real bytes on tmpfs and produce multi-GB
bug logs (log-DoS).

`__abort_msg` capture (see the first section above) runs BEFORE this
drain: what glibc wrote to fd 2 may not have survived in the memfd,
while `__abort_msg` lives in this child's private address space.

The `kcov_enable_trace()` reset-fault recovery (`CONFIG_GUARD_SHARED`)
siglongjmps out of the handler before this drain, so its diagnostic
dump resets the umask and runs the drain itself before writing its
report and `_exit()`ing; the report would otherwise die in the memfd
with the child.

If neither open of the bug log works, nothing is drained and
`STDERR_FILENO` stays the child's own memfd, which no other process
reads, so what the handler writes afterwards dies with the child.  The
handler notes the open's errno on the fault beacon instead, and
`classify_child_buglog()` prints it beside the "no bug log" line.

## Guard-page attribution (`CONFIG_GUARD_SHARED`)

`emit_guard_page_attribution()` decodes a `CONFIG_GUARD_SHARED` guard-
page trip.  When `--guard-shared` wrapped a tracked region in
`PROT_NONE` pages and a fuzzer write overflows past the buffer, the
kernel raises SIGSEGV at the writing instruction with `si_addr` inside
the guard page.  Walk the tracked-region table to find the abutting
region and emit a single line naming WHICH region was overflowed,
WHICH direction (leading = underflow vs trailing = forward overflow),
how far past the edge, and the writer PC -- the one-line root cause
the hunt instrument exists to produce.

Skipped for non-SIGSEGV faults (a SIGBUS or SIGABRT can still reach
the in-handler diagnostic path but is not a guard trip by
construction).

Async-signal-safe: `guard_pages_classify` is a plain read of
`shared_regions[]`, the format path uses only the `sigsafe_*` byte
builders that `write_siginfo_safely` already relies on, and the output
is a single `write()` to the inherited stderr (which `dup2` redirected
to the per-pid bug log a few statements above).  No allocator, no
stdio, no libc lookup, no lock.

The writer PC is emitted raw rather than resolved through `dladdr()`
because `dladdr` is not on the POSIX 2024 §2.4.3 safe list and the
existing handler bans it for the same reason; the `bugs.txt`
post-parser resolves PIE-relative offsets offline against the binary's
load base, same idiom as the fault beacon's stored `fault_ip`.

## Child-op identity stamp

`stamp_childop_identity()` writes the currently-running childop's
identity (`childop=<name> op_nr=<n> last_syscall_nr=<n>\n`) to the
inherited stderr (the per-pid bug log after the `dup2` above) so the
canary queue and post-mortem grep-mining can attribute a SIGSEGV /
SIGBUS / SIGILL / SIGABRT to a specific op rather than bottoming out
at `child_process+offset` like the bare `libgcc` backtrace does.

`this_child()` reads a plain pointer set once per child in
`init_child()` (see `pids.c::set_child_cache`); `alt_op_name()` is a
pure switch over an enum with no allocation or locking.  Both are safe
to call from this handler.

Hand-rolled formatter rather than `dprintf()` so the write is a single
syscall and uses no stdio buffering -- mirrors the
`write_siginfo_safely()` pattern.  `PATH_MAX` is comfortably oversized
for `"childop=<longest-name> op_nr=<ulong> last_syscall_nr=<int>\n"`.

`last_syscall_nr` is the in-flight syscall number sourced from
`me->syscall.nr` -- the per-child syscallrecord embedded in childdata,
populated by `set_syscall_nr()` before each dispatch.  Reading a plain
`unsigned int` from process-local shm-resident memory is async-signal-
safe (no allocation, no lock, no table lookup).  We emit the NUMBER
rather than the name because the number->name map
(`get_syscall_entry` / `syscalls[].name`) is a pointer-chasing table
walk that is not on the POSIX async-signal-safe list; the `bugs.txt`
post-parser can resolve names offline.

Gate on `me->syscall.state` to avoid emitting a stale number when the
signal hit between syscalls.  `rec->nr` is only meaningfully populated
once `set_syscall_nr()` has run for the current iteration; states
UNKNOWN (child just started, never picked) and AFTER (previous call
returned, next not yet picked) both mean "no syscall in flight".  In
those cases we emit `-1` rather than a misleading number that points
at the *previous* call.

## Stopping the parent: SIGINT and SIGTERM

Children fuzz `kill()`, `tgkill()`, `rt_sigqueueinfo()`,
`pidfd_send_signal()` and friends, and `kill(-1, ...)` or a garbage pid
reaches the parent, so the parent believes only two kinds of stop
signal.  `parent_stop_reason()` (include/signals.h) decides;
`main_stop_handler()` stamps the verdict through `panic()`.

- A terminal's ctrl-c stops the run with `EXIT_SIGINT`.  n_tty raises
  it with `kill_pgrp(..., 1)`, whose `SEND_SIG_PRIV` the kernel stamps
  `SI_KERNEL`, and only that `si_code` counts.  A positive one is not
  enough: `F_SETOWN` to the parent plus `F_SETSIG(SIGINT)` on an
  `O_ASYNC` fd makes the kernel deliver SIGINT with a `POLL_*`
  `si_code` (`send_sigio_to_task()` in fs/fcntl.c keeps it, as SIGINT
  is not in `SIG_SPECIFIC_SICODES_MASK`), and `sigio_perm()` lets a
  same-uid child do that to the parent.  Such a SIGINT is ignored.
- An `SI_USER` SIGINT or SIGTERM stops it with `EXIT_USER_REQUEST`
  when `si_uid` is a uid no child can send as.  `SI_USER` is what
  `kill(2)`, and `pidfd_send_signal(2)` on a process pidfd without a
  siginfo, deliver: `kill(1)`, `timeout(1)` and systemd all arrive this
  way.  The kernel fills in `si_uid` for these and refuses a userspace
  siginfo with a non-negative `si_code` aimed at another process
  (`si_code_reserved_to_kernel()` in kernel/signal.c), so a child cannot
  forge one.  `SI_TKILL`, `SI_QUEUE` and the other negative codes are
  ignored; the queued ones carry a sender-chosen `si_uid`.
- The uids a child can send as: nobody when the parent runs as root
  (child init calls `drop_privs()`), the parent's own uid otherwise,
  and the overflow uid.  `pidfd_send_signal()` stamps `si_uid` in the
  sender's user namespace before translating it into the parent's, so
  a child inside a user namespace with no uid mapping arrives as
  `/proc/sys/kernel/overflowuid`.

Under a root parent no child can signal the parent at all:
`kill_ok_by_cred()` wants a matching uid or `CAP_KILL` in the parent's
user namespace.  The uid test is what keeps fuzzed signals out of a
non-root run, and the cost is that a non-root run cannot be stopped by
a signal from its own uid.  Stop one from root, with ctrl-c on its
terminal, or with the stop file below.  An operator whose uid is not
mapped into the parent's user namespace also arrives as the overflow
uid and is ignored.

Only the parent acts on these.  A forked child keeps the parent's
handler until `mask_signals_child()` replaces it, and a stop signal
that reaches it there, from an operator signalling every trinity
process, carries a trusted uid, so the handler checks `getpid()`
against `mainpid`.  `mypid()` would not
do: `cached_pid` still holds the parent's pid until the child reaches
`set_child_cache()`.

A child ignores SIGINT (`mask_signals_child()`).  Only the parent acts
on a ctrl-c, and the children follow `exit_reason`.
`init_child_isolate_io()` makes each child a session leader with no
controlling terminal, so a SIGINT that reaches one is a spoof, and a
handler that took it for a ctrl-c would end the whole run.
`rt_sigqueueinfo()` to itself may carry any `si_code`, `SI_KERNEL`
included, because the kernel refuses a non-negative one only when the
target is another process.  A sibling can use `F_SETOWN` and `F_SETSIG`
on it, since the children share a uid even in a root run.  And a pty the
child holds as its controlling terminal raises the real `SI_KERNEL`
SIGINT (`kill_pgrp(..., 1)` in drivers/tty/pty.c) for a `TIOCSIG` or a
0x03 written to the master.

A stop signal never relabels a shutdown already under way for a
failure: `EXIT_SIGINT` or `EXIT_USER_REQUEST` there would exit 0 and
run the end-of-run warm-start saves on a shm the failure may have
poisoned.  A clean reason is still replaced, so a stop that lands while
an epoch is winding down (`EXIT_EPOCH_DONE`) ends the run instead of
letting the next epoch start.  That includes one that lands after
`epoch_loop()` has read the reason: `reset_epoch_state()` swaps
`EXIT_EPOCH_DONE` for `STILL_RUNNING` with a compare-exchange, and when
the stop got there first it changes nothing and the loop ends the run.
Only the parent's stop paths check this: a child still writes
`EXIT_REACHED_COUNT` once the op count is reached, over any reason.

## Stop file

For a run that no signal from its own uid can stop, the parent looks
for `trinity-stop` in `trinity_tmpdir_abs()` once per main-loop tick:
the `tmp/` directory next to where trinity was started, or `/tmp` when
there was none.  Finding it stops the run with `EXIT_USER_REQUEST`, so
`touch tmp/trinity-stop` is the same-uid equivalent of an operator
SIGTERM.  `scripts/killtrin.sh` creates it for every parent it may stop
(every one as root, otherwise the invoker's own), and
`scripts/run-trinity.sh`'s cleanup does the same for its own run when
that run has a `tmp/` of its own, before either falls back to signals.
Both remove the file again when they are done.

- The name contains a `-`, which `generate_random_pathname()` never
  emits, and it is in neither the walked nor the static pathname pool,
  so a fuzzing child does not create it by accident.
- The file must be owned by the uid the run started as, or by root,
  checked with `lstat()` so a symlink is judged by its own owner.
  Same-uid children could still create it on purpose; the check keeps
  out other users (`tmp/` is chmod 0777 at startup) and, in a root run,
  the nobody children.
- The parent deletes a leftover `trinity-stop` at startup, so a request
  that outlived its run does not stop the next one.  It does not delete
  the file when acting on it: every run sharing `/tmp` should see it.
- Like a stop signal, the stop file never relabels a failure shutdown
  already under way.

## Fault signals reaching the parent

The parent installs `main_fault_handler()` for SIGABRT, SIGQUIT, SIGSEGV,
SIGBUS, SIGILL, SIGFPE, SIGTRAP and SIGSYS.  It restores the default
action and re-raises, and the run dies, only when `fault_signal_is_real()`
(include/signals.h) calls the signal a real fault or a crash of the
parent's own making.  Everything else is a child's fuzzing and is
ignored.  A real fault writes its siginfo line to stderr before the
backtrace: the parent has no fault beacon and no phase sentinels around
the unwinder, so an unwinder that faults again or hangs must not take
the siginfo line with it.

- `SI_KERNEL` is real.  It is what a terminal's ctrl-\ sends for SIGQUIT
  (`kill_pgrp(..., 1)` in n_tty) and what `force_sig()` stamps on a
  fault the kernel forces.
- A positive `si_code` on SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP or
  SIGSYS is real: those signals have signal specific si_codes, and the
  kernel reports its faults with them.
- `SI_TKILL` or `SI_USER` with `si_pid == mypid()` is real: that is
  `abort()`, `raise()` and `kill(getpid(), ...)`.  The kernel stamps
  both codes itself and refuses a userspace siginfo that carries either
  when it is aimed at another process (`si_code_reserved_to_kernel()`),
  so a child's `tgkill()` or `kill()` carries the child's pid.
- Every other negative code is noise whatever its `si_pid`, `SI_QUEUE`
  included: `rt_sigqueueinfo()` copies `si_pid` verbatim under any of
  them, so a same-uid child can name the parent.
- A `POLL_*` `si_code` on SIGABRT or SIGQUIT is not real.  `F_SETOWN`
  to the parent plus `F_SETSIG(SIGQUIT)` on an `O_ASYNC` fd makes
  `send_sigio_to_task()` deliver SIGQUIT with a `POLL_*` `si_code`,
  which an `si_code > 0` test takes for a kernel fault.  The kernel
  rewrites that code to `SI_SIGIO` only for the signals in
  `SIG_SPECIFIC_SICODES_MASK` (include/linux/signal.h): SIGILL, SIGFPE,
  SIGSEGV, SIGBUS, SIGTRAP, SIGSYS, SIGCHLD and SIGPOLL.  So six of the
  parent's eight arrive as `SI_SIGIO`, which is negative, and SIGABRT
  and SIGQUIT keep a positive code.
- `si_pid` names a sender only in some siginfo layouts.  A SIGIO's
  `si_band`, the poll mask, sits there: `POLL_IN` is 0x41 and reads as
  pid 65, and the other five read as 772, 1089, 8, 130 and 24 on x86.
  A parent with one of those pids would take a SIGIO-routed SIGSEGV,
  delivered as `SI_SIGIO`, for its own `raise()` if it trusted `si_pid`
  there.  `SI_TIMER` has a timer id there too.  So `si_pid` counts only
  under `SI_TKILL` and `SI_USER`.

The F_SETSIG sanitiser in syscalls/fs/fcntl.c is the first line.  A
child can make the parent the owner of a SIGIO, so the sanitiser routes
one only to a signal the parent ignores.  With the parent set up by
`setup_main_signals()` and a same-uid child aimed at it, the signals
sort three ways:

- Ignored, and kept: 0 (plain SIGIO) and SIGIO itself, SIGHUP, SIGUSR1,
  SIGUSR2, SIGPIPE, SIGALRM, SIGXCPU, SIGXFSZ, SIGVTALRM and SIGPROF
  (`SIG_IGN`), SIGRTMIN to SIGRTMAX (`SIG_IGN`), and SIGCHLD, SIGCONT,
  SIGURG and SIGWINCH, whose default is to ignore or continue.
- Handled, and refused: SIGINT and SIGTERM (`main_stop_handler()`),
  SIGQUIT, SIGILL, SIGTRAP, SIGABRT, SIGBUS, SIGFPE, SIGSEGV and SIGSYS
  (`main_fault_handler()`).  The parent survives them only because of
  the classifications above.
- Neither, and refused: SIGKILL, SIGSTKFLT and SIGPWR end the parent;
  SIGSTOP, SIGTSTP, SIGTTIN and SIGTTOU stop it.  The signals from 32
  to below SIGRTMIN are libc's: SIGSETXID (33 in glibc) ends the parent
  too, and their dispositions are not trinity's to set.

A refused value becomes 0, a plain SIGIO.  Values above 64 are left
alone, the kernel rejects them.  The rule lives in
`parent_ignores_sigio_as()` (include/signals.h), and
tests/parent_stop_test.c checks every signal it allows against
`setup_main_signals()`, so dropping a `SIG_IGN` there fails the test.

The sanitiser is not the last word.  Chain substitution rewrites the cmd
slot, and the RedQueen pin either slot, after it has run, so a cmd can
turn into F_SETSIG over an arg another cmd's arm drew: a seal or notify
mask reaches 9, 16, 19 to 22 and 30, and an fd number can be any signal.
fcntl's `.vet_final` hook (syscalls/fs/fcntl.c), which
`validate_arg_coupling()` runs at dispatch, is the second line.  It
reads the pair the way the kernel does, the cmd as an unsigned int and
the arg as an int (`do_fcntl()` in fs/fcntl.c), so neither half of a
64-bit slot can hide a signal, and it turns a refused one into 0.
tests/dispatch_extrafork_test.c runs every value through
`do_syscall()`.

For the ten handled signals the classification above is a third line,
for a signal that got past both.  SIGKILL, SIGSTOP, SIGTSTP, SIGTTIN,
SIGTTOU, SIGSTKFLT, SIGPWR and 33 have nothing beyond them and F_SETOWN
never naming the parent (`get_pid()` skips `mainpid`, and the OBJ_PID
pool rejects it).

## Fault signals reaching a child

`mask_signals_child()` installs `child_fault_handler()` for SIGSEGV,
SIGABRT, SIGBUS and SIGILL.  It judges them by the parent's rule,
`fault_signal_is_real()` (include/signals.h): a real fault, or the
child's own `abort()`, `raise()` or `kill(getpid(), ...)`, goes on to the
crash path, and anything else returns and lets the child carry on.
`writer_trap_handler()`, which it installs for SIGTRAP, asks the same
rule (see "SIGTRAP handler for the writer-pinning canary").

Children fuzz `kill()`, `tgkill()`, `rt_sigqueueinfo()` and
`pidfd_send_signal()` at one another, so `si_pid` is believed only where
the kernel stamps it:

- `SI_USER` and `SI_TKILL` carry the sender's own pid, and the kernel
  refuses a userspace siginfo with either aimed at another process
  (`si_code_reserved_to_kernel()`).
- `rt_sigqueueinfo()` copies `si_pid` verbatim under every other
  negative code, so a sibling can name the receiver in an `SI_QUEUE`,
  `SI_MESGQ` or `SI_ASYNCIO` signal.  A SIGIO routed by `F_SETSIG` has
  `si_band` where `si_pid` would be (a SIGSEGV that arrives as
  `SI_SIGIO` for a `POLL_IN` reads as pid 65 on x86), and an `SI_TIMER`
  signal has its timer id there.  A sibling that could pass any of these
  for the child's own signal would end the child quietly while it was in
  `do_syscall()`, and make it write a bug log when it was not.
- A positive `si_code` on SIGABRT is a `POLL_*` code from `F_SETSIG`, not
  a fault, as it is for the parent.  On SIGSEGV, SIGBUS and SIGILL it is
  the kernel's.

Of the signals that pass, an `SI_USER` or `SI_TKILL` one with the child's
own pid is the child's own fuzzing when `in_do_syscall` is set, and it
exits quietly rather than log a bug; outside `do_syscall()` it is
`abort()` or a crash, and is logged.  A signal the child queued at itself
with `rt_sigqueueinfo()` under another code cannot be told from a
sibling's, and is ignored like one.  tests/child_fault_test.c delivers
each of these shapes for real to a task with `mask_signals_child()`'s
dispositions and checks which of the three things the handler does with
it: ignore it, drop it quietly, or take it for a fault.

The handlers that guard a walk of a mapping against a sibling's
`munmap()` or hole punch take SIGBUS and SIGSEGV for the duration of the
walk, mm/fault-read.c and mm/fault-write.c, and SIGBUS in
childops/mm/pagecache-canary-check.c.  They ask the same question first.
A fault inside the walked range abandons the walk.  A fault outside it,
and a signal the child sent itself, go on to the handler
`mask_signals_child()` installed, so that its beacon and bug log are kept.
Anything else is ignored.  Left to the canonical handler it would be
ignored there too, but a child whose disposition a fuzzed `rt_sigaction()`
has replaced would have the walker restore that disposition and
`raise()`, ending itself for a sibling's `SI_QUEUE`.
tests/child_fault_test.c lands each shape inside a walk of
`random_map_readfn()` and `random_map_writefn()`.  The canary's handler
has the same shape, but its walk is inside a childop that needs the
canary file pool, which the test binary has not.
