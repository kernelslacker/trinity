# childops/ — Scripted/stateful per-child fuzz workloads for Trinity

Trinity's default fuzzing loop (`random_syscall/`) picks one syscall in
isolation per iteration. Some kernel bug classes (UAF/refcount races,
teardown-vs-lookup races, multi-step object lifecycles) only surface when a
specific *sequence* of syscalls runs with real state threaded through it.
childops/ is where those scripted sequences live: each "childop" is
a self-contained C function, dispatched instead of a random
syscall for the current fork'd child, that drives a fixed or semi-fixed
sequence against one kernel subsystem/feature/race window.

The set is deliberately small. An earlier tree carried 168 dispatched ops;
runtime coverage data showed most of them producing no new edges over a full
run while the picker's dormant gate progressively starved them, so only the
ops with measured edge yield were kept. Adding one back is fine — the bar is
evidence that it reaches something the random-syscall path does not.

## Files

### Structural pattern

Each dispatched op exports a single `bool <op>(struct childdata *)`
entry point, in one `.c` file or a small cluster behind it. Registration
is by extern symbol through the X-macro registry in `include/childop.def`,
which expands into the enum, the dispatch table, the name lookup, the
outer-KCOV-bracket eligibility switch, the canary judge, and the picker's
slot/dormant-gate arrays. There is no path coupling: the Makefile needs a
glob line per directory, and a new op needs a `childop.def` row.

## Notes

- The looping ops (`xattr_thrash`, `epoll_volatility`, `vsock_transport_churn`,
  `rxrpc_key_install`) bound themselves twice, by an iteration cap and a
  200 ms wall-clock budget, both well inside the `alarm(1)` that
  `child/child.c` arms around every alt-op, so a wedged kernel path still
  trips the stall detector.
- `vsock_transport_churn` forks (through `userns_run_in_ns()`),
  `race_grandchild` forks a contained threaded grandchild an invocation,
  and `io_uring_churn`'s WAITID scenario forks a helper. They are the
  membership of the pid-heavy suppression set
  (`child/child-canary-policy.c`); anything else that grows an inner fork
  belongs there too. The canary picker defers new windows for them during
  a fork-pressure drain, and the normal picker drops a suppressed
  dormant-0 or promoted pick to a syscall, on the deadline the child
  forked with; an active window runs on a dedicated slot and is not
  interrupted.
- `race_grandchild` is bracketless and counter-judged: kcov is per task,
  so its canary window is 256 judged runs, past every instant refusal,
  on causal counters the customers under `race/` report over a private
  page.  Those customers see no bookkeeping header, on the
  grandchild-containment gate's allowlist; `misc/race-grandchild.c` is
  the shm side of the fork, and `lib/grandchild*.c` own the harness,
  containment and threads.
- `io_uring_churn` (`childops/misc/io-uring-churn*.c`) is dormant 0,
  outer-bracketed and edge-judged, and bounds itself harder than the
  looping ops: no drive batch past 30 ms, every ring wait clamped to a
  45 ms invocation deadline (plus 5 ms to reap a killed helper), 8
  batches and 128 SQEs with the teardown's reserve held back. Private
  rings and sacrificial objects only; an fd epoch still live at close
  recycles the child by a FAIL return, and so does a request still
  live that may write user memory, which leaves its regions mapped.
