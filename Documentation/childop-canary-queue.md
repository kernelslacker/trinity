# childop-canary-queue

The dormant-childop canary promotion queue runs one dormant op at a
time on a reserved canary child for a fixed budget, and promotes it
into the random alt-op picker when its judge passes it without the
child self-crashing.  An edge-judged op has its runtime gate
(`dormant_op_disabled[]`) flipped for the window and must produce new
clean-bracket edges; a counter-judged op, whose work a per-task
bracket cannot see, stays out of the random picker until promotion and
is judged on its own causal counters.  Failed canaries are demoted
with a backoff.  The slots are carved from the front of the existing
`--alt-op-children` pool.

No childop implementation is modified by this queue.  A broken op is
detected via the demote path; the cure is to leave it dormant.

## COW seeding vs shm residency

State lives entirely in parent-private static memory.  The gate vector
(`dormant_op_disabled[]`) and the dense `enabled_altops[]` vector
rebuilt from it are seeded into children by `fork()` COW, so the
INITIAL snapshot is shared, but they are not shm-resident: any runtime
flip from `dormant_op_set()` is parent-only.

## Propagation model

State changes here are seen by NEW children (next respawn forward).
Already-running random children -- those at slot index
>= `alt_op_children`, where `pick_op_type()` may select an alt-op with
~5% probability -- continue with their fork-time snapshot of
`dormant_op_disabled[]` / `enabled_altops[]` until they exit.  Slot
turnover (the natural respawn cadence) propagates the new state
organically across the fleet.  Dedicated canary slots (the first
`canary_slots` indices) re-stamp their op_type on every respawn via
`assign_dedicated_alt_op()` and so always see the current queue state.

## Why runtime flips are not published

Runtime promotions/demotions are deliberately not published into the
shared region: already-forked random children would need an
shm-resident gate (plus persistence) to observe them, and that cost is
not paid here.

## First-pass order

`canary_queue_init()` builds a per-epoch random shuffle of every eligible
dormant op, and the picker consumes it in that order before the FIFO walk
over the remaining dormant ops (enum order, wrapping).  There is no static
priority list, so nothing here goes stale as ops are added or removed.
`--canary-seed` replaces the shuffle with an operator-chosen order.

## --alt-op-children

Reserve `N` children to run dedicated alt ops
(`inode_spewer`, `xattr_thrash`, `epoll_volatility`, `procfs_writer`)
round-robin instead of mixing them at ~5% in every child.  The reserved
children get concentrated dispatch of the alt ops; the rest of the fleet
stays free to focus on the random syscall picker.

Default: `max(2, --children/8)`.

## --canary-seed

Replace the per-epoch random first-pass order with an explicit priority
list.  Accepts a comma-separated list of childop names; names match
`alt_op_name` (e.g. `xattr_thrash,epoll_volatility`).  Unknown names
abort startup.  Use this when a targeted run needs a specific dormant
op promoted first.

## --canary-slots

Reserve `N` slots from the front of `--alt-op-children` to run the
dormant-op canary queue.  Default: `min(alt-op-children, 2)` when
unset.  Clamped to `min(N, alt_op_children)`; `N=0` disables the
queue identically to `--no-canary-queue`.

## --canary-window

Invocations of an edge-judged canary op per window.  Counted against the
per-op invocation counter, not the fleet-wide op count, so window
size is independent of `-C` and `--canary-slots`.  Lower windows are
too noisy to promote on; higher windows let a useless op squat a
slot for too long.  Default 10000, range 1000..1000000.  An edge
window whose invocation count stands still for 600 s, from its open or
from its last return, is demoted as wedged.  A second crash of the
op's children closes either kind of window at the next tick, demoted
`crash_threshold`.

A counter-judged op ignores this knob, and the plateau halving.  Its
window is a flat 256 judged runs -- forks attempted past every instant
refusal, so a cap, an unreapable debit or an excluded customer cannot
fill it with invocations that ran nothing.  It promotes on at least 16
accepted setups, two thirds of those on the data path, and no more
than one bad exit in sixteen judged runs, prologue and fork failures
included: one perfect customer of six on a host refusing the rest can
pass, and one systematically broken customer cannot hide behind five
good ones.  Only the dedicated canary slots run it for the whole
window.  A window still incomplete at 600 s is judged on what ran if
at least half of it did, demoted `counter_stalled` below that, and
wedged only if no dispatch ever returned.  One CPU of parent affinity
can never prove overlap, and the first counter window says so once.

## --no-canary-queue

Disable the dormant-childop canary queue entirely.  The dormant gate
is consulted as a static compile-time vector and no canary slots are
reserved.  Use this to revert the canary machinery off completely
for A/B comparisons against a build without the queue.

## --childop-kcov-attribution

Per-childop KCOV attribution mode.  Controls whether alt-op edges
are attributed to the per-childop `edges_clean` counter (the signal
`adapt_budget` and the edge judge consume) or only to the
diagnostic `edges_discovered` global-delta comparator.

- `off`: no bracketing; `childop_edges_clean` stays zero.  Budget
  multipliers stay at unity and edge-judged canary windows always
  demote on `zero_edges`.  A counter-judged window reads no bracket
  and is unaffected.
- `dual` (default): bracket the eligible alt-op dispatches the
  `--childop-kcov-sample` sampler picks (one in four by default, N=1
  brackets every dispatch) and publish the per-call edge delta to
  `childop_edges_clean` -- `adapt_budget` and the edge judge consume
  this clean signal; the global-delta path keeps writing
  `childop_edges_discovered` for bracket-eligible ops as a diagnostic
  comparator.  A bracketless op gets neither counter, so concurrent
  runs cannot claim a sibling's edge in the plateau classifier.
- `on`: reserved; identical to `dual` until the discovered counter
  is retired.

## --fork-pressure-drain

Under sustained `fork()` failure (`>=100` consecutive
`spawn_child` failures), suppress pid-heavy ops for 30 s so neither
picker piles new fork demand on a parent already losing the spawn
race.  The canary picker defers new windows only, so an active
window -- a counter window's judged runs included -- is never
interrupted; the normal picker drops a suppressed dormant-0 or
promoted pick to a syscall, on the parent-private deadline the child
forked with, as it reads the dormant gate.

The pid-heavy set is whichever ops fork a worker of their own:
`vsock_transport_churn` (reaches `fork()` through
`userns_run_in_ns()`), `race_grandchild` (a contained threaded
grandchild an invocation) and `io_uring_churn` (its WAITID scenario
forks a helper).  It is declared in `child/child-canary-policy.c`;
an op that grows an inner fork belongs there too.  Default off;
opt-in only.
