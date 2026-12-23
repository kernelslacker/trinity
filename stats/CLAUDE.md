# stats/ - Telemetry, Aggregation, and Reporting Subsystem

Central counter collection, aggregation, and dump layer for Trinity. Most
subsystems (kcov, cmp_hints, childops, random_syscall, corruption defenses)
bump counters here; this directory turns those counters into text, JSON, JSONL
timeseries, and periodic operator-facing dumps.

## Layout

| Path | Role |
|---|---|
| stats.c | Shutdown report orchestrator. `dump_stats()` owns section order only. |
| common.c | Shared helpers: text-PC check, op names, row printer, top-N insert. |
| dump/syscall.c | Runtime header, syscall category histogram, per-syscall summary tables, wedge top-Ns. |
| dump/fd.c | FD lifecycle/provider summaries. |
| dump/shared-buffer.c | Shared-buffer misc and range-overlap offender summary. |
| dump/oracle.c | Oracle anomaly counters. |
| dump/subsystems.c | Fuzzer subsystem counters: VFS writes, genl and nfnl families, netlink generator, rtnl ack oracle, bpf fd provider, eBPF generator, zombie slots. |
| dump/corruption.c | Corruption, deferred-free, pool, and paired-fd diagnostics. |
| dump/strategy.c | Strategy, plateau, picker, and per-syscall CMP-insert summaries. |
| dump/corpus-tail.c | Minicorpus, cmp_hints, taint, and late tail summaries. |
| childop/local.c | Local childop run rows, decay recency, fd-delta, and topology-pair shadow dumps. |
| childop/ranked.c | Ranked childop tables: wall time, edges, util, skips, wedges. |
| network/childops.c | Network childop aggregate sections. |
| kcov/dump.c | Shutdown KCOV coverage and comparison diagnostics block — only the renderer ordering; the blocks live in the `kcov/dump-*.c` siblings. |
| kcov/dump-base.c | Base KCOV counters, warm known-hits, exit-edge delta and totals. |
| kcov/dump-topn.c | Top-edges / cold-syscall, per-syscall yield and dedup top-Ns. |
| kcov/dump-remote.c | Remote-mode views: edge producers, remote-only edge winners, remote-enable health, wasted-remote syscalls. |
| kcov/dump-reexec.c | CMP hint tier, reexec, and ring replay blocks. |
| kcov/dump-shadow.c | Shadow measurements, KCOV probe costs, KCOV dispatch stats. |
| periodic/top-syscalls.c | Per-syscall bandit/explorer/frontier/RQ/warm-reserve top-N deltas. |
| periodic/vma.c | Parent `/proc/self/maps` line count plus the count each child publishes of its own (`vma_count_child_sample()`), for VMA-leak triage; the parent never opens a child's maps. |

## Data Model

Two parallel counter stores, by design:

1. **`shm->stats`** (kernel-visible shared memory, `include/stats.h`) - the
   original counter store. Hundreds of childop-specific counters are declared
   once via `STAT_FIELD()`/`STAT_FIELD_SUB()` and grouped into `stat_category`
   tables — one per subsystem under `stats/subsys/`, with the leftover
   cross-prefix and staged tables under `stats/categories/`. Childops still increment
   most of these directly; a wild
   kernel write via a fuzzed syscall arg can scribble these fields, which the
   corruption-defense layer treats as expected noise for this class of counter.
2. **`struct stats_aggregate parent_stats`** (`stats-ring.c`, MAP_PRIVATE, not
   kernel-visible) - the hardened path for hot/security-relevant counters
   (op count, fault injection, corrupt-ptr attribution, per-syscall CMP
   attempts, syscall-category histogram, successes/failures). Children enqueue
   deltas into a per-child SPSC ring (`enum stats_field` + `aux` + `delta`,
   `include/stats_ring.h`); the parent is the sole drainer/writer, so a wild
   kernel store can no longer corrupt the authoritative copy directly.

## Key Design

1. **Descriptor tables by domain** - a new direct-shm counter is added by
   declaring the struct member in the subsystem's `stats/subsys/<subsys>.h`
   and appending one `STAT_FIELD_SUB()` row to the matching
   `stats/subsys/<subsys>.c` (or, for the cross-prefix and staged tables,
   `stats/categories/`). Text and JSON renderers both walk the descriptors,
   so they cannot drift from the struct layout.  A row that reads
   `parent_stats` (`.from_aggregate`) or emits N consecutive counters as a
   JSON array (`.n_elems`) is spelled as a raw designated initializer, which
   the `stats-json-schema` gate reads like the macro rows.
2. **SPSC ring for hardened counters** - hot/security-relevant fields move
   through `stats_ring_enqueue()` into `parent_stats`. A contributor adding a
   new security-relevant counter should choose this path rather than direct
   `shm->stats` writes.

## Integration Points

- `main/loop.c` `run_periodic_surfaces()` calls the rate-limited periodic
  surfaces: corrupt-pointer spike check, defense counters, cost pool, top
  syscalls, VMA count, and cmp_hints periodic diagnostics.
- `main/trinity.c` calls `dump_stats()` once at shutdown; this is the sole entry
  point for the full text/JSON report.
- `stats/stats-ring.c` `stats_ring_drain_all()` drains each live child's SPSC
  ring into `parent_stats` once per parent main-loop iteration.
- `kcov/` feeds KCOV counters rendered by `stats/kcov/dump.c` and JSON KCOV
  sections in `stats/json/kcov.c`; `kcov/lifecycle.c` also enqueues ring deltas.
- `cmp_hints/` feeds the periodic front-end in `stats/kcov/cmp/`; top
  per-syscall CMP insert rows in the shutdown report are rendered from
  `stats/dump/strategy.c` and `stats/kcov/dump.c`.
- `strategy/strategy-stats-dump.c` provides a separate operator summary called
  from `dump_stats()` alongside the stats-owned sections.
- `child-altop-score.c` owns `childop_score_dump()` and
  `childop_outcome_window_dump()`; `dump_stats()` invokes them as part of the
  childop block.
- `include/stats.h`, `include/stats-internal.h`, and `include/stats_ring.h` are
  the three headers this directory is built around: shared-memory counter
  layout, private cross-file stats interfaces, and ring slot definitions.

## Areas of Attention

1. **`stats/kcov/cmp/periodic.c` still owns the time-gated periodic dump
   orchestrator** - previous-window snapshots and any-delta gates live here.
   The render blocks are per-domain siblings (the burst-drain and callsite
   blocks no sibling owns are static helpers in this file).  The window
   state is two structs: `struct cmp_window` holds every counter the dump
   differences, and the snapshot, the previous snapshot and the delta are
   three values of it, so arming and committing a window are struct copies
   and the delta and the any-delta gate are loops over its words;
   `struct cmp_levels` holds the values printed as they stand.  A new
   top-level periodic counter adds a `cmp_window` member, its load in
   `cmp_window_snapshot()`, and a row in one of the rate-row tables or a
   render call here.
2. **The shutdown KCOV block is a five-way render family** -
   `stats/kcov/dump.c` holds only the ordering; base, top-N, remote, reexec
   and shadow blocks live in `stats/kcov/dump-<domain>.c` behind
   `dump-internal.h`, so a new KCOV block goes in the matching domain file
   plus one prototype and one ordered call.
3. **JSON descriptor ownership is still mixed** - `stats/json/` mirrors
   the text-dump layout (common, syscalls, kcov, minicorpus, cmp-hints,
   core, network, tail, type_graph, dump), but `stats/json/core.c` still owns
   JSON-local descriptor tables that would more naturally live under
   `stats/subsys/` or `stats/categories/` (`network.c` and `tail.c` only
   compose categories defined elsewhere).  Follow-up
   work should migrate one domain at a time, keeping schema order unchanged.
4. **Counter-store choice is still manual** - direct `shm->stats` fields remain
   writable by a wild kernel store; only the ring-fed `parent_stats` aggregate is
   hardened. Review new counters for whether they are telemetry or authoritative
   control/diagnostic state.
5. **Ring pointer hardening is load-bearing** - `expected_stats_rings[]` covers
   an observed recycled child-slot failure mode (a late write leaving a wild
   `child->stats_ring`), not a theoretical cleanup.  It is only trustworthy
   while it stays in parent-private memory; do not move it into a shared pool.
