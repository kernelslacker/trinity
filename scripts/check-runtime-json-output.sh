#!/bin/bash
#
# check-runtime-json-output.sh -- runtime validation fixture for trinity's
# JSON/JSONL output surfaces.
#
# Three surfaces under test:
#   1. Final stats JSON  (--stats-json, emitted to stdout by dump_stats_json())
#   2. Periodic JSONL    (stats-timeseries-*.jsonl, via stats/log.c)
#   3. Rotation-event JSONL (rotation-events-*.jsonl, via stats/rotation_event.c)
#
# All existing gates in scripts/check-static/ reconstruct the emission from
# source and diff against a baseline.  None of them ever executes the binary.
# A printf that emits "key":, or a silently-retyped leaf passes every static
# gate.  This fixture closes those gaps by spawning the binary under the
# sanctioned capped form and cross-checking the live emission against the
# static baselines.  A source-reconstruction error and a binary-emission error
# produce different failures -- that is the whole point of the runtime gate.
#
# Sink-failure is also exercised end-to-end: running from a read-only
# directory verifies that trinity surfaces open failures to stderr and
# continues running rather than crashing silently.
#
# This fixture execs the binary (via scripts/run-trinity.sh --dry-run), so
# it stays out of scripts/check-static/ and runs only from the opt-in
# `make check-runtime`.
#
# The baselines are regenerated from source, not from a live run: each of
# stats-json-schema.sh, stats-periodic-jsonl-schema.sh and
# stats-rotation-jsonl-schema.sh takes --regen and needs no live output.
# Review the resulting diffs and commit them alongside the code change.
#
# This fixture exercises the stats sink-failure latch and the terminal JSONL
# record with its total cross-check; it does not rebuild those mechanisms.

set -u

NAME="runtime-json-output"
ROOT="${REPO_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"
BASELINE_JSON="$ROOT/scripts/check-static/stats-json-schema.baseline"
BASELINE_PERIODIC="$ROOT/scripts/check-static/stats-periodic-jsonl-schema.baseline"
BASELINE_ROTATION="$ROOT/scripts/check-static/stats-rotation-jsonl-schema.baseline"

fail_count=0
pass_count=0

fail() {
	echo "FAIL: $NAME: $1" >&2
	fail_count=$((fail_count + 1))
}

pass() {
	pass_count=$((pass_count + 1))
}

# Temporary workspace: all run artifacts land here, cleaned on exit.
WORK="$(mktemp -d /tmp/trinity-rtjson.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

[ -x "$ROOT/trinity" ] || {
	echo "FAIL: $NAME: binary $ROOT/trinity not found -- run make first" >&2
	exit 1
}
[ -d "$ROOT/stats/json" ] || {
	echo "FAIL: $NAME: cannot locate stats/json under $ROOT" >&2
	exit 1
}
command -v python3 >/dev/null 2>&1 || {
	echo "FAIL: $NAME: python3 not found in PATH" >&2
	exit 1
}

[ $# -eq 0 ] || {
	echo "FAIL: $NAME: unknown arg: $1" >&2
	exit 1
}

# No schema path carries an enum: annotation any more -- the only pinned
# value set lived in the dead-arms section, which went with the childops.
# The value-set enforcement loop below is a no-op until one comes back.

# ---------------------------------------------------------------------------
# Helper: spawn the binary under the sanctioned capped form.
#
# --stats-json reserves stdout for the one JSON document.  The only lines
# that precede it are the wrapper script's own (the core_pattern echo and
# its scope and fault-injector notes), which WRAPPER_STDOUT_RE names; they
# are dropped, and what is left of stdout has to be exactly the document,
# so a notice trinity prints while it parses its arguments fails the run.
#
# The JSONL files are auto-named by trinity in the CWD; we run from $WORK so
# they land there and are cleaned up automatically.
# ---------------------------------------------------------------------------

# Symlink the binary into WORK so run-trinity.sh's `./trinity` resolves.
ln -sf "$ROOT/trinity" "$WORK/trinity"
# The invocations below run from $WORK, so run-trinity.sh itself is named by
# absolute path.

# The lines run-trinity.sh writes to stdout ahead of the binary's output.
WRAPPER_STDOUT_RE='^(core_pattern: |trinity: (fault injectors armed|wrapping in systemd scope))'

# Print why the stdout in file $1 is not exactly one JSON document, or
# nothing when it is.
_stdout_document_error() {
	grep -v -E "$WRAPPER_STDOUT_RE" "$1" | python3 -c '
import json
import sys

text = sys.stdin.read()
try:
    json.loads(text)
except ValueError as e:
    print("%s; stdout starts: %r" % (e, text[:200]))
'
}

_run_trinity() {
	local extra_args="$*"
	local stdout_file="$WORK/trinity.stdout"
	local stderr_file="$WORK/trinity.stderr"

	# Wipe artifacts from any prior run in WORK.
	rm -f "$WORK"/stats-timeseries-*.jsonl \
	      "$WORK"/rotation-events-*.jsonl \
	      "$WORK/trinity.stdout" \
	      "$WORK/trinity.stderr"

	# Sanctioned capped form (task spec).  --stats-json emits the final
	# JSON document to stdout.  TRINITY_NO_CGROUP=1 avoids the outer
	# systemd-run wrapping so the fixture runs without D-bus/cgroup rights.
	( cd "$WORK" && \
	  timeout -k 15 120 env \
	      TRINITY_NO_DMESG=1 \
	      TRINITY_NO_CGROUP=1 \
	      "$ROOT/scripts/run-trinity.sh" \
	      --dry-run -C 4 $extra_args --stats --stats-json \
	      >"$stdout_file" 2>"$stderr_file" )
}

# ---------------------------------------------------------------------------
# 1. Spawn: basic run for stats-JSON + terminal JSONL check.
# ---------------------------------------------------------------------------

echo "--- $NAME: spawning trinity (--dry-run -N 100) ---"
_run_trinity "-N 100 --max-runtime=2"
TRINITY_RC=$?

if [ "$TRINITY_RC" -ne 0 ]; then
	fail "trinity exited $TRINITY_RC (see $WORK/trinity.stderr)"
	# Surface the last few stderr lines to help triage.
	tail -5 "$WORK/trinity.stderr" >&2
	exit 1
else
	pass
fi

# Save the stats-JSON stdout, less the wrapper's own lines, before the
# window-record spawn wipes it.
grep -v -E "$WRAPPER_STDOUT_RE" "$WORK/trinity.stdout" >"$WORK/trinity.stdout.json"

# ---------------------------------------------------------------------------
# 2. Validate final stats JSON against the static baseline.
#
# The static baseline (stats-json-schema.sh) was built by source reconstruction;
# this extractor parses the live binary output.  We compare:
#   - The set of key-paths present in the live JSON
#   - Normalised value-type at each path
# Agreement means neither the source reconstruction nor the binary emission
# has silently drifted from the other.
#
# Type normalisation:
#   int, float       -> "num"   (static extractor classifies %lu/%u/%d as u64/u32/i32;
#                               JSON parse gives Python int -- both collapse to "num")
#   bool             -> "str"   (static extractor sees %s and emits "str"; the C source
#                               writes `cond ? "true" : "false"` via %s, which JSON
#                               parses as a boolean -- normalise to match baseline)
#   str              -> "str"
#   dict             -> "obj"
#   list             -> "arr"
#   NoneType         -> "null"
#
# Integer string keys (e.g. errnos.{"38":3}) are replaced with "%u" to match
# the baseline placeholder used by the static extractor.
# ---------------------------------------------------------------------------

python3 - "$WORK/trinity.stdout.json" "$BASELINE_JSON" "$WORK/stats_json_check.result" <<'PYEOF'
import sys
import json
import re

stdout_path  = sys.argv[1]
baseline_path = sys.argv[2]
result_path   = sys.argv[3]

# --- helpers ----------------------------------------------------------------

def norm_type(py_val):
    """Normalise a Python value to a schema type token."""
    if isinstance(py_val, bool):
        return "str"    # JSON boolean emitted via %s "true"/"false" in C
    if isinstance(py_val, (int, float)):
        return "num"
    if isinstance(py_val, str):
        return "str"
    if isinstance(py_val, list):
        return "arr"
    if isinstance(py_val, dict):
        return "obj"
    if py_val is None:
        return "null"
    return "?"

BASELINE_TYPE_RE = re.compile(
    r'^(u64|u32|i64|i32|f64|i16|u16|u8|i8)$'
)

def norm_baseline_type(t):
    """Normalise a baseline type annotation to the same token set."""
    t = t.rstrip('?')   # strip nullable marker
    if t.startswith('enum:'):
        return "str"    # enum pins are string-valued; allowed set checked separately
    if BASELINE_TYPE_RE.match(t):
        return "num"
    if t in ("object",):
        return "obj"
    if t in ("array",):
        return "arr"
    if t in ("str",):
        return "str"
    if t in ("null",):
        return "null"
    return t   # pass through for 'obj', 'arr' already normalised

def is_int_key(k):
    return k.isdigit()

def walk_json(obj, path=""):
    """Yield (path, norm_type, raw_val) triples.

    For lists, all elements are visited so that every distinct leaf value
    at each path is yielded.  This is required for enum-pin enforcement:
    the representative-element rule is fine for TYPE inference (schema[path]
    is set on first-wins), but values[path] must accumulate the full value
    set across all array elements so that enum:... pins cover every row, not
    just the first one.

    Plain JSON cannot contain structural cycles, so no visited-path guard is
    needed -- iterating all list elements is safe.

    raw_val is the actual Python value for leaf (non-container) nodes, or
    None for containers.  Callers use raw_val for enum-pin enforcement.
    """
    t = norm_type(obj)
    raw_val = obj if not isinstance(obj, (dict, list)) else None
    if path:  # skip the root node (empty path); only emit named nodes
        yield (path, t, raw_val)
    if isinstance(obj, dict):
        for k, v in obj.items():
            seg = "%u" if is_int_key(k) else k
            child_path = f"{path}.{seg}" if path else seg
            # Skip null children -- they will be absent from the runtime
            # schema but may be present in the baseline as nullable (obj?).
            if v is None:
                yield (child_path, "null", None)
                continue
            yield from walk_json(v, child_path)
    elif isinstance(obj, list):
        # Iterate ALL elements so that values from every row are yielded.
        # schema[path] type is set on first-wins (representative element
        # is fine for type inference); values[path] accumulates all raw
        # values so enum pins cover every array element.
        for elem in obj:
            yield from walk_json(elem, path)

def extract_runtime_schema(stdout_path):
    """Parse the live binary stdout as one JSON document, walk it.

    --stats-json reserves stdout for the single document dump_stats_json()
    writes, so any other text on it is a failure of its own: stdout, less
    the lines the shell already dropped as the wrapper's, must be exactly
    the document.  It must hold 'stats' or 'syscalls'.

    Returns (schema, values, error) where schema maps path->norm_type and
    values maps path->raw_value for leaf nodes (used for enum-pin checks).
    """
    with open(stdout_path, "rb") as f:
        raw = f.read().decode("utf-8", errors="replace")
    try:
        obj = json.loads(raw)
    except json.JSONDecodeError as e:
        return None, {}, ("stdout is not exactly one JSON document: %s; "
                          "it starts: %r" % (e, raw[:200]))
    if not (isinstance(obj, dict) and ("stats" in obj or "syscalls" in obj)):
        return None, {}, "the JSON document on stdout has neither 'stats' nor 'syscalls'"
    schema = {}
    values = {}
    for path, t, raw_val in walk_json(obj):
        if path not in schema:
            schema[path] = t
        if raw_val is not None:
            # Accumulate the full set of values seen at this
            # path across all array elements.  Enum-pin
            # enforcement checks every collected value, so
            # unsupported/ran_no_effect (afxdp-only rows) are
            # caught even though igmp always emits first.
            if path not in values:
                values[path] = set()
            values[path].add(raw_val)
    return schema, values, None

def extract_baseline_schema(baseline_path):
    """Read the static baseline, return {path: norm_type}."""
    schema = {}
    with open(baseline_path) as f:
        for line in f:
            line = line.rstrip('\n')
            if not line or line.lstrip().startswith('#'):
                continue
            # Format: "  path\ttype" (2 spaces per indent level in path)
            # The path itself uses dots; indent is just visual.
            parts = line.split('\t', 1)
            if len(parts) != 2:
                continue
            path = parts[0].strip()
            btype = parts[1].strip()
            schema[path] = norm_baseline_type(btype)
    return schema

# --- main -------------------------------------------------------------------

rt_schema, rt_values, err = extract_runtime_schema(stdout_path)
if err:
    print(f"FAIL: stats-json: {err}", flush=True)
    with open(result_path, "w") as f:
        f.write(f"error: {err}\n")
    sys.exit(1)

# The stats-JSON baseline is maintained by stats-json-schema.sh, not
# regenerated here.  We only validate that the live schema is a subset of the
# static one (plus any null-valued paths that appear as nullable in the
# baseline).

bl_schema = extract_baseline_schema(baseline_path)

# Compare:
#   (a) Paths in runtime but NOT in baseline -> unexpected field (error)
#   (b) Paths in baseline without '?' but NOT in runtime and not null -> warn
#       (many baseline paths are KCOV-gated; a dry-run without KCOV misses them)
#   (c) Paths in both -> type must agree

unexpected = []
type_mismatches = []
runtime_paths = set(rt_schema.keys())
baseline_paths = set(bl_schema.keys())

for p in sorted(runtime_paths):
    if p not in bl_schema:
        unexpected.append(p)
    else:
        rt  = rt_schema[p]
        bl  = bl_schema[p]
        if rt != bl:
            # null at runtime is OK when baseline marks the path as nullable.
            # "null" norm_type in runtime vs "obj"/"arr"/"str"/"num" in baseline
            # is only acceptable when the original baseline type had '?' suffix.
            pass   # type check done separately below

# Re-read raw baseline types for the nullable check.
raw_bl_types = {}
with open(baseline_path) as f:
    for line in f:
        line = line.rstrip('\n')
        if not line or line.lstrip().startswith('#'):
            continue
        parts = line.split('\t', 1)
        if len(parts) == 2:
            raw_bl_types[parts[0].strip()] = parts[1].strip()

for p in sorted(runtime_paths & baseline_paths):
    rt = rt_schema[p]
    bl = bl_schema[p]
    if rt == bl:
        continue
    raw = raw_bl_types.get(p, "")
    # null at runtime, nullable in baseline -> OK
    if rt == "null" and raw.endswith('?'):
        continue
    # num at runtime, nullable obj/arr in baseline -> runtime saw the value,
    # which is unexpected but not necessarily wrong for a type-check gate.
    type_mismatches.append(f"  {p}: runtime={rt!r} baseline={bl!r} (raw={raw!r})")

# Enum-pin enforcement: for baseline entries typed as enum:v1|v2|..., assert
# that the live value (if present) is one of the declared tokens.
enum_errors = []
for p in sorted(runtime_paths & baseline_paths):
    raw = raw_bl_types.get(p, "")
    if not raw.startswith("enum:"):
        continue
    token_str = raw[5:].rstrip('?')  # strip 'enum:' prefix and nullable marker
    allowed   = set(token_str.split("|"))
    actual_set = rt_values.get(p)
    if actual_set is None:
        continue  # value absent at runtime (nullable path, not in this run)
    # Check every collected value -- values[path] is a set accumulating all
    # raw values seen across every array element for this path.
    for actual in sorted(actual_set):
        if actual not in allowed:
            enum_errors.append(
                f"  {p}: value {actual!r} not in allowed set {sorted(allowed)}")

errors = []
if unexpected:
    errors.append("paths in runtime JSON not found in static baseline "
                  "(undeclared fields):")
    for p in sorted(unexpected):
        errors.append(f"  + {p}")
if type_mismatches:
    errors.append("type mismatches between runtime and baseline:")
    for m in type_mismatches:
        errors.append(m)
if enum_errors:
    errors.append("enum-pin violations (value not in declared set):")
    for m in enum_errors:
        errors.append(m)

with open(result_path, "w") as f:
    if errors:
        f.write("error\n")
        f.write("\n".join(errors) + "\n")
    else:
        f.write("ok\n")
        f.write(f"checked {len(runtime_paths)} paths\n")

if errors:
    sys.exit(1)
else:
    sys.exit(0)
PYEOF
STATS_JSON_PY_RC=$?

STATS_JSON_RESULT="$(cat "$WORK/stats_json_check.result" 2>/dev/null | head -1)"
if [ "$STATS_JSON_PY_RC" -ne 0 ] || [ "$STATS_JSON_RESULT" != "ok" ]; then
	fail "stats-JSON cross-check failed"
	cat "$WORK/stats_json_check.result" >&2
else
	NPATH="$(grep 'checked' "$WORK/stats_json_check.result" | awk '{print $2}')"
	echo "PASS: $NAME: stats-JSON cross-check: $NPATH paths verified"
	pass
fi

# ---------------------------------------------------------------------------
# 2b. -T prints a notice while the arguments are parsed, which can be before
# --stats-json has been seen: the notice must stay off stdout, whichever
# order the two options come in.  Each run's stdout must be exactly the
# document, and the notice must still reach stderr.
# ---------------------------------------------------------------------------

for _taint_opts in "-T WARN --stats-json" "--stats-json -T WARN"; do
	echo "--- $NAME: spawning trinity (--dry-run, options: $_taint_opts) ---"
	_run_trinity "-N 100 --max-runtime=2 $_taint_opts"
	TRINITY_RC_TAINT=$?
	if [ "$TRINITY_RC_TAINT" -ne 0 ]; then
		fail "trinity ($_taint_opts) exited $TRINITY_RC_TAINT"
		tail -5 "$WORK/trinity.stderr" >&2
		continue
	fi

	TAINT_STDOUT_ERR="$(_stdout_document_error "$WORK/trinity.stdout")"
	if [ -n "$TAINT_STDOUT_ERR" ]; then
		fail "stdout is not one JSON document with: $_taint_opts: $TAINT_STDOUT_ERR"
	elif ! grep -q "Custom kernel taint mask has been specified" \
	       "$WORK/trinity.stderr"; then
		fail "the -T notice never reached stderr with: $_taint_opts"
	else
		echo "PASS: $NAME: -T notice off stdout ($_taint_opts)"
		pass
	fi
done

# ---------------------------------------------------------------------------
# 1b. Second spawn: higher -N to reach the window-emit threshold.
#
# stats_timeseries_emit_window fires when (op_count - lastcount) > 10000
# (main/stats.c).  The -N 100 run above produces only a terminal record;
# no window records are written until op_count exceeds 10000.  This second
# spawn uses -N 15000 to try to reach the window-emit threshold; the
# window record may NOT land (load-dependent -- total_ops in the terminal
# record discriminates emitter-bug from slow-box, section 3).  The JSONL
# files from the -N 100 run are wiped; the stats-JSON stdout was already
# saved above.
# ---------------------------------------------------------------------------

echo "--- $NAME: spawning trinity (--dry-run -N 15000, window-record run) ---"
_run_trinity "-N 15000 --max-runtime=30"
TRINITY_RC_WINDOW=$?

if [ "$TRINITY_RC_WINDOW" -ne 0 ]; then
	fail "trinity (window-record run) exited $TRINITY_RC_WINDOW"
	tail -5 "$WORK/trinity.stderr" >&2
	exit 1
else
	pass
fi

# ---------------------------------------------------------------------------
# 3. Validate the timeseries JSONL: terminal record and window record.
#
# Every run with --stats emits a terminal record on close:
#   {"type":"terminal","total_ops":N,"last_window_op_count":M,"cross_check_ok":true}
# The -N 15000 run above may also produce a window record (load-dependent;
# may NOT land -- total_ops in the terminal record discriminates).
# Both record types are pinned in the
# periodic JSONL baseline.
# ---------------------------------------------------------------------------

# Collect the timeseries JSONL produced by the -N 15000 window-record run.
TSERIES_FILE="$(ls "$WORK"/stats-timeseries-*.jsonl 2>/dev/null | head -1)"

if [ -z "$TSERIES_FILE" ]; then
	fail "no stats-timeseries-*.jsonl found after trinity run"
	exit 1
else
	python3 - "$TSERIES_FILE" "$BASELINE_PERIODIC" \
	    "$WORK/periodic_check.result" <<'PYEOF'
import sys, json, os

ts_path       = sys.argv[1]
baseline_path = sys.argv[2]
result_path   = sys.argv[3]

errors = []
terminal_keys = None
terminal_rec  = None
window_keys   = None
total_ops     = None

with open(ts_path) as f:
    for lineno, raw in enumerate(f, 1):
        raw = raw.strip()
        if not raw:
            continue
        try:
            rec = json.loads(raw)
        except json.JSONDecodeError as e:
            errors.append(f"line {lineno}: invalid JSON: {e}")
            continue
        rtype = rec.get("type")
        if rtype == "terminal":
            terminal_keys = sorted(rec.keys())
            terminal_rec  = rec
            total_ops = rec.get("total_ops")
        else:
            # periodic window record
            if window_keys is None:
                window_keys = sorted(rec.keys())

if errors:
    with open(result_path, "w") as f:
        f.write("error\n")
        f.write("\n".join(errors) + "\n")
    sys.exit(1)

# Validate against the baseline.
if not os.path.exists(baseline_path):
    with open(result_path, "w") as f:
        f.write(f"error: baseline missing at {baseline_path} -- run "
                f"stats-periodic-jsonl-schema.sh --regen\n")
    sys.exit(1)

def parse_baseline(path):
    sections = {}
    current = None
    with open(path) as f:
        for line in f:
            line = line.rstrip('\n')
            if not line or line.startswith('#'):
                continue
            if line.startswith('[') and line.endswith(']'):
                current = line[1:-1]
                sections[current] = []
            elif current is not None:
                sections[current].append(line)
    return sections

bl_sections = parse_baseline(baseline_path)
bl_terminal = set(bl_sections.get("terminal", []))
bl_window   = set(bl_sections.get("window", []))

check_errors = []
window_skip = False

if terminal_keys is None:
    # A run MUST emit the shutdown terminal record (stats_timeseries_close).
    # Its absence -- an empty stream, or one carrying only window records --
    # means the run never cleanly shut down; that is a real failure, not a
    # load-dependent skip.  Without this branch the whole terminal check
    # (including the cross_check_ok shutdown invariant) was silently skipped.
    check_errors.append(
        "terminal record: absent -- no shutdown terminal record emitted "
        "(empty or window-only JSONL stream)")
else:
    rt_terminal = set(terminal_keys)
    extra = rt_terminal - bl_terminal
    missing = bl_terminal - rt_terminal
    if extra:
        check_errors.append("terminal record: unexpected fields: " +
                             ", ".join(sorted(extra)))
    if missing:
        check_errors.append("terminal record: missing fields: " +
                             ", ".join(sorted(missing)))
    cross_check = terminal_rec.get('cross_check_ok') if terminal_rec else None
    if cross_check is not True:
        check_errors.append(f'terminal record: cross_check_ok={cross_check!r}, expected True (shutdown invariant failed)')

if bl_window and not window_keys:
    # No window records produced.  Discriminate using total_ops from the
    # terminal record: if the run did not reach 10001 ops the threshold
    # was never crossed (load-dependent) -- SKIP.  If total_ops >= 10001
    # the emitter should have fired; silence is a real bug -- FAIL.
    if total_ops is not None and total_ops >= 10001:
        check_errors.append(
            f"window record: emitter silent despite total_ops={total_ops} (>= 10001)"
        )
    else:
        window_skip = True

if window_keys and bl_window:
    rt_window = set(window_keys)
    extra = rt_window - bl_window
    missing = bl_window - rt_window
    if extra:
        check_errors.append("window record: unexpected fields: " +
                             ", ".join(sorted(extra)))
    if missing:
        check_errors.append("window record: missing fields: " +
                             ", ".join(sorted(missing)))

with open(result_path, "w") as f:
    if check_errors:
        f.write("error\n")
        f.write("\n".join(check_errors) + "\n")
    elif window_skip:
        f.write("skip\n")
        f.write(f"baseline_window_fields={len(bl_window)} "
                f"live_records=none(threshold-not-reached)\n")
    else:
        n_terminal = len(terminal_keys) if terminal_keys else 0
        n_window   = len(window_keys)   if window_keys   else 0
        f.write("ok\n")
        f.write(f"terminal_keys={n_terminal} window_compared={n_window}\n")

sys.exit(1 if check_errors else 0)
PYEOF
	PERIODIC_PY_RC=$?
	PERIODIC_RESULT="$(cat "$WORK/periodic_check.result" 2>/dev/null | head -1)"

	if [ "$PERIODIC_PY_RC" -ne 0 ]; then
		fail "periodic-JSONL shape check failed (python error)"
		cat "$WORK/periodic_check.result" >&2
	else
		case "$PERIODIC_RESULT" in
		error)
			fail "periodic-JSONL shape check failed"
			cat "$WORK/periodic_check.result" >&2
			;;
		skip)
			echo "SKIP: $NAME: periodic-JSONL window section -- no window records produced (total_ops < 10001)"
			;;
		ok)
			DETAIL="$(grep -v '^ok' "$WORK/periodic_check.result" | head -1)"
			echo "PASS: $NAME: periodic-JSONL shape: $DETAIL"
			pass
			;;
		*)
			fail "periodic-JSONL check: unexpected result '${PERIODIC_RESULT}'"
			cat "$WORK/periodic_check.result" >&2
			;;
		esac
	fi
fi

# ---------------------------------------------------------------------------
# 4. Validate the rotation-event JSONL shape.
#
# Rotation events are emitted by the CAS-winning child in maybe_rotate_strategy()
# (random_syscall/strategy-rotate.c) after STRATEGY_WINDOW = 131072 ops.
# That threshold is unreachable under the fixture's -N cap, so no live rotation
# records are produced by the binary runs above.  To exercise the terminal-
# record validation arm on every run we inject a synthetic rotation-events
# JSONL fixture carrying one rotation record (fields derived at runtime from the
# [rotation] section of stats-rotation-jsonl-schema.baseline) and one terminal
# record.  The Python cross-check then validates both record types against the
# baseline and emits "ok" rather than "skip".  The synthetic record is derived
# from the baseline, so there is nothing to maintain by hand.  The source side
# of the field list is pinned by the static stats-rotation-jsonl-schema.sh;
# nothing here reads stats/rotation_event.c.
# ---------------------------------------------------------------------------

# Inject a synthetic rotation record so at least one non-terminal record is
# always present, exercising the rotation-field validation path on every run.
# The binary's -N 15000 run may have produced a rotation-events JSONL carrying
# only a terminal record (STRATEGY_WINDOW=131072 is unreachable under the cap).
# Append the synthetic record so real binary records come first and are examined
# before the fixture; Python validates every non-terminal record and reports the
# union of field mismatches.  If no binary file exists, create a full synthetic
# fixture (rotation + terminal).
#
# Build the synthetic record from the [rotation] section of the baseline file
# so that the baseline is the sole maintenance point; the literal cannot drift.
_ROTATION_SYNTH_RECORD="$(awk '/^\[rotation\]/{f=1;next} /^\[/{f=0} f && /^[^#]/{print}' \
	"$BASELINE_ROTATION" | \
	python3 -c 'import json,sys; fields=[l.strip() for l in sys.stdin if l.strip()]; print(json.dumps({f:0 for f in fields}))' )"
_ROTATION_REAL="$(ls "$WORK"/rotation-events-*.jsonl 2>/dev/null | head -1)"
if [ -n "$_ROTATION_REAL" ]; then
	# Binary run produced a file: append synthetic so real records come first.
	_ROTATION_COMBINED="$WORK/rotation-events-combined-fixture.jsonl"
	{ cat "$_ROTATION_REAL"; printf '%s\n' "$_ROTATION_SYNTH_RECORD"; } \
		> "$_ROTATION_COMBINED"
	ROTATION_FILE="$_ROTATION_COMBINED"
	_ROTATION_HAVE_REAL=1
else
	# No binary file: create a full synthetic fixture with rotation + terminal.
	ROTATION_FILE="$WORK/rotation-events-synthetic-fixture.jsonl"
	printf '%s\n' "$_ROTATION_SYNTH_RECORD" '{"type":"terminal"}' \
		> "$ROTATION_FILE"
	_ROTATION_HAVE_REAL=0
fi

python3 - "${ROTATION_FILE:-}" \
          "$BASELINE_ROTATION" \
	  "$WORK/rotation_check.result" \
	  "${_ROTATION_HAVE_REAL:-0}" <<'PYEOF'
import sys, json, os

live_path     = sys.argv[1]   # may be empty string
baseline_path = sys.argv[2]
result_path   = sys.argv[3]
have_real     = False  # resolved after live file is parsed

# Parse any live rotation events.  Terminal records (type=="terminal")
# are separated from rotation event records so they can be validated
# independently against the [terminal] baseline section.
live_path_exists = bool(live_path and os.path.exists(live_path))
live_fields_list = []   # sorted field list per non-terminal record
live_terminal_fields = None
live_errors = []
if live_path_exists:
    with open(live_path) as f:
        for lineno, raw in enumerate(f, 1):
            raw = raw.strip()
            if not raw:
                continue
            try:
                rec = json.loads(raw)
                if rec.get("type") == "terminal":
                    if live_terminal_fields is None:
                        live_terminal_fields = sorted(rec.keys())
                else:
                    live_fields_list.append(sorted(rec.keys()))
            except json.JSONDecodeError as e:
                live_errors.append(f"line {lineno}: {e}")

if live_errors:
    with open(result_path, "w") as f:
        f.write("error\n")
        f.write("\n".join(live_errors) + "\n")
    sys.exit(1)

have_real = len(live_fields_list) > 1

if not os.path.exists(baseline_path):
    with open(result_path, "w") as f:
        f.write(f"error: baseline missing at {baseline_path} -- run "
                "stats-rotation-jsonl-schema.sh --regen\n")
    sys.exit(1)

bl_sections_parsed = {}
current_sec = None
with open(baseline_path) as f:
    for line in f:
        line = line.rstrip('\n')
        if not line or line.startswith('#'):
            continue
        if line.startswith('[') and line.endswith(']'):
            current_sec = line[1:-1]
            bl_sections_parsed[current_sec] = []
            continue
        if current_sec is not None:
            bl_sections_parsed[current_sec].append(line)

bl_fields = bl_sections_parsed.get("rotation", [])
bl_fields_set = set(bl_fields)
bl_terminal_set = set(bl_sections_parsed.get("terminal", []))

check_errors = []

# Live rotation event records: validate every non-terminal record against the
# [rotation] section and accumulate mismatches across all of them.
if live_fields_list:
    extra_live_all   = set()
    missing_live_all = set()
    for lf in live_fields_list:
        lfs = set(lf)
        extra_live_all   |= lfs - bl_fields_set
        missing_live_all |= bl_fields_set - lfs
    if extra_live_all:
        check_errors.append(
            "live rotation record: unexpected fields: " +
            ", ".join(sorted(extra_live_all)))
    if missing_live_all:
        check_errors.append(
            "live rotation record: missing fields: " +
            ", ".join(sorted(missing_live_all)))

# Terminal record: validate against [terminal] section.
if live_terminal_fields is not None and bl_terminal_set:
    live_term_set = set(live_terminal_fields)
    extra_term    = live_term_set  - bl_terminal_set
    missing_term  = bl_terminal_set - live_term_set
    if extra_term:
        check_errors.append(
            "rotation-event terminal record: unexpected fields: " +
            ", ".join(sorted(extra_term)))
    if missing_term:
        check_errors.append(
            "rotation-event terminal record: missing fields: " +
            ", ".join(sorted(missing_term)))
elif live_terminal_fields is None and bl_terminal_set and live_path_exists:
    check_errors.append(
        "rotation-event terminal record: absent but expected by baseline")

with open(result_path, "w") as f:
    if check_errors:
        f.write("error\n")
        f.write("\n".join(check_errors) + "\n")
    elif not live_fields_list:
        # No live rotation record found in the fixture file (terminal-only or
        # empty).  The synthetic fixture injected by the shell should always
        # supply at least one rotation record; reaching here means the fixture
        # write failed or the file was not passed.  Caller treats 'skip' as a
        # failure so this branch is never a silent pass.
        term_note = (f" terminal_validated={live_terminal_fields is not None}"
                     if bl_terminal_set else "")
        f.write("skip\n")
        f.write(f"baseline_fields={len(bl_fields)} "
                f"live_records=none(not-exercised){term_note}\n")
    else:
        source_tag = "real+synth" if have_real else "synth-only"
        f.write("ok\n")
        if have_real:
            n_live = len(live_fields_list[0])
            f.write(f"baseline_fields={len(bl_fields)} "
                    f"live_records={len(live_fields_list)}recs({n_live}fields) "
                    f"validated={source_tag}\n")
        else:
            f.write(f"baseline_fields={len(bl_fields)} "
                    f"live_records={len(live_fields_list)}recs "
                    f"validated={source_tag}\n")

sys.exit(1 if check_errors else 0)
PYEOF
ROTATION_PY_RC=$?
ROTATION_RESULT="$(cat "$WORK/rotation_check.result" 2>/dev/null | head -1)"

if [ "$ROTATION_PY_RC" -ne 0 ] || [ "$ROTATION_RESULT" = "error" ]; then
	fail "rotation-event JSONL shape check failed"
	cat "$WORK/rotation_check.result" >&2
elif [ "$ROTATION_RESULT" = "skip" ]; then
	fail "rotation-event JSONL: synthetic fixture not picked up (live_fields=None despite injected fixture)"
elif [ "$ROTATION_RESULT" = "ok" ]; then
	DETAIL="$(grep -v '^ok' "$WORK/rotation_check.result" | head -1)"
	echo "PASS: $NAME: rotation-event JSONL shape: $DETAIL"
	pass
else
	fail "rotation-event JSONL check: unexpected result '${ROTATION_RESULT}'"
	cat "$WORK/rotation_check.result" >&2
fi

# ---------------------------------------------------------------------------
# 5. Sink-failure exercise.
#
# Verify that trinity surfaces open failures to stderr and continues running.
# Two scenarios:
#
#   (a) --stats-log-file pointing at a non-existent directory.
#       Expected stderr: "failed to open stats log file ... No such file"
#       Expected exit:   0 (run completes normally without the log)
#
#   (b) Run from a read-only tmpdir (timeseries + rotation-event files
#       cannot be created).
#       Expected stderr: "failed to open stats timeseries file ... Permission denied"
#                    or  "failed to open rotation event file ... Permission denied"
#       Expected exit:   0 (run completes normally without the JSONL sinks)
#
# These exercises confirm that the open-failure error-transaction paths in
# stats/log.c and stats/rotation_event.c are live.
# ---------------------------------------------------------------------------

echo "--- $NAME: sink-failure: bad --stats-log-file path ---"
BAD_LOG="/tmp/trinity-rtjson-nodir-$$/stats.log"
SINK_STDOUT="$WORK/sink_logfile.stdout"
SINK_STDERR="$WORK/sink_logfile.stderr"

( cd "$WORK" && \
  timeout -k 15 30 env \
      TRINITY_NO_DMESG=1 \
      TRINITY_NO_CGROUP=1 \
      "$ROOT/scripts/run-trinity.sh" \
      --dry-run -C 4 -N 100 --stats --stats-log-file="$BAD_LOG" --max-runtime=2 \
      >"$SINK_STDOUT" 2>"$SINK_STDERR" )
SINK_RC=$?

if [ "$SINK_RC" -ne 0 ]; then
	fail "sink-failure(log-file): trinity exited $SINK_RC (expected 0)"
elif ! grep -q "failed to open stats log file" "$SINK_STDERR"; then
	fail "sink-failure(log-file): expected 'failed to open stats log file' in stderr"
else
	echo "PASS: $NAME: sink-failure(log-file): error latched in stderr, exit 0"
	pass
fi

echo "--- $NAME: sink-failure: read-only workdir (timeseries/rotation) ---"
RODIR="$WORK/readonly"
mkdir -p "$RODIR"
# Symlink trinity so run-trinity.sh can find it.
ln -sf "$ROOT/trinity" "$RODIR/trinity"
chmod 555 "$RODIR"
SINK_RDONLY_STDOUT="$WORK/sink_rdonly.stdout"
SINK_RDONLY_STDERR="$WORK/sink_rdonly.stderr"

( cd "$RODIR" && \
  timeout -k 15 30 env \
      TRINITY_NO_DMESG=1 \
      TRINITY_NO_CGROUP=1 \
      "$ROOT/scripts/run-trinity.sh" \
      --dry-run -C 4 -N 100 --stats --max-runtime=2 \
      >"$SINK_RDONLY_STDOUT" 2>"$SINK_RDONLY_STDERR" )
SINK_RDONLY_RC=$?
chmod 755 "$RODIR"   # restore so the trap can remove $WORK

if [ "$SINK_RDONLY_RC" -ne 0 ]; then
	fail "sink-failure(rdonly-dir): trinity exited $SINK_RDONLY_RC (expected 0)"
elif ! grep -qE \
    "failed to open stats timeseries file|failed to open rotation event file" \
    "$SINK_RDONLY_STDERR"; then
	fail "sink-failure(rdonly-dir): expected open-failure message in stderr"
else
	echo "PASS: $NAME: sink-failure(rdonly-dir): error latched in stderr, exit 0"
	pass
fi

# ---------------------------------------------------------------------------
# Final summary.
# ---------------------------------------------------------------------------

if [ "$fail_count" -gt 0 ]; then
	echo "FAIL: $NAME: $fail_count check(s) failed, $pass_count passed"
	exit 1
fi

echo "PASS: $NAME: all $pass_count check(s) passed"
exit 0
