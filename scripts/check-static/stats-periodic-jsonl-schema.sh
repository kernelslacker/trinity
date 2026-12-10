#!/bin/bash
#
# stats-periodic-jsonl-schema: pin the field names of the periodic JSONL
# records against stats-periodic-jsonl-schema.baseline.
#
# stats/log.c writes the timeseries stream one record at a time: a window
# record that stats_timeseries_emit_window() builds from a run of
# stats_ts_emit_*() helpers and a per-syscall array, and the end-of-run
# record, one fprintf() in stats_timeseries_close().  A field added to or
# dropped from any piece reshapes the stream with no compile or test
# failure.  Each function is walked in source order with the helpers it
# calls read in where they are called; the string literals it writes to
# the stream are joined into the text of the record, and the top-level
# "key": names are read out of that text.  They are compared, sorted, with
# the [window] and [terminal] baseline sections: a field added, dropped or
# kept in another order fails, and a key written twice fails whatever the
# baseline says, since a JSON reader keeps only one of the pair.
#
# The walk fails closed.  A function it cannot find, a record it cannot
# read to the end (a call into code outside stats/log.c, a format that is
# not a literal, a key built with a conversion, unbalanced brackets), more
# or fewer records than the one each function writes, or a record with
# fewer fields than MIN_FIELDS asks for is an error, not a pass, and so is
# a --regen that would write one.  Trinity's output is never consulted; the
# live records are cross-checked against the same baseline by the opt-in
# scripts/check-runtime-json-output.sh.
#
# To regenerate after an intentional field change:
#   scripts/check-static/stats-periodic-jsonl-schema.sh --regen
# then review the baseline diff and commit it with the code change.

set -u

NAME="stats-periodic-jsonl-schema"
ROOT="${REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}"
SOURCE="$ROOT/stats/log.c"
BASELINE="$ROOT/scripts/check-static/stats-periodic-jsonl-schema.baseline"

fail() {
	echo "FAIL: $NAME: $1" >&2
	exit 1
}

[ -r "$SOURCE" ] || fail "cannot read ${SOURCE#"$ROOT"/}"
command -v python3 >/dev/null 2>&1 || fail "python3 not found in PATH"

MODE="check"
case "${1:-}" in
	--regen) MODE="regen" ;;
	"")      MODE="check" ;;
	*)       fail "unknown arg: $1" ;;
esac

python3 - "$SOURCE" "$BASELINE" "$MODE" "$NAME" "$ROOT" <<'PYEOF'
import os
import re
import sys

source_path, baseline_path, mode, name, root = sys.argv[1:6]
source_rel = os.path.relpath(source_path, root)
baseline_rel = os.path.relpath(baseline_path, root)

# Vacuity floors: fewer fields than this in a record means the walk has
# stopped reading the source.  Well below the real counts (39 and 4), so
# ordinary churn never trips them.
MIN_FIELDS = {"window": 20, "terminal": 3}

# The names the stream goes by: the file-scope FILE * and the parameter
# every helper takes it as.
STREAMS = {"stats_timeseries_fp", "fp"}

# stdio calls that take the stream and put nothing in it.
QUIET = {"fflush", "fclose", "ftello", "ferror", "fileno"}

NOT_CALLS = {"if", "while", "for", "switch", "return", "sizeof",
             "__attribute__"}

FUNCTIONS = {
    "window": "stats_timeseries_emit_window",
    "terminal": "stats_timeseries_close",
}


def fail(msg):
    print(f"FAIL: {name}: {msg}", file=sys.stderr)
    sys.exit(1)


def clean(src):
    """Return src with its comments and preprocessor lines blanked, and a
    copy of that with the contents of every string and character literal
    replaced by x, so that braces, parentheses and commas inside a literal
    are not taken for code.  Both keep the offsets of src."""
    code, masked = [], []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        two = src[i:i + 2]
        if two == "/*":
            j = src.find("*/", i + 2)
            if j < 0:
                fail(f"unterminated comment in {source_rel}")
            seg = src[i:j + 2]
            fill = "".join("\n" if ch == "\n" else " " for ch in seg)
            code.append(fill)
            masked.append(fill)
            i = j + 2
        elif two == "//":
            j = src.find("\n", i)
            j = n if j < 0 else j
            code.append(" " * (j - i))
            masked.append(" " * (j - i))
            i = j
        elif c in "\"'":
            j = i + 1
            while j < n and src[j] != c:
                j += 2 if src[j] == "\\" else 1
            if j >= n:
                fail(f"unterminated literal in {source_rel}")
            seg = src[i:j + 1]
            code.append(seg)
            masked.append(c + "x" * (len(seg) - 2) + c)
            i = j + 1
        else:
            code.append(c)
            masked.append(c)
            i += 1
    code, masked = "".join(code), "".join(masked)

    # A directive and its continuation lines.  Nothing in code can start a
    # line with # but a directive: the comments are gone and a literal
    # does not begin with it.
    for m in re.finditer(r"(?m)^[ \t]*#(?:[^\n]*\\\n)*[^\n]*$", code):
        blank = "".join("\n" if ch == "\n" else " " for ch in m.group(0))
        code = code[:m.start()] + blank + code[m.end():]
        masked = masked[:m.start()] + blank + masked[m.end():]
    return code, masked


def match(text, i, opener, closer):
    """Index of the bracket closing the one at text[i], or -1."""
    depth = 0
    for j in range(i, len(text)):
        if text[j] == opener:
            depth += 1
        elif text[j] == closer:
            depth -= 1
            if depth == 0:
                return j
    return -1


def functions(code, masked):
    """name -> (body, masked body) of every function defined at file scope."""
    found = {}
    pos = stmt = 0
    while pos < len(masked):
        ch = masked[pos]
        if ch == ";":
            stmt = pos + 1
        elif ch == "{":
            end = match(masked, pos, "{", "}")
            if end < 0:
                fail(f"unbalanced braces in {source_rel}")
            sig = re.search(r"\b([A-Za-z_]\w*)\s*\(", masked[stmt:pos])
            if sig and "=" not in masked[stmt:stmt + sig.start()]:
                found[sig.group(1)] = (code[pos + 1:end],
                                       masked[pos + 1:end])
            pos, stmt = end, end + 1
        pos += 1
    return found


def split_args(masked, lo, hi):
    """(start, end) of each top-level comma-separated argument."""
    parts, depth, start = [], 0, lo
    for j in range(lo, hi):
        ch = masked[j]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append((start, j))
            start = j + 1
    parts.append((start, hi))
    return parts


LITERALS = re.compile(r'(?:\s*"(?:[^"\\]|\\.)*")+\s*')


def literal_text(arg):
    """The text of an argument made only of string literals, or None."""
    if not LITERALS.fullmatch(arg):
        return None
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', arg)
    return "".join(p.encode("latin-1", "replace").decode("unicode_escape")
                   for p in parts)


CALL = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
IDENT = re.compile(r"\b[A-Za-z_]\w*\b")


def writes(funcs, fname, active=()):
    """Yield what function fname puts in the stream, in source order, with
    the functions it calls read in where it calls them: ("text", s) for a
    literal, ("dynamic", call) for a write whose text is not one, and
    ("outside", call) for a call into code this file does not hold."""
    if fname in active:
        fail(f"{fname}() calls itself, which the walk does not follow")
    body, masked = funcs[fname]
    pos = 0
    while True:
        m = CALL.search(masked, pos)
        if m is None:
            return
        callee = m.group(1)
        lparen = m.end() - 1
        rparen = match(masked, lparen, "(", ")")
        if rparen < 0:
            fail(f"unbalanced parentheses in {fname}()")
        pos = m.end()
        if callee in NOT_CALLS:
            continue
        args = split_args(masked, lparen + 1, rparen)
        text = [body[a:b].strip() for a, b in args]
        if callee == "fprintf" and len(args) >= 2:
            fmt = body[args[1][0]:args[1][1]]
            stream = text[0]
        elif callee == "fputs" and len(args) == 2:
            fmt = body[args[0][0]:args[0][1]]
            stream = text[1]
        else:
            fmt = stream = None
        if fmt is not None:
            pos = rparen + 1
            if stream in STREAMS:
                lit = literal_text(fmt)
                if lit is None:
                    yield ("dynamic", callee)
                else:
                    yield ("text", lit)
        elif callee in funcs:
            yield from writes(funcs, callee, active + (fname,))
        elif callee not in QUIET and \
                STREAMS & set(IDENT.findall(body[lparen:rparen])):
            yield ("outside", callee)


def records(funcs, fname):
    """The JSON records fname writes, each as the list of its top-level
    keys in the order written."""
    found, keys, stack = [], [], []
    in_str = esc = False
    cur = []
    last = None
    unread = None
    for kind, val in writes(funcs, fname):
        if kind != "text":
            why = ("a format that is not a literal"
                   if kind == "dynamic" else f"code outside {source_rel}")
            if stack:
                fail(f"{fname}() writes to the record through {val}(), "
                     f"{why}; the walk cannot read its fields")
            unread = f"{val}(), {why}"
            continue
        for ch in val:
            if in_str:
                if esc:
                    esc = False
                    cur.append(ch)
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
                    last = ("".join(cur), len(stack))
                else:
                    cur.append(ch)
                continue
            if last is not None and not ch.isspace():
                string, depth = last
                last = None
                if ch == ":" and depth == 1:
                    if "%" in string:
                        fail(f"{fname}() builds a key with a conversion "
                             f"({string!r}); it cannot be pinned")
                    keys.append(string)
            if not stack and ch != "{" and not ch.isspace():
                after = f", after a write through {unread}" if unread else ""
                fail(f"{fname}() writes {ch!r} outside a record{after}")
            if ch == '"':
                in_str = True
                cur = []
            elif ch in "{[":
                stack.append(ch)
                if len(stack) == 1:
                    keys = []
                    unread = None
            elif ch in "}]":
                if not stack or "{[".index(stack.pop()) != "}]".index(ch):
                    fail(f"{fname}() writes unbalanced brackets")
                if not stack:
                    found.append(keys)
                    keys = []
    if stack or in_str:
        fail(f"{fname}() leaves a record open")
    return found


with open(source_path) as f:
    code, masked = clean(f.read())
funcs = functions(code, masked)

fields = {}
for section, fname in FUNCTIONS.items():
    if fname not in funcs:
        fail(f"cannot find {fname}() in {source_rel}")
    recs = records(funcs, fname)
    if len(recs) != 1:
        fail(f"{fname}() writes {len(recs)} records, and the walk reads "
             f"exactly one")
    keys = recs[0]
    repeated = sorted(k for k in set(keys) if keys.count(k) > 1)
    if repeated:
        fail(f"[{section}] writes a field more than once: "
             f"{', '.join(repeated)}")
    if len(keys) < MIN_FIELDS[section]:
        fail(f"[{section}]: only {len(keys)} fields found in "
             f"{fname}(), expected at least {MIN_FIELDS[section]}; the "
             f"walk is not reading the source")
    fields[section] = sorted(keys)

if mode == "regen":
    lines = [
        "# stats-periodic-jsonl-schema.baseline",
        "#",
        "# Field names for the periodic JSONL records written by stats/log.c,",
        "# the top-level keys of each, sorted: [terminal] from the end-of-run",
        "# record in stats_timeseries_close(), [window] from the record",
        "# stats_timeseries_emit_window() builds out of its stats_ts_emit_*()",
        "# helpers and the per_syscall array.  A window record is only written",
        "# once a run has passed 10000 ops, so a quick dry-run rarely shows one;",
        "# both sections come from the source.",
        "#",
        "# Regenerate after a field-name change with:",
        "#   scripts/check-static/stats-periodic-jsonl-schema.sh --regen",
        "# and commit the diff alongside the code change.",
        "",
        "[terminal]",
        *fields["terminal"],
        "",
        "[window]",
        *fields["window"],
        "",
    ]
    with open(baseline_path, "w") as f:
        f.write("\n".join(lines) + "\n")
    print(f"REGEN: {name}: wrote {len(fields['window'])} window and "
          f"{len(fields['terminal'])} terminal fields to {baseline_rel}")
    sys.exit(0)

if not os.path.exists(baseline_path):
    fail(f"baseline missing at {baseline_rel} -- run with --regen to seed")

sections = {}
current = None
with open(baseline_path) as f:
    for line in f:
        line = line.rstrip("\n")
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1]
            sections[current] = []
        elif current is not None:
            sections[current].append(line)

problems = []
for section, keys in fields.items():
    baseline = sections.get(section, [])
    if keys == baseline:
        continue
    added = ", ".join(sorted(set(keys) - set(baseline)))
    removed = ", ".join(sorted(set(baseline) - set(keys)))
    if added:
        problems.append(f"[{section}] source fields not in the baseline "
                        f"(new field?): {added}")
    if removed:
        problems.append(f"[{section}] baseline fields not in the source "
                        f"(removed field?): {removed}")
    if not added and not removed:
        problems.append(f"[{section}] fields not in the sorted order "
                        f"--regen writes")
if problems:
    print(f"FAIL: {name}: periodic JSONL fields drifted from "
          f"{baseline_rel}", file=sys.stderr)
    for problem in problems:
        print(f"  {problem}", file=sys.stderr)
    print("  If the change is intentional, run", file=sys.stderr)
    print("    scripts/check-static/stats-periodic-jsonl-schema.sh --regen",
          file=sys.stderr)
    print("  and commit the updated baseline alongside the code change.",
          file=sys.stderr)
    sys.exit(1)

print(f"PASS: {name}: {len(fields['window'])} window and "
      f"{len(fields['terminal'])} terminal fields pinned")
PYEOF
