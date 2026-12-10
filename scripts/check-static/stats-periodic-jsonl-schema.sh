#!/bin/bash
#
# stats-periodic-jsonl-schema: pin the field names of the periodic JSONL
# records against stats-periodic-jsonl-schema.baseline.
#
# stats/log.c writes the timeseries stream one record at a time: a window
# record that stats_timeseries_emit_window() builds from a run of
# stats_ts_emit_*() helpers and three arrays of rows (by_strategy,
# by_childop, per_syscall), and the end-of-run record, one fprintf() in
# stats_timeseries_close().  A field added to or dropped from any piece
# reshapes the stream with no compile or test failure.  Each function is
# walked in source order with the helpers it calls read in where they are
# called; the string literals it writes to the stream are joined into the
# text of the record, and two sets of names are read out of that text: the
# top-level "key": names, and, for each top-level key that holds rows (an
# object, or an array of objects), the names in its rows.  They are
# compared, sorted, with the [terminal] and [window] baseline sections and
# with one section for each key that holds rows: a field added, dropped or
# kept in another order fails, a row section that appears or goes fails,
# and a key written twice in a record or in a row fails whatever the
# baseline says, since a JSON reader keeps only one of the pair.
#
# The walk fails closed.  A function it cannot find, a record it cannot
# read to the end (a call into code outside stats/log.c, a format that is
# not a literal, a key built with a conversion, unbalanced brackets), more
# or fewer records than the one each function writes, a row with no keys,
# rows of one key in more than one shape, a key or an object below the
# rows, or a record or a row section with fewer fields than MIN_FIELDS asks
# for is an error, not a pass, and so is a --regen that would write one.
# Trinity's output is never consulted; the live records are cross-checked
# against the [terminal] and [window] sections by the opt-in
# scripts/check-runtime-json-output.sh.
#
# A self-test runs first, on a small source of its own: it plants each of
# those defects and holds the walk to refusing it, and holds it to reading
# the clean source, a comment that names a key and a marker written through
# a variable correctly.  A walk that had stopped refusing would pass the
# real source for the wrong reason, so a clean run means nothing without it.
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

# Vacuity floors: fewer fields than this in a record or a row section means
# the walk has stopped reading the source, and a section named here has to
# be found.  Well below the real counts (4, 39, 7, 22 and 17), so ordinary
# churn never trips them.  A row section not named here needs one field.
MIN_FIELDS = {"terminal": 3, "window": 20,
              "by_strategy": 4, "by_childop": 10, "per_syscall": 8}

# The names the stream goes by: the file-scope FILE * and the parameter
# every helper takes it as.
STREAMS = {"stats_timeseries_fp", "fp"}

# stdio calls that take the stream and put nothing in it.
QUIET = {"fflush", "fclose", "ftello", "ferror", "fileno"}

NOT_CALLS = {"if", "while", "for", "switch", "return", "sizeof",
             "__attribute__"}

# The function each of the first two baseline sections is read from, in the
# order the baseline lists them; the sections after them hold rows.
FUNCTIONS = {
    "terminal": "stats_timeseries_close",
    "window": "stats_timeseries_emit_window",
}

# The rows of a record are the objects its keys hold, as the value or as the
# elements of an array value.  ROW_PARENTS are the containers that are open
# when a row opens, ROW_KEYS those that are open when a key is read in one;
# anything deeper is below the rows.
ROW_PARENTS = {("{",), ("{", "[")}
ROW_KEYS = {("{", "{"), ("{", "[", "{")}


class Unreadable(Exception):
    """The source is not what the walk can read; the message says why."""


def fail(msg):
    raise Unreadable(msg)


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
    """The JSON records fname writes.  Each is (keys, rows): its top-level
    keys in the order written, and its rows as (the key that holds the row,
    the keys of the row) pairs in the order the rows close."""
    found, keys, rows, stack = [], [], [], []
    in_str = esc = False
    cur = []
    last = None
    unread = owner = row = None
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
                    last = ("".join(cur), tuple(stack))
                else:
                    cur.append(ch)
                continue
            if last is not None and not ch.isspace():
                string, shape = last
                last = None
                if ch == ":":
                    if "%" in string:
                        fail(f"{fname}() builds a key with a conversion "
                             f"({string!r}); it cannot be pinned")
                    if shape == ("{",):
                        keys.append(string)
                        owner = string
                    elif shape in ROW_KEYS:
                        row.append(string)
                    else:
                        fail(f"{fname}() writes the key {string!r} below "
                             f"the rows of {owner!r}; the walk reads no "
                             f"further down")
            if not stack and ch != "{" and not ch.isspace():
                after = f", after a write through {unread}" if unread else ""
                fail(f"{fname}() writes {ch!r} outside a record{after}")
            if ch == '"':
                in_str = True
                cur = []
            elif ch == "{" and not stack:
                keys, rows = [], []
                unread = owner = row = None
                stack.append(ch)
            elif ch == "{":
                if tuple(stack) not in ROW_PARENTS:
                    fail(f"{fname}() opens an object below the rows of "
                         f"{owner!r}; the walk reads no further down")
                if owner is None:
                    fail(f"{fname}() opens an object before any key")
                row = []
                stack.append(ch)
            elif ch == "[":
                stack.append(ch)
            elif ch in "}]":
                if not stack or "{[".index(stack.pop()) != "}]".index(ch):
                    fail(f"{fname}() writes unbalanced brackets")
                if not stack:
                    found.append((keys, rows))
                elif ch == "}" and tuple(stack) in ROW_PARENTS:
                    rows.append((owner, row))
                    row = None
    if stack or in_str:
        fail(f"{fname}() leaves a record open")
    return found


def analyze(text, floors):
    """The fields text writes, as {section: sorted names}: the end record's,
    the window record's, and one section for each key of the window record
    that holds rows, in the order the record writes them.  A section with
    fewer names than floors asks for is an error, and so is one floors names
    that the source does not write."""
    code, masked = clean(text)
    funcs = functions(code, masked)

    fields, rowsets = {}, {}
    for section, fname in FUNCTIONS.items():
        if fname not in funcs:
            fail(f"cannot find {fname}() in {source_rel}")
        recs = records(funcs, fname)
        if len(recs) != 1:
            fail(f"{fname}() writes {len(recs)} records, and the walk "
                 f"reads exactly one")
        keys, rows = recs[0]
        repeated = sorted(k for k in set(keys) if keys.count(k) > 1)
        if repeated:
            fail(f"[{section}] writes a field more than once: "
                 f"{', '.join(repeated)}")
        fields[section] = sorted(keys)
        rowsets[section] = rows
    if rowsets["terminal"]:
        fail(f"{FUNCTIONS['terminal']}() writes rows, which the baseline "
             f"has no section for")

    shapes = {}
    for owner, row in rowsets["window"]:
        if owner in FUNCTIONS:
            fail(f"the rows of {owner!r} would take a record's section name")
        if not row:
            fail(f"{FUNCTIONS['window']}() writes a row of {owner!r} with "
                 f"no keys")
        repeated = sorted(k for k in set(row) if row.count(k) > 1)
        if repeated:
            fail(f"a row of {owner!r} writes a field more than once: "
                 f"{', '.join(repeated)}")
        shapes.setdefault(owner, set()).add(tuple(sorted(row)))
    for owner, forms in shapes.items():
        if len(forms) != 1:
            fail(f"the rows of {owner!r} come in {len(forms)} shapes, and "
                 f"the walk reads one")
        fields[owner] = list(next(iter(forms)))

    for section, floor in floors.items():
        if section not in fields:
            fail(f"[{section}]: no fields found in the source, expected at "
                 f"least {floor}; the walk is not reading it")
    for section, keys in fields.items():
        floor = floors.get(section, 1)
        if len(keys) < floor:
            fail(f"[{section}]: only {len(keys)} fields found in the "
                 f"source, expected at least {floor}; the walk is not "
                 f"reading it")
    return fields


def parse_sections(lines):
    """{section: names in the order listed} from the lines of a baseline."""
    sections = {}
    current = None
    for line in lines:
        line = line.rstrip("\n")
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1]
            sections[current] = []
        elif current is not None:
            sections[current].append(line)
    return sections


def diff(fields, sections):
    """What the fields the source writes and the baseline's sections
    disagree on, one line to each."""
    problems = []
    for section, keys in fields.items():
        baseline = sections.get(section)
        if baseline is None:
            what = ("record in the source, and no section for it"
                    if section in FUNCTIONS else
                    "rows in the source, and no section for them")
            problems.append(f"[{section}] {what} in the baseline (new "
                            f"{'record' if section in FUNCTIONS else 'array'}"
                            f"?)")
            continue
        if keys == baseline:
            continue
        added = ", ".join(sorted(set(keys) - set(baseline)))
        removed = ", ".join(sorted(set(baseline) - set(keys)))
        if added:
            problems.append(f"[{section}] source fields not in the "
                            f"baseline (new field?): {added}")
        if removed:
            problems.append(f"[{section}] baseline fields not in the "
                            f"source (removed field?): {removed}")
        if not added and not removed:
            problems.append(f"[{section}] fields not in the sorted order "
                            f"--regen writes")
    for section in sections:
        if section not in fields:
            problems.append(f"[{section}] baseline section with no record "
                            f"or rows in the source (removed?)")
    return problems


def render(fields):
    """The text of the baseline for these fields."""
    lines = [
        "# stats-periodic-jsonl-schema.baseline",
        "#",
        "# Field names for the periodic JSONL records written by stats/log.c,",
        "# each list sorted.  [terminal] and [window] are the top-level keys",
        "# of the end-of-run record in stats_timeseries_close() and of the",
        "# record stats_timeseries_emit_window() builds out of its",
        "# stats_ts_emit_*() helpers.  Each key of the window record that",
        "# holds rows has a section named for it, the keys of those rows.  A",
        "# window record is only written once a run has passed 10000 ops, so",
        "# a quick dry-run rarely shows one; every section comes from the",
        "# source.",
        "#",
        "# Regenerate after a field-name change with:",
        "#   scripts/check-static/stats-periodic-jsonl-schema.sh --regen",
        "# and commit the diff alongside the code change.",
        "",
    ]
    for section, keys in fields.items():
        lines += [f"[{section}]", *keys, ""]
    return "\n".join(lines) + "\n"


# A stand-in for stats/log.c with the shapes the walk has to read: a
# comment that names a key, a literal that holds braces, a helper that
# writes rows, a marker the driver writes through a variable, and a record
# split over two adjacent literals.  ~ stands for \" in the C below.
SELFTEST_SOURCE = r'''
#define OPEN {

static void head(FILE *fp)
{
    fprintf(fp, "{~t~:%lu,~a~:%d", 1UL, 2);
}

static void rows(FILE *fp)
{
    int i;

    /* fputs(",~ghost~:1", fp); */
    fputs(",~rows~:[", fp);
    for (i = 0; i < 2; i++)
        fprintf(fp, "%s{~n~:%d,~m~:~%s~}", i ? "," : "", i, "x");
    fputs("]", fp);
}

void stats_timeseries_emit_window(unsigned long op_count)
{
    const char *marker = "\n{~truncated~:true}\n";

    if (op_count == 0) {
        fputs(marker, stats_timeseries_fp);
        return;
    }
    head(stats_timeseries_fp);
    rows(stats_timeseries_fp);
    fputs("}\n", stats_timeseries_fp);
    fflush(stats_timeseries_fp);
}

void stats_timeseries_close(void)
{
    fprintf(stats_timeseries_fp,
        "{~type~:~terminal~,~total~:%lu"
        ",~ok~:%s}\n", 1UL, "true");
    fflush(stats_timeseries_fp);
}
'''.replace("~", '\\"')

SELFTEST_FLOORS = {"terminal": 3, "window": 3, "rows": 2}

SELFTEST_FIELDS = {
    "terminal": ["ok", "total", "type"],
    "window": ["a", "rows", "t"],
    "rows": ["m", "n"],
}


def selftest():
    """Hold the walk to refusing what it must and reading what it must."""
    def plant(*edits, tail=""):
        text = SELFTEST_SOURCE
        for old, new in edits:
            old, new = old.replace("~", '\\"'), new.replace("~", '\\"')
            if text.count(old) != 1:
                fail(f"self-test: {old!r} is not in its source once")
            text = text.replace(old, new)
        return text + tail.replace("~", '\\"')

    def run(text, floors=SELFTEST_FLOORS):
        try:
            return analyze(text, floors), None
        except Unreadable as e:
            return None, str(e)

    def refuses(label, text, why, floors=SELFTEST_FLOORS):
        got, err = run(text, floors)
        if err is None:
            fail(f"self-test: {label}: not refused")
        if why not in err:
            fail(f"self-test: {label}: refused for another reason: {err}")

    def reads(label, text, want):
        got, err = run(text)
        if got != want:
            fail(f"self-test: {label}: read {got or err}, not {want}")

    reads("the clean source", SELFTEST_SOURCE, SELFTEST_FIELDS)
    reads("a key added to a helper",
          plant(("~a~:%d", "~a~:%d,~b~:%d")),
          dict(SELFTEST_FIELDS, window=["a", "b", "rows", "t"]))
    reads("a key added to a row",
          plant(("~n~:%d,", "~n~:%d,~o~:%d,")),
          dict(SELFTEST_FIELDS, rows=["m", "n", "o"]))
    reads("a helper the driver calls",
          plant(("rows(stats_timeseries_fp);",
                 "rows(stats_timeseries_fp);\n\textra(stats_timeseries_fp);"),
                tail='\nstatic void extra(FILE *fp)\n{\n'
                     '\tfputs(",~b~:1", fp);\n}\n'),
          dict(SELFTEST_FIELDS, window=["a", "b", "rows", "t"]))
    reads("a second array of rows",
          plant(('fputs("]", fp);', 'fputs("],~more~:[{~q~:1}]", fp);')),
          dict(SELFTEST_FIELDS, window=["a", "more", "rows", "t"],
               more=["q"]))
    reads("an object that holds fields",
          plant(('fputs("]", fp);', 'fputs("],~obj~:{~p~:1,~q~:2}", fp);')),
          dict(SELFTEST_FIELDS, window=["a", "obj", "rows", "t"],
               obj=["p", "q"]))

    refuses("a key written twice",
            plant(("~a~:%d", "~a~:%d,~a~:%d")), "more than once: a")
    refuses("a key written twice in a row",
            plant(("~n~:%d,", "~n~:%d,~n~:%d,")),
            "writes a field more than once: n")
    refuses("a head the walk cannot read",
            plant(('fprintf(fp, "{~t~:%lu,~a~:%d", 1UL, 2);',
                   "fprintf(fp, head_format, 1UL, 2);")),
            "outside a record")
    refuses("a row the walk cannot read",
            plant(('fprintf(fp, "%s{~n~:%d,~m~:~%s~}", i ? "," : "", i, "x");',
                   'fprintf(fp, row_format, i ? "," : "", i, "x");')),
            "not a literal")
    refuses("a call into code outside the file",
            plant(("rows(stats_timeseries_fp);",
                   "rows(stats_timeseries_fp);\n"
                   "\tforeign(stats_timeseries_fp);")),
            "code outside")
    refuses("a key built with a conversion",
            plant(("~a~:%d", "~%s~:%d")), "conversion")
    refuses("a row key built with a conversion",
            plant(("~m~:", "~%s~:")), "conversion")
    refuses("text outside a record",
            plant(("head(stats_timeseries_fp);",
                   'fputs(",~x~:1", stats_timeseries_fp);\n'
                   "\thead(stats_timeseries_fp);")),
            "outside a record")
    refuses("a second record at the end",
            plant(('",~ok~:%s}\\n", 1UL, "true");',
                   '",~ok~:%s}\\n", 1UL, "true");\n'
                   '\tfprintf(stats_timeseries_fp, "{~type~:~x~}\\n");')),
            "writes 2 records")
    refuses("no function for the end record",
            plant(("void stats_timeseries_close(void)",
                   "void stats_timeseries_end(void)")),
            "cannot find stats_timeseries_close")
    refuses("a record left open",
            plant(('fputs("}\\n", stats_timeseries_fp);',
                   'fputs("\\n", stats_timeseries_fp);')),
            "leaves a record open")
    refuses("brackets that do not match",
            plant(('fputs("]", fp);', 'fputs("}", fp);')), "unbalanced")
    refuses("an object in a row",
            plant(("~m~:~%s~}", "~m~:{~z~:1}}")), "below the rows")
    refuses("an array of objects in a row",
            plant(("~m~:~%s~}", "~m~:[{~z~:1}]}")), "below the rows")
    refuses("an empty object in a row",
            plant(("~m~:~%s~}", "~m~:{}}")), "below the rows")
    refuses("a key below the rows",
            plant(("~m~:~%s~}", "~m~:[1]}~z~:2")), "below the rows")
    refuses("an object with no key",
            plant(("{~t~:", "{{~t~:")), "before any key")
    refuses("rows of two shapes",
            plant(('fputs("]", fp);', 'fputs(",{~q~:1}]", fp);')),
            "2 shapes")
    refuses("a row with no keys",
            plant(('fputs("]", fp);', 'fputs(",{}]", fp);')), "no keys")
    refuses("rows held by a key named for a record",
            plant(("~rows~:[", "~window~:[")), "section name")
    refuses("rows in the end record",
            plant(('",~ok~:%s}\\n"', '",~ok~:[{~p~:1}]}\\n"')),
            "has no section for")
    refuses("a window record with too few fields", SELFTEST_SOURCE,
            "only 3 fields", dict(SELFTEST_FLOORS, window=4))
    refuses("an end record with too few fields", SELFTEST_SOURCE,
            "only 3 fields", dict(SELFTEST_FLOORS, terminal=4))
    refuses("rows with too few fields", SELFTEST_SOURCE,
            "only 2 fields", dict(SELFTEST_FLOORS, rows=3))
    refuses("rows that are not written", SELFTEST_SOURCE,
            "no fields found", dict(SELFTEST_FLOORS, absent=1))

    sections = parse_sections(render(SELFTEST_FIELDS).splitlines())
    if sections != SELFTEST_FIELDS or diff(SELFTEST_FIELDS, sections):
        fail("self-test: a baseline written from the fields is not read "
             "back as them")
    for label, planted, why in [
            ("a row field the baseline lacks",
             dict(sections, rows=["n"]), "source fields not in the"),
            ("a row field only the baseline has",
             dict(sections, rows=["m", "n", "z"]),
             "baseline fields not in the"),
            ("row fields in another order",
             dict(sections, rows=["n", "m"]), "sorted order"),
            ("a window field the baseline lacks",
             dict(sections, window=["a", "t"]), "source fields not in the"),
            ("no section for rows",
             {k: v for k, v in sections.items() if k != "rows"},
             "no section for them"),
            ("no section for a record",
             {k: v for k, v in sections.items() if k != "terminal"},
             "no section for it"),
            ("a section the source does not write",
             dict(sections, stale=["x"]), "with no record or rows")]:
        if not any(why in p for p in diff(SELFTEST_FIELDS, planted)):
            fail(f"self-test: {label}: not reported")


def main():
    selftest()
    with open(source_path) as f:
        fields = analyze(f.read(), MIN_FIELDS)
    row_sections = [s for s in fields if s not in FUNCTIONS]
    row_fields = sum(len(fields[s]) for s in row_sections)

    if mode == "regen":
        with open(baseline_path, "w") as f:
            f.write(render(fields))
        print(f"REGEN: {name}: wrote {len(fields['window'])} window, "
              f"{len(fields['terminal'])} terminal and {row_fields} row "
              f"fields in {len(row_sections)} sections to {baseline_rel}")
        return 0

    if not os.path.exists(baseline_path):
        fail(f"baseline missing at {baseline_rel} -- run with --regen to "
             f"seed")
    with open(baseline_path) as f:
        problems = diff(fields, parse_sections(f))
    if problems:
        print(f"FAIL: {name}: periodic JSONL fields drifted from "
              f"{baseline_rel}", file=sys.stderr)
        for problem in problems:
            print(f"  {problem}", file=sys.stderr)
        print("  If the change is intentional, run", file=sys.stderr)
        print("    scripts/check-static/stats-periodic-jsonl-schema.sh "
              "--regen", file=sys.stderr)
        print("  and commit the updated baseline alongside the code "
              "change.", file=sys.stderr)
        return 1
    print(f"PASS: {name}: {len(fields['window'])} window and "
          f"{len(fields['terminal'])} terminal fields and {row_fields} row "
          f"fields in {len(row_sections)} sections pinned")
    return 0


try:
    sys.exit(main())
except Unreadable as e:
    print(f"FAIL: {name}: {e}", file=sys.stderr)
    sys.exit(1)
PYEOF
