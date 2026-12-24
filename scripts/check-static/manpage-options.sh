#!/bin/bash
#
# manpage-options: trinity.1 lists the options --help lists, as --help
# words them.
#
# option_descs[] and shortonly_descs[] in main/params/help.c are the single
# source of truth for the option list, and a hand-written page next to them
# fell behind: it documented 37 of 84 long options and one that no longer
# parses.  The part of the page between its BEGIN and END GENERATED OPTIONS
# lines is those tables rendered as roff, the long options sorted by name and
# then the short-only ones, each description as --help prints it.  Any
# difference fails here, whether a new option, a reworded description or a
# removed one, and
#
#   scripts/check-static/manpage-options.sh --regen
#
# rewrites the block and leaves the rest of the page alone.
#
# A row with a NULL description has its help printed by a function at run
# time, so the page documents it by hand: its --name has to appear outside the
# block.  A description holding a C escape is refused, not guessed at.
#
# Sources are only read, apart from the page --regen rewrites.

set -u

# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"

NAME="manpage-options"
ROOT="${REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}"
HELP="$ROOT/main/params/help.c"
PAGE="$ROOT/trinity.1"

fail() {
	echo "FAIL: $NAME: $1" >&2
	exit 1
}

MODE="check"
case "${1:-}" in
	--regen) MODE="regen" ;;
	"")      MODE="check" ;;
	*)       fail "unknown arg: $1" ;;
esac

[ -r "$HELP" ] || fail "cannot read ${HELP#"$ROOT"/}"
[ -r "$PAGE" ] || fail "cannot read ${PAGE#"$ROOT"/}"
command -v python3 >/dev/null 2>&1 || fail "python3 not found in PATH"

# A commented-out row is not an option, so the table is read without comments.
stripped="$(mktemp)" || fail "mktemp failed"
trap 'rm -f "$stripped"' EXIT
strip_c_comments "$HELP" > "$stripped"

python3 - "$stripped" "$PAGE" "$NAME" "$MODE" "$(dirname "$0")" <<'PYEOF'
import difflib
import re
import sys
import textwrap
from pathlib import Path

stripped_help, page_path, name, mode, script_dir = sys.argv[1:6]
sys.path.insert(0, script_dir)
sys.dont_write_bytecode = True
import option_descs

BEGIN_PREFIX = '.\\" BEGIN GENERATED OPTIONS'
END_PREFIX = '.\\" END GENERATED OPTIONS'
WIDTH = 78


class GateFailure(Exception):
    pass


def roff(text):
    # A hyphen on a command line is a minus sign, which is what \- prints and
    # what survives copying an option out of the page.
    return text.replace("-", "\\-")


def entry(label, desc):
    # The hyphens are escaped first, and textwrap does not break at a \-, so
    # a hyphenated word is never split across two lines of the page.
    lines = textwrap.wrap(roff(desc), WIDTH, break_long_words=False)
    # A line that starts with a dot or a quote is a roff request.
    return [".TP", label] + [("\\&" + line) if line[0] in ".'" else line
                             for line in lines]


def generate(help_src):
    # (the lines of the OPTIONS block, the options a row leaves to be
    # documented by hand)
    try:
        longs = option_descs.table_rows(help_src, "option_descs")
        shorts = option_descs.table_rows(help_src, "shortonly_descs")
    except option_descs.TableError as e:
        raise GateFailure(str(e))
    entries = []
    by_hand = []
    for opt, short, desc, line in longs:
        if opt is None:
            raise GateFailure(f"option_descs[] line {line} has no option "
                              f"name, which the generator cannot read")
        if desc is None:
            by_hand.append(opt)
            continue
        label = f"\\fB\\-\\-{roff(opt)}\\fR"
        if short:
            label += f", \\fB\\-{roff(short)}\\fR"
        entries.append(((0, opt), label, desc, line))
    for opt, short, desc, line in shorts:
        if opt is not None or short is None or desc is None:
            raise GateFailure(f"shortonly_descs[] line {line} is not a "
                              f"{{ NULL, 'c', \"text\" }} row")
        entries.append(((1, short), f"\\fB\\-{roff(short)}\\fR", desc, line))
    block = []
    for _, label, desc, line in sorted(entries):
        if "\\" in desc:
            raise GateFailure(f"help.c line {line}: the help text holds a C "
                              f"escape, which the generator does not "
                              f"translate")
        block += entry(label, desc)
    return block, by_hand


def split_page(page):
    # (the lines up to and including BEGIN, the block, END and the rest)
    lines = page.split("\n")
    begins = [i for i, line in enumerate(lines)
              if line.startswith(BEGIN_PREFIX)]
    ends = [i for i, line in enumerate(lines) if line.startswith(END_PREFIX)]
    if len(begins) != 1 or len(ends) != 1 or ends[0] < begins[0]:
        raise GateFailure(f"trinity.1 needs one line starting {BEGIN_PREFIX} "
                          f"followed by one starting {END_PREFIX}, found "
                          f"{len(begins)} and {len(ends)}")
    return lines[:begins[0] + 1], lines[begins[0] + 1:ends[0]], lines[ends[0]:]


def check(page, help_src):
    head, block, tail = split_page(page)
    want, by_hand = generate(help_src)
    problems = []
    if block != want:
        shown = list(difflib.unified_diff(block, want, "trinity.1",
                                          "generated", lineterm="", n=1))
        problems.append("the generated block differs from main/params/help.c"
                        + "".join("\n    " + line for line in shown[:30])
                        + ("\n    ..." if len(shown) > 30 else ""))
    outside = "\n".join(head + tail)
    for opt in by_hand:
        mention = re.escape(roff("--" + opt)) + r"(?![\w]|\\-)"
        if not re.search(mention, outside):
            problems.append(f"--{opt} has no help text to generate from, so "
                            f"trinity.1 has to document it by hand outside "
                            f"the generated block, and does not")
    return problems


def regen(page, help_src):
    head, _, tail = split_page(page)
    return "\n".join(head + generate(help_src)[0] + tail)


def selftest():
    # The shapes the real tables have -- a short form, a description in two
    # literals, a row with no description, a short-only row -- put through
    # both outcomes, so a generator that stopped noticing drift, or noticed
    # it everywhere, would pass or fail the tree for the wrong reason.
    help_src = r"""
static const struct option_help option_descs[] = {
    { "zeta",     0,  "last by name: off/on (default off)" },
    { "alpha",   'a', "first --alpha, -a thing; N[KMG], 'quoted'" },
    { "fds",      0,  NULL },
    { "beta",     0,  "beta wraps over"
                  " two literals" },
    { NULL,       0,  NULL },
};

static const struct option_help shortonly_descs[] = {
    { NULL, 'c', "short only" },
    { NULL,  0,  NULL },
};
"""
    expected = [
        ".TP", r"\fB\-\-alpha\fR, \fB\-a\fR",
        r"first \-\-alpha, \-a thing; N[KMG], 'quoted'",
        ".TP", r"\fB\-\-beta\fR", "beta wraps over two literals",
        ".TP", r"\fB\-\-zeta\fR", "last by name: off/on (default off)",
        ".TP", r"\fB\-c\fR", "short only",
    ]
    begin = BEGIN_PREFIX + ": regenerate me"
    page = "\n".join([".TH X 1", "hand written head", begin, *expected,
                      END_PREFIX, r"\fB\-\-fds\fR documented by hand", ""])

    got = generate(help_src)
    if got != (expected, ["fds"]):
        raise GateFailure(f"self-test: generation: expected {expected}, "
                          f"got {got}")

    # Each case swaps one piece of a clean fixture, the help source or the
    # page, for another and says how many problems that must produce.  An
    # edit that matches nothing would leave the case testing the clean
    # fixture, so it is an error.
    tail_of_options = "    { NULL,       0,  NULL },\n};\n\nstatic const"
    cases = [
        ("clean page", 0, "help", "last by name", "last by name"),
        ("option added to help", 1, "help", tail_of_options,
         '    { "gamma",    0,  "new" },\n' + tail_of_options),
        ("description reworded", 1, "help", "first --alpha",
         "first --Alpha"),
        ("option removed from help", 1, "help",
         '    { "zeta",     0,  "last by name: off/on (default off)" },\n',
         ""),
        ("short-only option added", 1, "help",
         "{ NULL, 'c', \"short only\" },",
         "{ NULL, 'c', \"short only\" },\n    { NULL, 'z', \"zed\" },"),
        ("short form dropped", 1, "help", "\"alpha\",   'a',",
         "\"alpha\",    0,"),
        ("second hand-documented option", 1, "help",
         '{ "fds",      0,  NULL },',
         '{ "fds",      0,  NULL },\n    { "fds2",     0,  NULL },'),
        ("hand-documented option not on the page", 1, "page",
         r"\fB\-\-fds\fR documented by hand", "nothing here"),
        ("only a longer name on the page", 1, "page",
         r"\fB\-\-fds\fR documented", r"\fB\-\-fds\-more\fR documented"),
        ("block edited by hand", 1, "page", "short only", "short onlyx"),
    ]
    for label, count, target, old, new in cases:
        base = help_src if target == "help" else page
        text = base.replace(old, new)
        if (text == base) != (old == new):
            raise GateFailure(f"self-test: {label}: stale fixture edit")
        problems = (check(page, text) if target == "help"
                    else check(text, help_src))
        if len(problems) != count:
            raise GateFailure(f"self-test: {label}: expected {count} "
                              f"problem(s), got {problems}")

    end = END_PREFIX
    broken = [
        ("no BEGIN marker", page.replace(begin + "\n", "")),
        ("no END marker", page.replace(end + "\n", "")),
        ("two BEGIN markers", page.replace(begin + "\n",
                                           begin + "\n" + begin + "\n")),
        ("two END markers", page.replace(end + "\n", end + "\n" + end + "\n")),
        ("END before BEGIN", "\n".join([end, begin, ""])),
    ]
    for label, text in broken:
        if text == page:
            raise GateFailure(f"self-test: {label}: stale fixture edit")
        try:
            check(text, help_src)
        except GateFailure:
            pass
        else:
            raise GateFailure(f"self-test: {label} was accepted")

    # A line that would start a roff request is quoted, and a description is
    # wrapped at spaces, never inside a hyphenated word.
    wrapped = ["a" * 77 + " .dot more", "a" * 77 + " 'quoted' more",
               "x " + "word-" * 20 + "end tail"]
    rows = "".join(f'    {{ "w{i}", 0, "{d}" }},\n'
                   for i, d in enumerate(wrapped))
    table = ("static const struct option_help option_descs[] = {\n" + rows +
             "    { NULL, 0, NULL },\n};\n"
             "static const struct option_help shortonly_descs[] = {\n"
             "    { NULL, 0, NULL },\n};\n")
    unbroken = "word\\-" * 20 + "end"
    expected_wrap = [
        ".TP", r"\fB\-\-w0\fR", "a" * 77, r"\&.dot more",
        ".TP", r"\fB\-\-w1\fR", "a" * 77, r"\&'quoted' more",
        ".TP", r"\fB\-\-w2\fR", "x", unbroken, "tail",
    ]
    got = generate(table)[0]
    if got != expected_wrap:
        raise GateFailure(f"self-test: wrapping and quoting: expected "
                          f"{expected_wrap}, got {got}")

    for label, text in (
            ("a C escape in a description",
             help_src.replace('"short only"', '"say \\"hi\\""')),
            ("a nameless option_descs[] row",
             help_src.replace('"alpha",   \'a\',', "NULL,   'a',")),
            ("a named shortonly_descs[] row",
             help_src.replace("NULL, 'c',", "\"c\", 'c',"))):
        if text == help_src:
            raise GateFailure(f"self-test: {label}: stale fixture edit")
        try:
            generate(text)
        except GateFailure:
            pass
        else:
            raise GateFailure(f"self-test: {label} was accepted")

    # --regen rewrites the block and nothing else, and what it writes passes.
    stale = help_src.replace("first --alpha", "first --Alpha")
    fresh = regen(page, stale)
    head, block, tail = split_page(page)
    new_head, new_block, new_tail = split_page(fresh)
    if ((new_head, new_tail) != (head, tail) or new_block == block or
            check(fresh, stale)):
        raise GateFailure("self-test: --regen did not replace the block "
                          "alone with one that passes")


def main():
    selftest()
    try:
        help_src = Path(stripped_help).read_text(encoding="utf-8")
        page = Path(page_path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise GateFailure(f"cannot read a source: {e}")
    if mode == "regen":
        new = regen(page, help_src)
        if new != page:
            Path(page_path).write_text(new, encoding="utf-8")
            print(f"{name}: rewrote the generated block of trinity.1")
        page = new
    problems = check(page, help_src)
    if problems:
        print(f"FAIL: {name}: trinity.1 does not match main/params/help.c",
              file=sys.stderr)
        for p in problems:
            print(f"  {p}", file=sys.stderr)
        print("  Regenerate the block with "
              "scripts/check-static/manpage-options.sh --regen;\n  an "
              "option with no help text has to be documented by hand "
              "in trinity.1.", file=sys.stderr)
        sys.exit(1)
    block, by_hand = generate(help_src)
    print(f"PASS: {name}: trinity.1 lists the {block.count('.TP')} options "
          f"--help prints, and {len(by_hand)} by hand")


try:
    main()
except GateFailure as e:
    print(f"FAIL: {name}: {e}", file=sys.stderr)
    sys.exit(1)
PYEOF
