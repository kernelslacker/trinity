#!/usr/bin/env python3
"""The STAT_FIELD*() row grammar, shared by the stats gates that read it.

include/stats-internal.h defines four variants:
  STAT_FIELD(cat, suffix)                 -> key "suffix", member cat_suffix
  STAT_FIELD_SUB(sub, field)              -> key "field",  member sub.field
  STAT_FIELD_JSON(cat, suffix, "jkey")    -> key "jkey",   member cat_suffix
  STAT_FIELD_JSON_SUB(sub, field, "jkey") -> key "jkey",   member sub.field
stats-json-schema reads the keys, check-stats-reachable the members.  rows()
refuses a STAT_FIELD-named call FIELD_RE does not parse, so a new variant
fails both gates until it is taught here, instead of dropping its rows from
one of them.

Run as a script, it prints the member of every row in the files named.
"""
import re
import sys

FIELD_RE = re.compile(
    r'STAT_FIELD(?P<json>_JSON)?(?P<sub>_SUB)?\s*\(\s*'
    r'(?P<arg>[A-Za-z_][A-Za-z0-9_.]*)\s*,\s*'
    r'(?P<member>[A-Za-z_][A-Za-z0-9_]*)\s*'
    r'(?:,\s*"(?P<jkey>[^"]+)")?\s*\)'
)
ANY_RE = re.compile(r'\bSTAT_FIELD\w*\s*\(')
DEFINE_RE = re.compile(r'[ \t]*#[ \t]*define[ \t]+$')


def strip_comments(src):
    # Remove /* ... */ and // ... comments so they don't perturb literal
    # extraction.  Preserve string AND char literals verbatim so that a
    # '{' / '}' character literal inside putchar('{'); does not perturb
    # brace-balance tracking downstream.  Char and string bodies are
    # guarded by their opening quote here so this pass never treats a
    # comment marker inside a literal as a real comment start.
    out = []
    i, n = 0, len(src)
    in_str = False
    in_char = False
    while i < n:
        c = src[i]
        if in_str:
            out.append(c)
            if c == '\\' and i + 1 < n:
                out.append(src[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if in_char:
            out.append(c)
            if c == '\\' and i + 1 < n:
                out.append(src[i + 1])
                i += 2
                continue
            if c == "'":
                in_char = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
            continue
        if c == "'":
            in_char = True
            out.append(c)
            i += 1
            continue
        if c == '/' and i + 1 < n and src[i + 1] == '*':
            j = src.find('*/', i + 2)
            if j < 0:
                break
            i = j + 2
            continue
        if c == '/' and i + 1 < n and src[i + 1] == '/':
            j = src.find('\n', i + 2)
            if j < 0:
                break
            i = j
            continue
        out.append(c)
        i += 1
    return ''.join(out)


def rows(src):
    """Yield the FIELD_RE match of each STAT_FIELD*() row in src, a
    comment-stripped text, and raise ValueError at a call it does not
    parse.  The macros' own #defines are not rows."""
    for m in ANY_RE.finditer(src):
        line = src.rfind('\n', 0, m.start()) + 1
        if DEFINE_RE.match(src, line, m.start()):
            continue
        row = FIELD_RE.match(src, m.start())
        if not row:
            end = src.find('\n', m.start())
            raise ValueError("unknown STAT_FIELD row: " +
                             src[m.start():end if end >= 0 else None])
        yield row


def member(row):
    """The stats_s member a row reads: cat_suffix, or sub.field."""
    sep = '.' if row.group('sub') else '_'
    return row.group('arg') + sep + row.group('member')


def main(paths):
    for path in paths:
        with open(path) as f:
            src = strip_comments(f.read())
        try:
            for row in rows(src):
                print(member(row))
        except ValueError as e:
            print("%s: %s" % (path, e), file=sys.stderr)
            return 1
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
