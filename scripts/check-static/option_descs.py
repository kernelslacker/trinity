"""The row grammar of the option tables in main/params/help.c, shared by the
gates that read them.

An option_descs[] row is { "name", 'c' or 0, "text" or NULL } and a
shortonly_descs[] row { NULL, 'c', "text" }, the text possibly several
adjacent string literals; each table ends in { NULL, 0, NULL }.  table_rows()
refuses a table holding anything it cannot read, so a new shape fails every
gate that reads the tables instead of dropping its rows from one of them.
The caller hands it the source with comments already removed.
"""
import re

ROW_RE = re.compile(
    r'\{\s*(?:NULL|"(?P<name>[^"\\]+)")\s*,\s*'
    r'(?:\'(?P<short>[^\'\\])\'|0)\s*,\s*'
    r'(?P<desc>NULL|(?:"(?:[^"\\]|\\.)*"\s*)+)\s*\}')
STRING_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')


class TableError(Exception):
    pass


def table_rows(src, table):
    """The rows of table[] as (name, short, desc, line), None for a NULL or 0.

    line is the row's line in src.  The closing row is not returned."""
    m = re.search(r"\b" + table + r"\s*\[\s*\]\s*=\s*\{(.*?)\n\};", src,
                  re.DOTALL)
    if not m:
        raise TableError(f"could not locate {table}[] in main/params/help.c")
    body = m.group(1)
    first = src.count("\n", 0, m.start(1)) + 1
    rows = []
    for r in ROW_RE.finditer(body):
        desc = None if r.group("desc") == "NULL" else "".join(
            STRING_RE.findall(r.group("desc")))
        row = (r.group("name"), r.group("short"), desc,
               first + body.count("\n", 0, r.start()))
        if row[:3] != (None, None, None):
            rows.append(row)
    # Text left over once the rows are removed is a row the extractor did
    # not read; ignoring it would pass on a partial table.
    leftover = ROW_RE.sub("", body).strip(" \t\n,")
    if leftover:
        raise TableError(f"{table}[] holds text the extractor cannot read: "
                         f"{leftover[:60]!r}")
    return rows
