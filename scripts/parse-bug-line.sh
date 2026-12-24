#!/bin/bash
#
# parse-bug-line.sh - normalize trinity __BUG() emissions for aggregation.
#
# A BUG reaches a run log in one of two shapes, each three consecutive
# "BUG!:" lines.  The process's own __BUG() (utils/debug.c:__BUG) writes
#
#     BUG!: <bugtext>
#     BUG!: <VERSION>
#     BUG!: [<pid>] <filename>:<funcname>:<lineno>
#
# but a child's stderr never reaches the log (it is a memfd, drained only
# on a crash, and a child that hit a BUG spins), so what a run log holds
# for a child's BUG is the parent's dump_child_bug() triplet
#
#     BUG!: (child <N> pid <pid>) <bugtext>
#     BUG!: <VERSION>
#     BUG!: <filename>:<funcname>:<lineno>
#
# whose file is "?" where the parent could not vouch for the pointer the
# child stamped.  The parent's dump ends with a "BUG!: fleet halted" line
# after the backtrace and the pre-crash rings; it is no part of a triplet
# and the two lines of the next one push it out of the ring.  This script
# reads stdin, finds those triplets, and emits one canonical line per BUG:
#
#     <file>:<line> in <func>() <bugtext>
#
# Pid, child number and version are dropped so identical bugs collapse
# cleanly under
#   sort | uniq -c
# or
#   grep -c
# across many runs / many hosts.
#
# Lines that aren't part of a __BUG() block pass through silently (dropped).
#
# Usage:
#     cat run.log | scripts/parse-bug-line.sh
#     scripts/parse-bug-line.sh < run.log | sort | uniq -c | sort -rn
#

exec awk '
/^BUG!:/ {
    line = $0
    sub(/^BUG!: */, "", line)

    # Own location line:  [<pid>] <file>:<func>:<lineno>
    if (match(line, /^\[[0-9]+\] [^:]+:[^:]+:[0-9]+$/)) {
        sub(/^\[[0-9]+\] */, "", line)
        n = split(line, a, ":")
        if (n < 3) { prev1 = ""; prev2 = ""; next }
        lineno = a[n]
        fn     = a[n-1]
        file   = a[1]
        for (i = 2; i <= n-2; i++) file = file ":" a[i]
        text = (prev2 != "" ? prev2 : "?")
        printf "%s:%s in %s() %s\n", file, lineno, fn, text
        prev1 = ""; prev2 = ""
        next
    }

    # Location line of a child BUG, as the parent prints it:
    # <file>:<func>:<lineno>.  The text line before the version carries the
    # "(child N pid P)" tag, which differs from run to run and would keep
    # equal bugs apart.  The shape is also one a text may have, so it counts
    # only behind the two lines of the triplet.
    if (prev2 != "" &&
        match(line, /^[^: ]+:[A-Za-z_][A-Za-z0-9_]*:[0-9]+$/)) {
        split(line, a, ":")
        text = prev2
        sub(/^\(child [0-9]+ pid -?[0-9]+\) */, "", text)
        printf "%s:%s in %s() %s\n", a[1], a[3], a[2], text
        prev1 = ""; prev2 = ""
        next
    }

    # Otherwise, ring-buffer the last two BUG!: text lines so that when
    # the location line lands, prev2 still holds the bug text (prev1 is
    # the version line that sits between text and location).
    prev2 = prev1
    prev1 = line
}
'
