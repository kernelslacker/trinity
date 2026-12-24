#!/bin/bash
#
# parse-bug-line-selftest: run scripts/parse-bug-line.sh over a log that
# holds both shapes a BUG takes there and pin the canonical line of each.
# The process's own __BUG() writes bugtext, version and "[pid]
# file:func:line"; a child's stderr never reaches the log, so a child's BUG
# is the parent's dump_child_bug() triplet, "(child N pid P) bugtext",
# version and "file:func:line", with a backtrace after it and a "fleet halted"
# line at the end.  A parser that knows only the first aggregates a run log
# without a single child BUG.  The "fleet halted" line sits between the
# triplets, as it does in a log, and a bug text shaped like a location line
# must not be taken for one.

set -u

NAME="parse-bug-line-selftest"
SCRIPT="$(dirname "$0")/../parse-bug-line.sh"

[ -r "$SCRIPT" ] || { echo "FAIL: $NAME: no $SCRIPT"; exit 1; }

fixture='fuzzing started
BUG!: [5] z.c:fn_z:1
BUG!: kcov state went bad
BUG!: v1.9-test
BUG!: [4242] kcov/collect.c:kcov_collect:123
  /bin/fuzzer(+0x1234) [0x4011234]
BUG!: (child 3 pid 5151) pool went bad
BUG!: v1.9-test
BUG!: pool/check.c:pool_check:77
  /bin/fuzzer(+0x2345) [0x4012345]
child 3 pre-crash ring: read(3, 0x0, 8)
BUG!: fleet halted — fuzzing stopped, attach gdb to pid 5151 (or any other live process) to inspect
BUG!: a/b.c:fn_b has a bad pointer
BUG!: v1.9-test
BUG!: [99] a/b.c:fn_b:5
BUG!: retry:3
BUG!: v1.9-test
BUG!: [77] x/y.c:fn_y:9
BUG!: (child 9 pid 6161) pool went bad
BUG!: v1.9-test
BUG!: pool/check.c:pool_check:77
BUG!: fleet halted — fuzzing stopped, attach gdb to pid 6161 (or any other live process) to inspect
BUG!: (child 2 pid 7171) ?
BUG!: v1.9-test
BUG!: ?:other_check:9
BUG!: (child 4 pid 8181) tricky:x:5
BUG!: v1.9-test
BUG!: last/check.c:last_check:11
BUG!: retry:4
BUG!: v1.9-test
BUG!: [88] x/z.c:fn_z2:2
BUG!: m/n.c:fn_m:8
BUG!: v1.9-test
BUG!: [55] x/m.c:fn_x:3'

# A child BUG names its file, "?" where the parent could not vouch for the
# child's pointer, and its tag is gone, so the two children that hit the
# same bug collapse to the same line.  A location line with no text before
# it, as a log that starts late has, gets a "?" for the text.
want='z.c:1 in fn_z() ?
kcov/collect.c:123 in kcov_collect() kcov state went bad
pool/check.c:77 in pool_check() pool went bad
a/b.c:5 in fn_b() a/b.c:fn_b has a bad pointer
x/y.c:9 in fn_y() retry:3
pool/check.c:77 in pool_check() pool went bad
?:9 in other_check() ?
last/check.c:11 in last_check() tricky:x:5
x/z.c:2 in fn_z2() retry:4
x/m.c:3 in fn_x() m/n.c:fn_m:8'

got="$(printf '%s\n' "$fixture" | bash "$SCRIPT")"

if [ "$got" != "$want" ]; then
	echo "FAIL: $NAME: parse-bug-line.sh did not normalise both BUG shapes" >&2
	echo "  wanted:" >&2
	printf '%s\n' "$want" | sed 's/^/    /' >&2
	echo "  got:" >&2
	printf '%s\n' "$got" | sed 's/^/    /' >&2
	exit 1
fi

echo "PASS: $NAME (own and child BUG triplets, 10 lines)"
exit 0
