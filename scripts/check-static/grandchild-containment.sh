#!/bin/bash
#
# grandchild-containment: the race grandchild's structural rules.
#
# Only lib/grandchild-threads.c calls pthread_create() or
# thrd_create(), anywhere in the tree, tests included: the
# registry, the PRNG and the signal state all assume no other
# process is threaded, and a customer that could spawn its own
# could skip the barrier, the
# stack size and the pinning.  A customer may not name CLONE_THREAD
# either, however it spells the clone; the clone syscall fuzzer
# outside childops/race/ is a different thing and is not this gate's.
#
# What a customer can see is an allowlist, not a denylist of shm.h and
# friends: childops/race/, include/race-internal.h and
# include/grandchild.h may include system headers (not pthread.h or
# threads.h), kernel/ mirrors, arch.h, utils-macros.h and the race
# headers themselves.  Those mappings the bookkeeping headers name
# are unmapped before a customer runs, so a reference is a fault
# waiting for a customer to take it, and the report page is the whole
# interface.  utils-macros.h drags rnd.h in with it, so the process
# RNG is banned by symbol as well, its RAND_ARRAY macros included,
# beside alloc_shared and shm->: a thread's stream is its own
# splitmix state, and the unguarded global is a data race.
#
# A regex tripwire, like the gates beside it.  Comments are stripped
# and strings blanked, and whitespace may span lines between a name
# and its parenthesis, but it proves the direct spelling only: not a
# token paste, a function pointer, a numeric clone flag, or what an
# allowed header includes in turn.

set -u

# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"

NAME="grandchild-containment"
ROOT="${REPO_ROOT:-$(pwd)}"

cd "$ROOT" || { echo "FAIL: $NAME: cannot cd to $ROOT"; exit 1; }

work_tmp="$(mktemp -d)" || { echo "FAIL: $NAME: mktemp failed"; exit 1; }
trap 'rm -rf "$work_tmp"' EXIT
hits_tmp="$work_tmp/hits"
: > "$hits_tmp"

# One detector for the planted self-tests and the tree, so a pattern
# that cannot fail is caught before it can pass anything.  It reads
# comment-stripped source on stdin and prints one hit a line.
cat > "$work_tmp/detect.py" <<'PY'
import re
import sys

kind, path = sys.argv[1], sys.argv[2]
text = sys.stdin.read()


def hit(pos, what):
    print(f"{path}:{text.count(chr(10), 0, pos) + 1}: {what}")


if kind == "includes":
    quoted_ok = re.compile(
        r"(?:arch|grandchild|mono-time|race-internal|splitmix|"
        r"utils-macros)\.h\Z|kernel/[A-Za-z0-9_.-]+\.h\Z")
    for m in re.finditer(
            r'(?m)^[ \t]*#[ \t]*include[ \t]*'
            r'(?:<([^>\n]+)>|"([^"\n]+)"|(\S+))', text):
        angle, quoted, other = m.groups()
        if other is not None:
            hit(m.start(), f"include by macro: {other}")
        elif angle in ("pthread.h", "threads.h"):
            hit(m.start(), f"thread header <{angle}>")
        elif quoted is not None and not quoted_ok.match(quoted):
            hit(m.start(), f'include not on the allowlist: "{quoted}"')
    sys.exit(0)

# Blank string and char literals, keeping every newline and offset,
# so prose in a literal cannot trip a code detector.
code = re.sub(
    r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'',
    lambda m: "".join("\n" if c == "\n" else " " for c in m.group()),
    text)

if kind == "thread":
    patterns = [(r"\b(pthread_create|thrd_create)\b\s*\(",
                 "thread creation outside lib/grandchild-threads.c")]
else:
    patterns = [
        (r"\b(CLONE_THREAD)\b", "CLONE_THREAD in a race customer"),
        (r"\b(rnd_state|rnd_blob_state|rnd_u64|rnd_u32|"
         r"rnd_modulo\w*|RAND_ARRAY|RAND_ELEMENT)\b",
         "process-global RNG in a race customer"),
        (r"\b(alloc_shared\w*)\b", "shared allocation in a race customer"),
        (r"\b(shm)\s*->", "shm dereference in a race customer"),
    ]
for pattern, what in patterns:
    for m in re.finditer(pattern, code):
        hit(m.start(), f"{what}: {m.group(1)}")
PY

# detect KIND FILE [LABEL] -- the detector over FILE with comments
# stripped, naming it LABEL in any hit.
detect() {
	strip_c_comments "$2" |
		python3 "$work_tmp/detect.py" "$1" "${3:-$2}"
}

# Planted fixtures: every detector must catch its shape, split across
# lines where C allows it, and pass the innocent spelling beside it.
planted() {
	printf '%s' "$3" > "$work_tmp/planted.c"
	out="$(detect "$1" "$work_tmp/planted.c" planted.c)"
	case "$2" in
	hit)
		[ -n "$out" ] || {
			echo "FAIL: $NAME: self-test missed $1: $3"
			exit 1
		}
		;;
	clean)
		[ -z "$out" ] || {
			echo "FAIL: $NAME: self-test false positive $1: $out"
			exit 1
		}
		;;
	esac
}

planted thread hit 'err = pthread_create
	(&t, NULL, fn, NULL);
'
planted thread hit 'err = thrd_create /* a thread */
	(&t, fn, NULL);
'
planted thread clean '/* pthread_create(&t, NULL, fn, NULL); */
const char *s = "thrd_create(&t)";
'
planted race hit 'syscall(SYS_clone, CLONE_VM |
	CLONE_THREAD, stack);
'
planted race hit 'x = rnd_u64();
'
planted race hit 'x = rnd_state;
'
planted race hit 'x = rnd_modulo_u32(6);
'
planted race hit 'x = RAND_ARRAY(customers);
'
planted race hit 'p = alloc_shared(4096);
'
planted race hit 'p = alloc_shared_str(80);
'
planted race hit 'x = shm
	->stats;
'
planted race clean 'x = splitmix64_next(&t->rnd); /* shm->stats */
'
planted includes hit '#include "shm.h"
'
planted includes hit '#include "utils.h"
'
planted includes hit '#include "grandchild-internal.h"
'
planted includes hit '#include <pthread.h>
'
planted includes hit '#include <threads.h>
'
planted includes hit '#include RACE_HEADER
'
planted includes clean '#include <sys/mman.h>
#include "arch.h"
#include "grandchild.h"
#include "kernel/futex.h"
#include "mono-time.h"
#include "race-internal.h"
#include "splitmix.h"
#include "utils-macros.h"
'

# The anchors must exist, or a renamed harness would pass this gate
# by vanishing.
if [ ! -f lib/grandchild.c ] || [ ! -f lib/grandchild-containment.c ] ||
	[ ! -f lib/grandchild-threads.c ] ||
	[ ! -f include/grandchild-internal.h ] || [ ! -d childops/race ] ||
	[ ! -f include/race-internal.h ] || [ ! -f include/grandchild.h ]; then
	echo "FAIL: $NAME: the harness, customers or race headers are gone"
	exit 1
fi
detect thread lib/grandchild-threads.c | grep -q pthread_create || {
	echo "FAIL: $NAME: the harness creates no thread"
	exit 1
}

srcs="$(list_c_sources)" || {
	echo "FAIL: $NAME: cannot list the source files"
	exit 1
}

# Cheap first pass for the tree-wide rule, then strip only what
# mentions a thread call.  The race files are always scanned whole.
candidates="$(printf '%s\n' "$srcs" |
	xargs grep -lE 'pthread_create|thrd_create' 2>/dev/null)"
while IFS= read -r srcfile; do
	[ -n "$srcfile" ] || continue
	[ "$srcfile" = "lib/grandchild-threads.c" ] && continue
	detect thread "$srcfile" >> "$hits_tmp"
done <<< "$candidates"

race_files="$(printf '%s\n' "$srcs" | grep '^childops/race/')"
[ -n "$race_files" ] || {
	echo "FAIL: $NAME: no race customers listed"
	exit 1
}
while IFS= read -r srcfile; do
	[ -n "$srcfile" ] || continue
	detect race "$srcfile" >> "$hits_tmp"
	detect includes "$srcfile" >> "$hits_tmp"
done <<< "$race_files
include/race-internal.h
include/grandchild.h"

n="$(wc -l < "$hits_tmp" | tr -d ' ')"

if [ "$n" -gt 0 ]; then
	{
		echo "  $NAME: containment violation(s):"
		sed 's/^/    /' "$hits_tmp"
		echo "  fix: threads come from lib/grandchild-threads.c, and a"
		echo "       customer reports over its page instead of reading shm."
	} >&2
	echo "FAIL: $NAME: $n containment violation(s)"
	exit 1
fi

echo "PASS: $NAME: threads only in lib/grandchild-threads.c, customers on the allowlist"
exit 0
