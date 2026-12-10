#!/bin/bash
#
# syscall-metadata: sanity on the argument metadata of every struct
# syscallentry in syscalls/.  Per entry, from .argtype, .arg_params[] and
# .num_args:
#   - an ARG_RANGE slot N needs both .arg_params[N].range.low and .hi.
#     handle_arg_range() BUG()s on a zero .hi or a .low at or above it,
#     and a range given only .hi starts at 0 without anyone saying so.
#   - an ARG_LIST or ARG_OP slot N needs .arg_params[N].list.
#     get_num_and_values() BUG()s on an empty list the first time the
#     slot is generated.
#   - .num_args is at most 6, the size of argtype[], argname[] and
#     arg_params[]: for_each_arg() walks num_args slots, past the end of
#     argtype[] for an entry claiming more.  sanity_check_tables() makes
#     the same test at start-up, on a host that can run the fuzzer.
#
# The scan is textual, on comment-stripped source.  An entry starts at a
# column-0 "struct syscallentry <name> =" and ends at its "};".  An entry
# whose end is not recognised is still checked, when the next entry
# starts or the file ends, so an odd terminator cannot hide it.  The scan
# fails closed: too few entries means it is not reading the tree.  The
# self-test plants each defect and each near miss.

set -u

# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"

NAME="syscall-metadata"
ROOT="${REPO_ROOT:-$(pwd)}"

# Far below the real count (~430) so ordinary churn never trips it: fewer
# entries than this means the scan is not reading the tree.
MIN_ENTRIES=300

# scan_tree DIR
#
# Print one line per problem found in DIR/syscalls, then "S <entries>
# <ARG_RANGE slots> <ARG_LIST/ARG_OP slots>" for each file's totals.
scan_tree() {
	local root="$1" srcfile

	find "$root/syscalls" -name '*.c' -print | LC_ALL=C sort | while IFS= read -r srcfile; do
		strip_c_comments "$srcfile" | awk -v file="${srcfile#"$root"/}" '
		function flush(   idx, missing) {
			for (idx in range_args) {
				ranges++
				missing = ""
				if (!(idx in have_low)) missing = missing " low"
				if (!(idx in have_hi))  missing = missing " hi"
				if (missing != "")
					printf "%s: %s: arg[%d] is ARG_RANGE but missing%s\n",
						file, entry_name, idx, missing
			}
			for (idx in list_args) {
				lists++
				if (!(idx in have_list))
					printf "%s: %s: arg[%d] is %s but has no .arg_params[%d].list\n",
						file, entry_name, idx, list_args[idx], idx
			}
			if (num_args > 6)
				printf "%s: %s: num_args is %d, past the 6 argument slots\n",
					file, entry_name, num_args
		}
		BEGIN { PROCINFO["sorted_in"] = "@ind_num_asc" }
		/^struct syscallentry [a-zA-Z0-9_]+[[:space:]]*=/ {
			# An entry still open here never reached a "};" this
			# scan recognises; check it before its state is dropped.
			if (in_entry) flush()
			match($0, /^struct syscallentry ([a-zA-Z0-9_]+)/, m)
			entry_name = m[1]
			in_entry = 1
			entries++
			num_args = 0
			delete range_args
			delete list_args
			delete have_low
			delete have_hi
			delete have_list
			next
		}
		!in_entry { next }
		# .num_args and the .arg_params[N] bounds and lists can share a
		# line with each other and with .argtype, and a line can name
		# several, so scan the whole line for every occurrence rather
		# than matching once.
		{
			rest = $0
			while (match(rest, /\.num_args[[:space:]]*=[[:space:]]*([0-9]+)/, m)) {
				if (m[1] + 0 > num_args) num_args = m[1] + 0
				rest = substr(rest, RSTART + RLENGTH)
			}
			rest = $0
			while (match(rest, /\.arg_params\[[[:space:]]*([0-9]+)[[:space:]]*\]\.range\.low[[:space:]]*=/, m)) {
				have_low[m[1]] = 1
				rest = substr(rest, RSTART + RLENGTH)
			}
			rest = $0
			while (match(rest, /\.arg_params\[[[:space:]]*([0-9]+)[[:space:]]*\]\.range\.hi[[:space:]]*=/, m)) {
				have_hi[m[1]] = 1
				rest = substr(rest, RSTART + RLENGTH)
			}
			rest = $0
			while (match(rest, /\.arg_params\[[[:space:]]*([0-9]+)[[:space:]]*\]\.list[[:space:]]*[=.]/, m)) {
				have_list[m[1]] = 1
				rest = substr(rest, RSTART + RLENGTH)
			}
		}
		# .argtype = { [0] = ARG_RANGE, [2] = ARG_LIST, ... }
		/\.argtype[[:space:]]*=/ {
			line = $0
			# Slurp continuation lines until the closing brace of argtype.
			while (line !~ /\}/ && (getline more) > 0) {
				line = line " " more
			}
			# Iterate over every [N] = ARG_TYPE pair.
			rest = line
			while (match(rest, /\[[[:space:]]*([0-9]+)[[:space:]]*\][[:space:]]*=[[:space:]]*([A-Z_][A-Z0-9_]*)/, mm)) {
				if (mm[2] == "ARG_RANGE")
					range_args[mm[1]] = 1
				else if (mm[2] == "ARG_LIST" || mm[2] == "ARG_OP")
					list_args[mm[1]] = mm[2]
				rest = substr(rest, RSTART + RLENGTH)
			}
			next
		}
		# End of this syscallentry struct.
		/^[[:space:]]*\}[[:space:]]*;/ {
			flush()
			in_entry = 0
		}
		END {
			if (in_entry) flush()
			printf "S %d %d %d\n", entries, ranges, lists
		}
		'
	done
}

# ---------------------------------------------------------------------------
# Self-test: both directions, on a scratch tree.
#
# Every defect below must be reported and every near miss must not.  The
# near misses are what a looser scan gets wrong: a slot, a count or a
# bound named only in a comment, and settings that share a line.  A list
# on one slot must not stand in for another's.  The odd endings are the
# ones that cost an entry its check: a trailing comment, a space before
# the semicolon, a "name= {", and a "}" with its semicolon on the next
# line, which only the next entry (or the end of the file) closes.
# ---------------------------------------------------------------------------
selftest_dir="$(mktemp -d)" || { echo "FAIL: $NAME: mktemp failed"; exit 1; }
trap 'rm -rf "$selftest_dir"' EXIT

mkdir -p "$selftest_dir/syscalls"
cat > "$selftest_dir/syscalls/c.c" <<'EOF'
struct syscallentry syscall_good = {
	.name = "good",
	.num_args = 6, .argtype = { [0] = ARG_RANGE, [1] = ARG_LIST, [2] = ARG_OP, [5] = ARG_FD }, .arg_params[0].range.low = 1,
	.arg_params[0].range.hi = 9, .arg_params[1].list = ARGLIST(flags),
	.arg_params[2].list = ARGLIST(ops),
};

struct syscallentry syscall_commented = {
	/* .num_args = 9, */
	.num_args = 2,
	/* .argtype = { [0] = ARG_RANGE }, */
	.argtype = { [0] = ARG_FD, /* [1] = ARG_LIST, */ [1] = ARG_LEN },
};

struct syscallentry syscall_nobound = {
	.num_args = 2,
	.argtype = {
		[0] = ARG_RANGE,
		[1] = ARG_RANGE,
	},
	.arg_params[0].range.low = 0,
	.arg_params[1].range.hi = 5,
};

struct syscallentry syscall_nolist = {
	.num_args = 2,
	.argtype = { [0] = ARG_OP, [1] = ARG_LIST },
	.arg_params[0].list = ARGLIST(ops),
	.arg_params[1].range.hi = 5,
};

struct syscallentry syscall_toomany = {
	.num_args = 7,
};

struct syscallentry syscall_trailing = {
	.num_args = 1,
	.argtype = { [0] = ARG_RANGE },
	/* .arg_params[0].range.low = 0, .arg_params[0].range.hi = 9, */
}; /* end of syscall_trailing */

struct syscallentry syscall_nospace= {
	.num_args = 1,
	.argtype = { [0] = ARG_RANGE },
};

struct syscallentry syscall_spaced = {
	.num_args = 1,
	.argtype = { [0] = ARG_RANGE },
} ;

struct syscallentry syscall_split = {
	.num_args = 1,
	.argtype = { [0] = ARG_RANGE },
}
;
struct syscallentry syscall_last = {
	.num_args = 1,
	.argtype = { [0] = ARG_LIST },
EOF
expect="syscalls/c.c: syscall_nobound: arg[0] is ARG_RANGE but missing hi
syscalls/c.c: syscall_nobound: arg[1] is ARG_RANGE but missing low
syscalls/c.c: syscall_nolist: arg[1] is ARG_LIST but has no .arg_params[1].list
syscalls/c.c: syscall_toomany: num_args is 7, past the 6 argument slots
syscalls/c.c: syscall_trailing: arg[0] is ARG_RANGE but missing low hi
syscalls/c.c: syscall_nospace: arg[0] is ARG_RANGE but missing low hi
syscalls/c.c: syscall_spaced: arg[0] is ARG_RANGE but missing low hi
syscalls/c.c: syscall_split: arg[0] is ARG_RANGE but missing low hi
syscalls/c.c: syscall_last: arg[0] is ARG_LIST but has no .arg_params[0].list
S 10 7 5"
got="$(scan_tree "$selftest_dir")"
if [ "$got" != "$expect" ]; then
	{
		echo "  $NAME: self-test FAILED -- the scan of the planted tree is wrong."
		echo "  a clean run of this check would be meaningless.  Expected:"
		printf '%s\n' "$expect" | sed 's/^/    /'
		echo "  Got:"
		printf '%s\n' "$got" | sed 's/^/    /'
	} >&2
	echo "FAIL: $NAME: self-test: planted tree scanned wrongly"
	exit 1
fi

# ---------------------------------------------------------------------------
# Real run.
# ---------------------------------------------------------------------------
scan="$(scan_tree "$ROOT")"

read -r entries ranges lists < <(
	awk '/^S / { e += $2; r += $3; l += $4 } END { print e + 0, r + 0, l + 0 }' <<< "$scan")
if [ "$entries" -lt "$MIN_ENTRIES" ]; then
	echo "  $NAME: only $entries struct syscallentry found, expected >= $MIN_ENTRIES." >&2
	echo "  the scan is not reading the tree." >&2
	echo "FAIL: $NAME: entry floor: $entries < $MIN_ENTRIES"
	exit 1
fi

problems="$(grep -v '^S ' <<< "$scan")"
if [ -n "$problems" ]; then
	echo "FAIL: $NAME: $(wc -l <<< "$problems") problem(s) in struct syscallentry argument metadata"
	echo "$problems" | sed 's/^/  /' >&2
	exit 1
fi

echo "PASS: $NAME: $entries entries: $ranges ARG_RANGE slots, $lists ARG_LIST/ARG_OP slots"
exit 0
