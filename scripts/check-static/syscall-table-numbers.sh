#!/bin/bash
#
# syscall-table-numbers: every entry of a syscall table sits at its
# syscall's number.  do_syscall() issues the table index, so an entry a
# slot off runs a different syscall than the one its descriptor built the
# arguments for.  The numbers come from the build host's uapi
# <asm/unistd_*.h>, which hold its own arch's only, so the x86 tables are
# checked on an x86 host, where both headers must preprocess, and the
# check is skipped on any other; an entry whose name the header does not
# define is skipped.  An entry may also sit at its name's 32-bit-uid or
# y2038 twin
# (__NR_<name>32, __NR_<name>64, __NR_<name>_time64), and
# syscall-table-numbers.baseline lists the slots that hold a descriptor
# by another name on purpose.

set -u

NAME="syscall-table-numbers"
ROOT="${REPO_ROOT:-$(pwd)}"
BASELINE="$ROOT/scripts/check-static/syscall-table-numbers.baseline"

command -v gcc >/dev/null 2>&1 || { echo "ERROR: $NAME: gcc unavailable"; exit 1; }
[ -r "$BASELINE" ] || { echo "ERROR: $NAME: $BASELINE unreadable"; exit 1; }

# <table header under include/>:<uapi header holding its numbers>
TABLES="syscalls-x86_64.h:asm/unistd_64.h syscalls-i386.h:asm/unistd_32.h"

# An x86 host's headers hold both x86 ABIs' numbers; any other host's
# would number the x86 tables by its own arch.
if ! echo | gcc -dM -E - 2>/dev/null |
	awk '$2 == "__x86_64__" || $2 == "__i386__" { found = 1 } END { exit !found }'; then
	echo "SKIP: $NAME: not an x86 host, and only the x86 tables are checked"
	exit 0
fi

baseline=$(grep -v -e '^#' -e '^$' "$BASELINE")
problems=""
used=""
checked=""
unchecked=""
for pair in $TABLES; do
	file="include/${pair%%:*}"
	nrs=$(echo "#include <${pair#*:}>" | gcc -dM -E - 2>/dev/null |
		awk '$1 == "#define" && $2 ~ /^__NR_/ && $3 ~ /^[0-9]+$/ {
			print substr($2, 6), $3
		}')
	if [ -z "$nrs" ]; then
		unchecked="$unchecked ${pair#*:}"
		continue
	fi
	checked="$checked $file"
	# The #else arm of a config switch is the same slot's other value.
	found=$(printf '%s\n' "$nrs" | awk -v file="$file" '
		FNR == NR { nr[$1] = $2; next }
		/^#else/ { skip = 1; next }
		/^#endif/ { skip = 0; next }
		skip { next }
		match($0, /\.entry = (&syscall_[A-Za-z0-9_]+|NULL)/) {
			idx = n++
			name = substr($0, RSTART + 9, RLENGTH - 9)
			if (name == "NULL")
				next
			sub(/^&syscall_/, "", name)
			if (name == "ni_syscall")
				next
			split(name " " name "32 " name "64 " name "_time64", cand, " ")
			at = ""
			for (c in cand) {
				if (!(cand[c] in nr))
					continue
				if (nr[cand[c]] == idx)
					next
				at = at " __NR_" cand[c] "=" nr[cand[c]]
			}
			if (at != "")
				printf "%s:%d:%s\t%s: slot %d holds syscall_%s, but%s\n",
					file, idx, name, file, idx, name, at
		}
	' - "$ROOT/$file")
	while IFS=$'\t' read -r key detail; do
		[ -n "$key" ] || continue
		if printf '%s\n' "$baseline" | grep -Fxq "$key"; then
			used="$used$key"$'\n'
		else
			problems="$problems$detail"$'\n'
		fi
	done <<< "$found"
done

if [ -n "$unchecked" ]; then
	echo "FAIL: $NAME: no __NR_ numbers from <${unchecked# }> on this x86 host (kernel headers missing?)"
	exit 1
fi

for key in $baseline; do
	case " $checked " in
		*" ${key%%:*} "*) ;;
		*) continue ;;
	esac
	printf '%s' "$used" | grep -Fxq "$key" ||
		problems="$problems$key: baselined, but the slot holds its own syscall"$'\n'
done

if [ -n "$problems" ]; then
	echo "FAIL: $NAME: syscall table entries off their syscall numbers"
	printf '%s' "$problems" | sed 's/^/  /' >&2
	exit 1
fi

echo "PASS: $NAME (tables checked:$checked)"
exit 0
