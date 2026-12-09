#!/bin/bash
#
# syscall-table-numbers: every entry of a syscall table sits at its
# syscall's number.  do_syscall() issues the table index, so an entry a
# slot off runs a different syscall than the one its descriptor built the
# arguments for.  With a kernel tree in $TRINITY_LINUS_SRC, every table is
# numbered by its arch's syscall .tbl, the rows of the ABIs that arch
# builds.  Without one, the numbers come from the build host's uapi
# <asm/unistd_*.h>, which hold its own arch's only, so the x86 tables are
# checked on an x86 host, where both headers must preprocess, and the
# check is skipped on any other.  An entry may also sit at its name's
# 32-bit-uid or y2038 twin (__NR_<name>32, __NR_<name>64,
# __NR_<name>_time64).  An entry whose name has no number is held to its
# slot instead: if the numbering source names that slot, the entry must
# be the call it names.  A slot the source leaves unnamed, as headers
# older than the table do for its newest calls, is not checked.
# syscall-table-numbers.baseline lists the slots that hold a descriptor
# by another name on purpose.

set -u

NAME="syscall-table-numbers"
ROOT="${REPO_ROOT:-$(pwd)}"
BASELINE="$ROOT/scripts/check-static/syscall-table-numbers.baseline"

command -v gcc >/dev/null 2>&1 || { echo "ERROR: $NAME: gcc unavailable"; exit 1; }
[ -r "$BASELINE" ] || { echo "ERROR: $NAME: $BASELINE unreadable"; exit 1; }

LINUS_SRC="${TRINITY_LINUS_SRC:-}"

# <table header under include/>:<what numbers it, a host uapi header or a
# kernel arch>
if [ -n "$LINUS_SRC" ]; then
	TABLES="syscalls-x86_64.h:x86_64 syscalls-i386.h:i386 syscalls-arm.h:arm
		syscalls-aarch64.h:arm64 syscalls-riscv64.h:riscv
		syscalls-loongarch.h:loongarch"
	FROM="the kernel tree's .tbl files"
else
	TABLES="syscalls-x86_64.h:asm/unistd_64.h syscalls-i386.h:asm/unistd_32.h"
	FROM="the host's uapi headers"
	# An x86 host's headers hold both x86 ABIs' numbers; any other host's
	# would number the x86 tables by its own arch.
	if ! echo | gcc -dM -E - 2>/dev/null |
		awk '$2 == "__x86_64__" || $2 == "__i386__" { found = 1 } END { exit !found }'; then
		echo "SKIP: $NAME: not an x86 host, no TRINITY_LINUS_SRC tree, and only the x86 tables are checked without one"
		exit 0
	fi
fi

# Print "<name> <number>" for each syscall that $1 numbers.
numbers() {
	local tbl abis mk
	case $1 in
	*.h)
		echo "#include <$1>" | gcc -dM -E - 2>/dev/null |
			awk '$1 == "#define" && $2 ~ /^__NR_/ && $3 ~ /^[0-9]+$/ {
				print substr($2, 6), $3
			}'
		return
		;;
	x86_64) tbl=arch/x86/entry/syscalls/syscall_64.tbl abis="common 64" ;;
	i386) tbl=arch/x86/entry/syscalls/syscall_32.tbl abis="i386" ;;
	# the union of the OABI and the EABI header's rows
	arm) tbl=arch/arm/tools/syscall.tbl abis="common oabi eabi" ;;
	*)
		# An arch on the generic table names its extra ABIs, and a
		# table of its own if it has one, in Makefile.syscalls;
		# scripts/Makefile.asm-headers adds common and 64.
		mk="$LINUS_SRC/arch/$1/kernel/Makefile.syscalls"
		[ -r "$mk" ] || return
		tbl=$(sed -n 's/^syscalltbl[[:space:]]*=[[:space:]]*//p' "$mk" | sed 's/%/64/')
		[ -n "$tbl" ] || tbl=scripts/syscall.tbl
		abis="common 64 $(sed -n 's/^syscall_abis_64[[:space:]]*+=//p' "$mk" | tr ',' ' ')"
		;;
	esac
	[ -r "$LINUS_SRC/$tbl" ] || return
	awk -v abis="$abis" '
		BEGIN { n = split(abis, a, " "); for (i = 1; i <= n; i++) ok[a[i]] = 1 }
		$1 ~ /^[0-9]+$/ && ($2 in ok) { print $3, $1 }
	' "$LINUS_SRC/$tbl"
}

baseline=$(sed -e 's/#.*$//' -e 's/[[:space:]]*$//' -e '/^$/d' "$BASELINE")
problems=""
used=""
named=""
checked=""
unchecked=""
for pair in $TABLES; do
	file="include/${pair%%:*}"
	nrs=$(numbers "${pair#*:}")
	if [ -z "$nrs" ]; then
		unchecked="$unchecked ${pair#*:}"
		continue
	fi
	checked="$checked $file"
	named="$named$(printf '%s\n' "$nrs" | awk -v file="$file" '{ print file ":" $2 }')"$'\n'
	# The #else arm of a config switch is the same slot's other value.
	found=$(printf '%s\n' "$nrs" | awk -v file="$file" '
		FNR == NR { nr[$1] = $2; kernel[$2] = kernel[$2] " __NR_" $1; next }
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
			# No number to compare: the entry must be the call the
			# source names at its slot, if it names one.
			else if (idx in kernel)
				printf "%s:%d:%s\t%s: slot %d holds syscall_%s, which has no number on this arch, but the slot is%s\n",
					file, idx, name, file, idx, name, kernel[idx]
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

if [ -n "$unchecked" ] && [ -n "$LINUS_SRC" ]; then
	echo "FAIL: $NAME: no syscall numbers for${unchecked} in $LINUS_SRC (not a kernel tree, or one older than Makefile.syscalls?)"
	exit 1
elif [ -n "$unchecked" ]; then
	echo "FAIL: $NAME: no __NR_ numbers from <${unchecked# }> on this x86 host (kernel headers missing?)"
	exit 1
fi

for key in $baseline; do
	case " $checked " in
		*" ${key%%:*} "*) ;;
		*) continue ;;
	esac
	# A slot the numbering source leaves unnamed was not checked.
	printf '%s' "$named" | grep -Fxq "${key%:*}" || continue
	printf '%s' "$used" | grep -Fxq "$key" ||
		problems="$problems$key: baselined, but the slot holds its own syscall"$'\n'
done

if [ -n "$problems" ]; then
	echo "FAIL: $NAME: syscall table entries off their syscall numbers"
	printf '%s' "$problems" | sed 's/^/  /' >&2
	exit 1
fi

echo "PASS: $NAME (tables checked:$checked, numbered by $FROM)"
exit 0
