#!/bin/bash
#
# srcs-glob-coverage: every directory holding a .c file is compiled.
#
# The Makefile builds SRCS from one $(wildcard <dir>/*.c) per directory,
# plus the arch-only syscall directories SYSCALLS_ARCH names, so a .c
# dropped into a directory none of them names is silently left out of
# the build.  This lists the directories of the tree's .c files and fails
# on any whose "<dir>/*.c" the Makefile never mentions.  tests/ builds
# from its own Makefile.

set -u

# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"

NAME="srcs-glob-coverage"
ROOT="${REPO_ROOT:-$(pwd)}"

cd "$ROOT" || { echo "FAIL: $NAME: cannot cd to $ROOT"; exit 1; }

srcs="$(list_c_sources)" ||
	{ echo "FAIL: $NAME: cannot list the source files"; exit 1; }

globbed="$(grep -oE '[A-Za-z0-9_]+(/[A-Za-z0-9_]+)*/\*\.c' Makefile |
	sed 's|/\*\.c$||' | sort -u)"

dirs="$(grep '\.c$' <<< "$srcs" | while IFS= read -r f; do
		dirname "$f"
	done | sort -u)"

missing=0
total=0
while IFS= read -r d; do
	[ -n "$d" ] || continue
	case "$d" in
		tests|tests/*) continue ;;
	esac
	total=$((total + 1))
	if ! grep -qxF "$d" <<< "$globbed"; then
		echo "FAIL: $NAME: $d holds .c files the Makefile does not glob"
		missing=$((missing + 1))
	fi
done <<< "$dirs"

[ "$missing" -eq 0 ] || exit 1
echo "PASS: $NAME: $total directories with .c files, all globbed"
