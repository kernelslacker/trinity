#!/bin/bash
#
# Trinity static (non-runtime) consistency checks.
#
# Trinity cannot safely run on developer hosts -- the binary only runs
# on an isolated fuzz machine.  Build-time and static validation
# therefore matters more here than in typical projects.  This script
# orchestrates a battery of cheap structural checks against the source
# tree so a contributor can catch architectural regressions before they
# escape to the fuzz host.
#
# Add a new check by dropping an executable file into
# scripts/check-static/.  Each check prints a single PASS/FAIL/WARN line
# on stdout (plus optional detail on stderr) and exits 0 for pass/warn,
# non-zero for fail.  See Documentation/check-static.md.
#
# A check must never execute the trinity binary or a wrapper that does;
# no-trinity-exec enforces it.  The one fixture that spawns the binary is
# scripts/check-runtime-json-output.sh, which only the opt-in
# `make check-runtime` runs.
#
# Skip individual checks with CHECK_STATIC_SKIP=name1,name2.

set -u

# Locate repo root from this script's location so the target works no
# matter where make was invoked from.
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
CHECK_DIR="$SCRIPT_DIR/check-static"

export REPO_ROOT

SKIP="${CHECK_STATIC_SKIP:-}"

skipped() {
	local name="$1"
	[ -z "$SKIP" ] && return 1
	case ",$SKIP," in
		*,"$name",*) return 0 ;;
	esac
	return 1
}

fail_count=0
ran_count=0

# No checks installed is a failure, not a pass: an empty or absent
# check-static/ dir (a truncated checkout, a wrong REPO_ROOT) would turn
# the gate green having checked nothing.
if [ ! -d "$CHECK_DIR" ] || [ -z "$(ls -A "$CHECK_DIR" 2>/dev/null)" ]; then
	echo "check-static: no checks found in $CHECK_DIR — check your installation"
	exit 1
fi

# Gates lean on GNU awk (three-argument match(), \s, BEGINFILE) and do
# not check awk's exit status, so under mawk or busybox awk they print
# a syntax error and pass having checked nothing.
if ! awk --version 2>/dev/null | head -n 1 | grep -q '^GNU Awk'; then
	echo "check-static: the checks need GNU awk, and awk here is not it"
	exit 1
fi

for check in "$CHECK_DIR"/*.sh; do
	[ -f "$check" ] || continue
	name="$(basename "$check" .sh)"

	# lib.sh (and any future lib-*.sh) is a shared helper sourced by gate
	# scripts; it is not a gate itself and must not be executed as one.
	case "$name" in lib|lib-*) continue ;; esac

	if skipped "$name"; then
		echo "SKIP: $name (via CHECK_STATIC_SKIP)"
		continue
	fi

	ran_count=$((ran_count + 1))
	if ! "$check"; then
		fail_count=$((fail_count + 1))
	fi
done

if [ "$fail_count" -gt 0 ]; then
	echo "check-static: $fail_count check(s) failed out of $ran_count"
	exit 1
fi

echo "check-static: $ran_count check(s) passed"
exit 0
