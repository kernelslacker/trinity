#!/bin/bash
#
# taint-sh-selftest: source scripts/taint.sh over a stub cat that reads a canned
# taint word, and pin what check_tainted() does.  The test runners stop when
# the taint word changes, and have to stop with a failing status, so that a
# loop around them, or whatever started them, sees the run did not end well; a
# bare exit gave the status of the echo before it, always 0.  With the word
# unchanged it returns and the runner goes on.

set -u

NAME="taint-sh-selftest"
SCRIPT="$(dirname "$0")/../taint.sh"

[ -r "$SCRIPT" ] || { echo "FAIL: $NAME: no $SCRIPT"; exit 1; }

work="$(mktemp -d)" || { echo "FAIL: $NAME: mktemp failed"; exit 1; }
trap 'rm -rf "$work"' EXIT

# The script's PATH holds the stub and nothing else: the taint word is the
# stub's, not this host's.
mkdir "$work/bin"
cat > "$work/bin/cat" <<'EOF'
#!/bin/sh
while IFS= read -r line; do echo "$line"; done < "$TAINT_FILE"
EOF
chmod +x "$work/bin/cat"

# run_runner NEW: a runner in the shape of the real ones, which source
# taint.sh with the taint word at 0, find it at NEW and call check_tainted.
# Leaves the exit status in $rc, what the runner printed in $work/out and
# its stderr in $work/err.
run_runner() {
	echo 0 > "$work/word"
	rc=0
	env -i PATH="$work/bin" TAINT_FILE="$work/word" NEW="$1" SCRIPT="$SCRIPT" \
		/bin/bash -c '. "$SCRIPT"; echo "$NEW" > "$TAINT_FILE"; check_tainted; echo runner-went-on' \
		> "$work/out" 2> "$work/err" || rc=$?
}

pass=0
fail=0

# expect LABEL COMMAND...: count a success of COMMAND as a pass, and show
# what the runner did when it is not one.
expect() {
	local label="$1"
	shift
	if "$@"; then
		pass=$((pass + 1))
	else
		echo "  $NAME: FAIL: $label" >&2
		sed 's/^/    stdout: /' "$work/out" >&2
		sed 's/^/    stderr: /' "$work/err" >&2
		echo "    status: $rc" >&2
		fail=$((fail + 1))
	fi
}

# Case 1: the taint word changed.  The runner stops, with a failing status
# and the new word on stderr.
run_runner 4
expect "changed word: the runner exits with status 1" [ "$rc" -eq 1 ]
expect "changed word: the runner does not go on" \
	[ "$(grep -c runner-went-on "$work/out")" -eq 0 ]
expect "changed word: the new word is on stderr" grep -q "Taint flag changed 4" "$work/err"

# Case 2: nothing changed.  The runner goes on and ends well.
run_runner 0
expect "unchanged word: the runner goes on" grep -q runner-went-on "$work/out"
expect "unchanged word: exit status 0" [ "$rc" -eq 0 ]
expect "unchanged word: nothing on stderr" [ ! -s "$work/err" ]

total=$((pass + fail))

if [ "$fail" -gt 0 ]; then
	echo "FAIL: $NAME ($fail/$total assertions failed)"
	exit 1
fi

echo "PASS: $NAME ($pass/$total assertions)"
exit 0
