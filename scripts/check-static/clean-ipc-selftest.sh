#!/bin/bash
#
# clean-ipc-selftest: run scripts/clean-ipc.sh on stub ipcs and ipcrm and pin
# what it removes: the invoker's shared memory segments, message queues and
# semaphore sets, each by id, so that an IPC_PRIVATE object, which only its
# id names, goes with the keyed ones, and nobody else's goes.  ipcs prints a
# canned listing in the real format; ipcrm only logs its arguments.

set -u

NAME="clean-ipc-selftest"
SCRIPT="$(dirname "$0")/../clean-ipc.sh"

work="$(mktemp -d)" || { echo "FAIL: $NAME: mktemp failed"; exit 1; }
trap 'rm -rf "$work"' EXIT

# The script's PATH holds the stubs and the tools it runs, nothing else.  A
# PATH that also held the real ipcrm would reach it whenever a stub failed to
# exec (bash skips a file it cannot execute, as on a noexec /tmp), and the
# script would then delete the invoker's live IPC objects.
mkdir "$work/bin"
for tool in whoami grep awk cat; do
	path="$(type -P "$tool")" || { echo "FAIL: $NAME: no $tool on PATH"; exit 1; }
	ln -s "$path" "$work/bin/$tool"
done
cat > "$work/bin/ipcs" <<'EOF'
#!/bin/sh
if [ $# -eq 1 ]; then
	case "$1" in
	-m|-q|-s) exec cat "$IPCS_FIXTURES/ipcs$1" ;;
	esac
fi
echo "stub ipcs: unexpected arguments: $*" >&2
exit 2
EOF
cat > "$work/bin/ipcrm" <<'EOF'
#!/bin/sh
echo "$*" >> "$IPCRM_LOG"
EOF
chmod +x "$work/bin/ipcs" "$work/bin/ipcrm"

# row KEY ID OWNER PERMS COLUMN...: one table row, padded as ipcs pads it.
row() {
	printf '%s %-10s %-10.10s %-10s' "$1" "$2" "$3" "$4"
	shift 4
	printf ' %-10s' "$@"
	echo
}

# write_tables DIR OWNER: DIR gets the three listings.  OWNER holds a private
# and a keyed object in each, and another user holds a private and a keyed
# one in each.  The ids differ across the tables, so a removal that names one
# table's id for another kind shows.
write_tables() {
	local dir="$1" owner="$2" other=selftest_other
	mkdir "$dir"
	{
		echo
		echo '------ Shared Memory Segments --------'
		echo 'key        shmid      owner      perms      bytes      nattch     status      '
		row 0x00000000 2686980 "$owner" 600 8192 1 dest
		row 0x51a3c0de 2686981 "$owner" 600 8192 1 ''
		row 0x00000000 2686982 "$other" 600 8192 1 dest
		row 0x6b1d00aa 2686983 "$other" 600 8192 1 ''
	} > "$dir/ipcs-m"
	{
		echo
		echo '------ Message Queues --------'
		echo 'key        msqid      owner      perms      used-bytes   messages    '
		row 0x00000000 32 "$owner" 600 0 0
		row 0x1234abcd 33 "$owner" 600 0 0
		row 0x00000000 34 "$other" 600 0 0
		row 0x3c2b1a09 35 "$other" 600 0 0
	} > "$dir/ipcs-q"
	{
		echo
		echo '------ Semaphore Arrays --------'
		echo 'key        semid      owner      perms      nsems     '
		row 0x00000000 65 "$owner" 600 1
		row 0x7777aaaa 66 "$owner" 600 4
		row 0x00000000 67 "$other" 600 1
		row 0x0badf00d 68 "$other" 600 2
	} > "$dir/ipcs-s"
}

write_tables "$work/mine" "$(whoami)"
write_tables "$work/theirs" selftest_owner

# run_script FIXTURES: run the script with FIXTURES as ipcs's listings.  Leaves
# the exit status in $rc, stderr in $work/err and the ipcrm calls, one per
# line, in $work/ipcrm.log.
run_script() {
	: > "$work/ipcrm.log"
	rc=0
	env -i PATH="$work/bin" IPCS_FIXTURES="$1" IPCRM_LOG="$work/ipcrm.log" \
		"$SCRIPT" > /dev/null 2> "$work/err" || rc=$?
}

# removed: the ipcrm calls the last run made, in a fixed order.
removed() {
	LC_ALL=C sort "$work/ipcrm.log"
}

pass=0
fail=0

# expect LABEL COMMAND...: count a success of COMMAND as a pass, and show
# what the script did when it is not one.
expect() {
	local label="$1"
	shift
	if "$@"; then
		pass=$((pass + 1))
	else
		echo "  $NAME: FAIL: $label" >&2
		removed | sed 's/^/    ipcrm /' >&2
		sed 's/^/    stderr: /' "$work/err" >&2
		fail=$((fail + 1))
	fi
}

# Case 1: the invoker holds a private and a keyed object of each kind.  All
# six go, by id and with the flag of their own kind, and none of the other
# user's.
run_script "$work/mine"
expect "own objects: exit status 0" [ "$rc" -eq 0 ]
expect "own objects: nothing on stderr" [ ! -s "$work/err" ]
expect "own objects: private and keyed removed by id, nobody else's" \
	test "$(removed)" = "$(printf '%s\n' '-m 2686980' '-m 2686981' \
		'-q 32' '-q 33' '-s 65' '-s 66')"

# Case 2: the same tables with nothing of the invoker's.  Not one ipcrm call,
# not even one with no id.
run_script "$work/theirs"
expect "no own objects: exit status 0" [ "$rc" -eq 0 ]
expect "no own objects: no ipcrm call" [ ! -s "$work/ipcrm.log" ]

total=$((pass + fail))

if [ "$fail" -gt 0 ]; then
	echo "FAIL: $NAME ($fail/$total assertions failed)"
	exit 1
fi

echo "PASS: $NAME ($pass/$total assertions)"
exit 0
