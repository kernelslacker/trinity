#!/bin/bash
#
# clean-ipc-selftest: run scripts/clean-ipc.sh on a stub id and ipcrm and
# canned /proc/sysvipc tables and pin what it removes: the invoker's shared
# memory segments, message queues and semaphore sets, each by id, so that an
# IPC_PRIVATE object, which only its id names, goes with the keyed ones, and
# nobody else's goes.  The owner is a numeric uid there: ipcs prints the
# owner's login in ten columns and cuts a longer one short, so no login of
# more than ten characters matched.  A stub ipcs lists the invoker's objects
# under such a login, cut short as ipcs cuts it, and logs any call, so a
# script that goes back to ipcs, or to the login, fails.  ipcrm only logs
# its arguments.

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
for tool in awk cat; do
	path="$(type -P "$tool")" || { echo "FAIL: $NAME: no $tool on PATH"; exit 1; }
	ln -s "$path" "$work/bin/$tool"
done
# The invoker is uid 4242 and has a login of more than ten characters.
cat > "$work/bin/id" <<'EOF'
#!/bin/sh
[ "$*" = "-u" ] && { echo 4242; exit 0; }
echo "stub id: unexpected arguments: $*" >&2
exit 2
EOF
cat > "$work/bin/whoami" <<'EOF'
#!/bin/sh
echo selftest_user_with_a_long_login
EOF
cat > "$work/bin/ipcs" <<'EOF'
#!/bin/sh
echo "$*" >> "$IPCS_LOG"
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
chmod +x "$work/bin/id" "$work/bin/whoami" "$work/bin/ipcs" "$work/bin/ipcrm"

# row KEY ID OWNER PERMS COLUMN...: one ipcs table row, padded as ipcs pads
# it, the owner cut to ten characters.
row() {
	printf '%s %-10s %-10.10s %-10s' "$1" "$2" "$3" "$4"
	shift 4
	printf ' %-10s' "$@"
	echo
}

# The /proc/sysvipc rows, as the kernel prints them (ipc/shm.c, msg.c and
# sem.c): KEY ID UID, and the semaphore count for a set.  The owner is the
# uid, the eighth column of the shm and msg tables and the fifth of sem; the
# gid and the creator's uid and gid after it differ from it, so the wrong one
# of them is no match.
shm_row() {
	printf '%10d %10d  %4o %21d %5u %5u  %5u %5u %5u %5u %5u %10u %10u %10u %21d %21d\n' \
		"$1" "$2" 600 8192 100 100 1 "$3" $(($3 + 1)) $(($3 + 2)) $(($3 + 3)) \
		1700000000 0 1700000000 8192 0
}
msg_row() {
	printf '%10d %10d  %4o  %10u %10u %5u %5u %5u %5u %5u %5u %10u %10u %10u\n' \
		"$1" "$2" 600 0 0 100 100 "$3" $(($3 + 1)) $(($3 + 2)) $(($3 + 3)) \
		0 0 1700000000
}
sem_row() {
	printf '%10d %10d  %4o %10u %5u %5u %5u %5u %10u %10u\n' \
		"$1" "$2" 600 "$4" "$3" $(($3 + 1)) $(($3 + 2)) $(($3 + 3)) 0 1700000000
}

# write_tables DIR LOGIN UID: DIR gets the three ipcs listings and the three
# /proc/sysvipc tables.  The invoker, LOGIN and UID, holds a private and a
# keyed object in each, and another user holds a private and a keyed one in
# each.  The ids differ across the tables, so a removal that names one
# table's id for another kind shows.
write_tables() {
	local dir="$1" login="$2" uid="$3" other=selftest_other other_uid=4243
	mkdir -p "$dir/sysvipc"
	{
		echo
		echo '------ Shared Memory Segments --------'
		echo 'key        shmid      owner      perms      bytes      nattch     status      '
		row 0x00000000 2686980 "$login" 600 8192 1 dest
		row 0x51a3c0de 2686981 "$login" 600 8192 1 ''
		row 0x00000000 2686982 "$other" 600 8192 1 dest
		row 0x6b1d00aa 2686983 "$other" 600 8192 1 ''
	} > "$dir/ipcs-m"
	{
		echo
		echo '------ Message Queues --------'
		echo 'key        msqid      owner      perms      used-bytes   messages    '
		row 0x00000000 32 "$login" 600 0 0
		row 0x1234abcd 33 "$login" 600 0 0
		row 0x00000000 34 "$other" 600 0 0
		row 0x3c2b1a09 35 "$other" 600 0 0
	} > "$dir/ipcs-q"
	{
		echo
		echo '------ Semaphore Arrays --------'
		echo 'key        semid      owner      perms      nsems     '
		row 0x00000000 65 "$login" 600 1
		row 0x7777aaaa 66 "$login" 600 4
		row 0x00000000 67 "$other" 600 1
		row 0x0badf00d 68 "$other" 600 2
	} > "$dir/ipcs-s"
	{
		echo '       key      shmid perms                  size  cpid  lpid nattch   uid   gid  cuid  cgid      atime      dtime      ctime                   rss                  swap'
		shm_row 0 2686980 "$uid"
		shm_row 1369488606 2686981 "$uid"
		shm_row 0 2686982 "$other_uid"
		shm_row 1797783722 2686983 "$other_uid"
	} > "$dir/sysvipc/shm"
	{
		echo '       key      msqid perms      cbytes       qnum lspid lrpid   uid   gid  cuid  cgid      stime      rtime      ctime'
		msg_row 0 32 "$uid"
		msg_row 305441741 33 "$uid"
		msg_row 0 34 "$other_uid"
		msg_row 1009457673 35 "$other_uid"
	} > "$dir/sysvipc/msg"
	{
		echo '       key      semid perms      nsems   uid   gid  cuid  cgid      otime      ctime'
		sem_row 0 65 "$uid" 1
		sem_row 2004335274 66 "$uid" 4
		sem_row 0 67 "$other_uid" 1
		sem_row 195948557 68 "$other_uid" 2
	} > "$dir/sysvipc/sem"
}

write_tables "$work/mine" selftest_user_with_a_long_login 4242
write_tables "$work/theirs" selftest_owner 4244

# run_script FIXTURES: run the script with FIXTURES' sysvipc directory as
# /proc/sysvipc and its ipcs listings behind the stub ipcs.  Leaves the exit
# status in $rc, stderr in $work/err, the ipcrm calls, one per line, in
# $work/ipcrm.log and the ipcs calls in $work/ipcs.log.
run_script() {
	: > "$work/ipcrm.log"
	: > "$work/ipcs.log"
	rc=0
	env -i PATH="$work/bin" IPCS_FIXTURES="$1" IPCS_LOG="$work/ipcs.log" \
		IPCRM_LOG="$work/ipcrm.log" SYSVIPC_DIR="$1/sysvipc" \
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

# Case 1: the invoker, whose login is longer than ten characters, holds a
# private and a keyed object of each kind.  All six go, by id and with the
# flag of their own kind, and none of the other user's, and the script does
# not ask ipcs.
run_script "$work/mine"
expect "own objects: exit status 0" [ "$rc" -eq 0 ]
expect "own objects: nothing on stderr" [ ! -s "$work/err" ]
expect "own objects: ipcs is not consulted" [ ! -s "$work/ipcs.log" ]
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
