#!/bin/bash

# Remove the invoker's shared memory segments, message queues and
# semaphore sets by id, not by key: an IPC_PRIVATE object has key
# 0x00000000, so only its id names it.  The owner is the numeric uid
# column of /proc/sysvipc, matched against id -u: ipcs prints the owner's
# login in ten columns and cuts a longer one short, so a login of more than
# ten characters matched nothing.  The id is the second column of all three
# tables; the uid is the eighth of shm and msg and the fifth of sem.
dir=${SYSVIPC_DIR:-/proc/sysvipc}
uid=$(id -u)
for spec in m:shm:8 q:msg:8 s:sem:5; do
	IFS=: read -r kind table col <<< "$spec"
	for id in $(awk -v uid="$uid" -v col="$col" \
		    '$col == uid { print $2 }' "$dir/$table"); do
		ipcrm -"$kind" "$id"
	done
done
