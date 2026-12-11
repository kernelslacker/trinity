#!/bin/bash

# Remove shared memory segments, message queues and semaphore sets by id,
# not by key: an IPC_PRIVATE object has key 0x00000000, so only its id
# names it.  ipcs prints the id in the second column of all three tables.
me=$(whoami)
for kind in m q s; do
	for id in $(ipcs -"$kind" | grep -w "$me" | awk '{ print $2 }'); do
		ipcrm -"$kind" "$id"
	done
done
