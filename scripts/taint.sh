#!/bin/bash

check_tainted()
{
    if [ "$(cat /proc/sys/kernel/tainted)" != "$TAINT" ]; then
      echo "ERROR: Taint flag changed $(cat /proc/sys/kernel/tainted)" >&2
      exit 1
    fi
}

TAINT=$(cat /proc/sys/kernel/tainted)
