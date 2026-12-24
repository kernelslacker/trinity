#!/bin/bash

DIR="/lib/modules/$(uname -r)"

for i in `find $DIR/kernel -type f -name "*.ko*" | grep -v test_nx | grep -v ring_buffer_benchmark`
do
        # A compressed module is foo.ko.xz, foo.ko.zst or foo.ko.gz.
        MOD=`basename $i`
        MOD=${MOD%%.ko*}
        echo Loading $MOD
        /sbin/modprobe $MOD
done
