#!/bin/busybox sh
set -eu
B=/bin/busybox
$B mount -t devtmpfs devtmpfs /dev
exec </dev/hvc0 >/dev/hvc0 2>&1
[ "$($B wc -c </bin/busybox)" -eq 1116408 ]
printf 'PAIR-READY\n'
i=0; while [ "$i" -lt 100 ]; do :; i=$((i+1)); done
printf 'PERF-builtins\n'
i=0; while [ "$i" -lt 100 ]; do (exit 23) && exit 30; [ "$?" = 23 ] || exit 31; i=$((i+1)); done
printf 'PERF-subshells\n'
i=0; while [ "$i" -lt 100 ]; do /bin/busybox true || exit 34; i=$((i+1)); done
executed=$i
printf 'PERF-execs\n'
# Same bytes as the hash fixture, without the digest arithmetic (initramfs, not disk I/O).
i=0; while [ "$i" -lt 4 ]; do $B cat /bin/busybox >/dev/null; i=$((i+1)); done
printf 'PERF-read\n'
printf 'PAIR-WORK=%s\n' "$executed"
exec $B poweroff -f
