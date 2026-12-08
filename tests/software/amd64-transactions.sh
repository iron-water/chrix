# Diagnose a stuck *guest* package transaction without exposing any host state.
set -eu
/bin/sh /opt/chrix-jobs/amd64-jq.sh & job=$!
(for ticks in 1 2 3 4 5 6;do sleep 18; echo "APK-PROGRESS $ticks"; for p in /proc/[0-9]*;do read -r name < "$p/comm" || continue;case "$name" in apk|sh|busybox|jq|bbsuid) printf '%s ' "$p";grep -E '^(Name|State|PPid):' "$p/status" | tr '\n' ' ' || :;printf ' syscall=';cat "$p/syscall" 2>/dev/null || :;echo;; esac;done;done) & watcher=$!
rc=0;wait "$job" || rc=$?;kill "$watcher" 2>/dev/null || :;wait "$watcher" 2>/dev/null || :;exit "$rc"
