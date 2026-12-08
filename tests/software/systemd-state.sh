# Trusted developer fixture, explicit boot job only. Show only process names,
# elapsed time, syscall numbers and blocked queues, never guest memory.
for tick in 1 2 3 4 5; do
  sleep 7; echo "CHRIX-SYSTEMD-SAMPLE $tick"
  ps -eo pid,ppid,state,comm,wchan:24 | head -45
  for p in /proc/1 /proc/[0-9]*; do test -r "$p/syscall" || continue; read -r n rest <"$p/syscall" || :; read -r c <"$p/comm" || :; printf '%s:%s:%s ' "${p##*/}" "$c" "$n";done;echo
done
