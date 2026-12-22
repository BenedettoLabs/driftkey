#!/usr/bin/env bash
# Stop the planted listener and shell. Safe to run twice.
set -uo pipefail

kill_tree() {
  local c
  for c in $(pgrep -P "$1" 2>/dev/null); do kill_tree "$c"; done
  kill -9 "$1" 2>/dev/null || true
}

# Whatever holds a TCP socket on port 4445 (the listener, the accepted
# connection and the shell dialing it) goes, along with its children.
pids="$(ss -H -tanp '( sport = :4445 or dport = :4445 )' 2>/dev/null | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u)"
for pid in $pids; do kill_tree "$pid"; done

# And anything still recognizable by its command line.
for d in /proc/[0-9]*; do
  pid="${d#/proc/}"
  cmd="$(tr '\0' ' ' 2>/dev/null < "$d/cmdline" || true)"
  case "$cmd" in
    "nc -lk 127.0.0.1 4445 "|*"/dev/tcp/127.0.0.1/4445"*) [ "$pid" = "$$" ] || kill_tree "$pid" ;;
  esac
done
rm -f /tmp/.driftkey-nc2
exit 0
