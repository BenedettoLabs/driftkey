#!/usr/bin/env bash
# Stop the planted process and its sleep child. Safe to run twice.
set -uo pipefail

kill_tree() {
  local c
  for c in $(pgrep -P "$1" 2>/dev/null); do kill_tree "$c"; done
  kill -9 "$1" 2>/dev/null || true
}

for d in /proc/[0-9]*; do
  pid="${d#/proc/}"
  cmd="$(tr '\0' ' ' 2>/dev/null < "$d/cmdline" || true)"
  case "$cmd" in
    "[kworker/0:2-events] "*) kill_tree "$pid" ;;
  esac
done
exit 0
