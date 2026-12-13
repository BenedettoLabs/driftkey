#!/usr/bin/env bash
# Stop the planted web shell and everything it started. Safe to run twice.
set -uo pipefail

kill_tree() {
  local c
  for c in $(pgrep -P "$1" 2>/dev/null); do kill_tree "$c"; done
  kill -9 "$1" 2>/dev/null || true
}

# The planted python is recognizable by the code on its command line.
for d in /proc/[0-9]*; do
  pid="${d#/proc/}"
  cmd="$(tr '\0' ' ' 2>/dev/null < "$d/cmdline" || true)"
  case "$cmd" in
    *"PR_SET_NAME"*"subprocess.Popen"*) [ "$pid" = "$$" ] || kill_tree "$pid" ;;
  esac
done
exit 0
