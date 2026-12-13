#!/usr/bin/env bash
# Stop the planted process and remove its file. Safe to run twice.
set -uo pipefail

kill_tree() {
  local pid="$1" child
  for child in $(pgrep -P "$pid" 2>/dev/null); do kill_tree "$child"; done
  kill -9 "$pid" 2>/dev/null || true
}

for d in /proc/[0-9]*; do
  exe="$(readlink "$d/exe" 2>/dev/null || true)"
  case "$exe" in
    /tmp/.cache-update|"/tmp/.cache-update (deleted)") kill_tree "${d#/proc/}" ;;
  esac
done
rm -f /tmp/.cache-update
exit 0
