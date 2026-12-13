#!/usr/bin/env bash
# Stop the planted process and remove its file. Safe to run twice.
set -uo pipefail

for d in /proc/[0-9]*; do
  exe="$(readlink "$d/exe" 2>/dev/null || true)"
  case "$exe" in
    /tmp/.cache-update|"/tmp/.cache-update (deleted)") kill -9 "${d#/proc/}" 2>/dev/null || true ;;
  esac
done
rm -f /tmp/.cache-update
exit 0
