#!/usr/bin/env bash
# Stop the planted program. Safe to run twice.
set -uo pipefail

for d in /proc/[0-9]*; do
  if tr '\0' '\n' 2>/dev/null < "$d/environ" | grep -q '^LD_PRELOAD=/tmp/.driftkey-hook.so$'; then
    kill -9 "${d#/proc/}" 2>/dev/null || true
  fi
done
rm -f /tmp/.driftkey-hook.so
exit 0
