#!/usr/bin/env bash
# Stop the planted victim and the program attached to it. Safe to run twice.
set -uo pipefail

if [ -f /tmp/.driftkey-victim ]; then
  victim="$(cat /tmp/.driftkey-victim)"
  # The attached program reports its target on its command line.
  for d in /proc/[0-9]*; do
    cmd="$(tr '\0' ' ' 2>/dev/null < "$d/cmdline" || true)"
    case "$cmd" in
      *"PTRACE_ATTACH"*" $victim ") kill -9 "${d#/proc/}" 2>/dev/null || true ;;
    esac
  done
  kill -9 "$victim" 2>/dev/null || true
fi
rm -f /tmp/.driftkey-victim
exit 0
