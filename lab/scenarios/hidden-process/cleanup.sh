#!/usr/bin/env bash
# Unmount the planted folder and stop the planted sleep. Safe to run twice.
set -uo pipefail

# Field 4 is what is mounted, field 5 is where.
while read -r _ _ _ root point _; do
  case "$root" in */.driftkey-empty) ;; *) continue ;; esac
  case "$point" in /proc/[0-9]*) umount "$point" || true ;; esac
done < /proc/self/mountinfo

for d in /proc/[0-9]*; do
  if tr '\0' '\n' 2>/dev/null < "$d/environ" | grep -qx 'DRIFTKEY_LAB_HIDDEN=1'; then
    [ "$(cat "$d/comm" 2>/dev/null)" = sleep ] && kill -9 "${d#/proc/}" 2>/dev/null
  fi
done
rmdir /tmp/.driftkey-empty 2>/dev/null
exit 0
