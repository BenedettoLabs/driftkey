#!/usr/bin/env bash
# Stop the planted scripts and remove them. Safe to run twice.
set -uo pipefail

for d in /proc/[0-9]*; do
  pid="${d#/proc/}"
  cmd="$(tr '\0' ' ' 2>/dev/null < "$d/cmdline" || true)"
  case "$cmd" in
    "bash /dev/shm/driftkey-test-script.sh "|"bash ./job.sh driftkey-test-job ")
      kids="$(pgrep -P "$pid" 2>/dev/null)"
      kill -9 "$pid" $kids 2>/dev/null || true ;;
  esac
done
rm -f /dev/shm/driftkey-test-script.sh
rm -rf /usr/local/share/.driftkey-test
exit 0
