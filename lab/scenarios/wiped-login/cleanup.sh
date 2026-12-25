#!/usr/bin/env bash
# Undo the wiped-login scenario. Safe to run twice.
set -uo pipefail
w=/var/log/wtmp
if [ -e "$w.driftkey-lab" ]; then cat "$w.driftkey-lab" > "$w"; mv "$w.driftkey-lab" /tmp/driftkey-lab-wtmp; fi
exit 0
