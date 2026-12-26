#!/usr/bin/env bash
# Show the kernel's own list again. Safe to run twice.
set -uo pipefail
while grep -q ' /proc/modules ' /proc/self/mountinfo; do umount /proc/modules || break; done
rm -f /run/driftkey-lab-modules
exit 0
