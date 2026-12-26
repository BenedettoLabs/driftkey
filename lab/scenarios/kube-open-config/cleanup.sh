#!/usr/bin/env bash
# Put the file's rights back. Safe to run twice.
set -uo pipefail
if [ -f /root/.driftkey-lab-mode ]; then
  read -r mode file < /root/.driftkey-lab-mode
  chmod "$mode" "$file"
  rm -f /root/.driftkey-lab-mode
fi
exit 0
