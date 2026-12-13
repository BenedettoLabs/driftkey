#!/usr/bin/env bash
# Remove the planted preload entry, only if it is still the one we wrote.
# Safe to run twice.
set -uo pipefail
if [ -f /root/.driftkey-preload ]; then
  if cmp -s /etc/ld.so.preload /root/.driftkey-preload; then
    rm -f /etc/ld.so.preload
  fi
  rm -f /root/.driftkey-preload
fi
exit 0
