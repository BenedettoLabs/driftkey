#!/usr/bin/env bash
# Unload the module the scenario loaded. Safe to run twice.
set -uo pipefail
if [ -f /root/.driftkey-module ]; then
  m=$(cat /root/.driftkey-module)
  case $m in dummy|veth|vxlan|bonding|ifb|nlmon) modprobe -r "$m" 2>/dev/null || true;; esac
  rm -f /root/.driftkey-module
fi
exit 0
