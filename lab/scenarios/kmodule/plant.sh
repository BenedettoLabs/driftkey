#!/usr/bin/env bash
# Attack: a newly loaded kernel module, the way kernel rootkits arrive. It
# loads a harmless in-tree network driver that is not loaded yet and
# records which one, so cleanup unloads only that. Expect: S6.
set -euo pipefail
for m in dummy veth vxlan bonding ifb nlmon; do
  if ! grep -q "^$m " /proc/modules && modprobe "$m" 2>/dev/null; then
    echo "$m" > /root/.driftkey-module
    exit 0
  fi
done
echo "no spare module could be loaded" >&2
exit 1
