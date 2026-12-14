#!/usr/bin/env bash
# Attack: a preload entry, the way user-space rootkits load into every
# program. The entry is the C library itself, which every program loads
# anyway, so nothing changes. Refuses to touch a preload list that is
# already in use. Expect: S5.
set -euo pipefail
if [ -s /etc/ld.so.preload ] && [ ! -f /root/.driftkey-preload ]; then
  echo "refusing: /etc/ld.so.preload is already in use" >&2
  exit 1
fi
libc=$(ldd /bin/true | awk '/libc[.]/ && !p {p = $3} END {print p}')
[ -f "$libc" ] || { echo "libc not found" >&2; exit 1; }
echo "$libc" > /etc/ld.so.preload
echo "$libc" > /root/.driftkey-preload
