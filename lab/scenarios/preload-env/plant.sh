#!/usr/bin/env bash
# Attack: a program is started with a library from a hidden file in /tmp
# forced in (LD_PRELOAD), and the file is deleted once the program has loaded
# it. A copy of an ordinary system library stands in for the malicious one.
# Runs as root inside the VM. Expect: P7 P8.
set -euo pipefail
cd /

lib="$(ls /usr/lib/*/libz.so.1 /usr/lib64/libz.so.1 /usr/lib/libz.so.1 2>/dev/null | head -n 1 || true)"
[ -n "$lib" ] || { echo "no libz found" >&2; exit 1; }
cp "$lib" /tmp/.driftkey-hook.so
LD_PRELOAD=/tmp/.driftkey-hook.so setsid nohup sleep 3600 </dev/null >/dev/null 2>&1 &
sleep 1
rm -f /tmp/.driftkey-hook.so
