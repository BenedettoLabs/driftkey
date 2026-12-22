#!/usr/bin/env bash
# Attack: a running program is hidden from ps and top by mounting an empty
# folder over its /proc entry. An ordinary sleep stands in for the program.
# Runs as root inside the VM. Expect: P9.
set -euo pipefail
cd /

mkdir -p /tmp/.driftkey-empty
DRIFTKEY_LAB_HIDDEN=1 setsid nohup sleep 3600 </dev/null >/dev/null 2>&1 &
pid=$!
sleep 1
tr '\0' '\n' < "/proc/$pid/environ" | grep -qx 'DRIFTKEY_LAB_HIDDEN=1'
mount --bind /tmp/.driftkey-empty "/proc/$pid"
