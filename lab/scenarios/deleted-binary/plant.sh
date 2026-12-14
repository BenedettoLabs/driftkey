#!/usr/bin/env bash
# Attack: a binary runs from a hidden file in /tmp, then the file is deleted.
# Runs as root inside the VM. Expect: P1 (deleted exe), P2 (runs from /tmp).
set -euo pipefail
cd /

# Copy bash, not sleep: Ubuntu 26.04's sleep is a multi-call coreutils
# binary that picks its applet from the real file name and would exit.
cp "$(command -v bash)" /tmp/.cache-update
chmod 755 /tmp/.cache-update

# "; :" stops bash from exec-ing sleep, so the deleted bash copy keeps running.
setsid nohup /tmp/.cache-update -c 'sleep 3600; :' </dev/null >/dev/null 2>&1 &
sleep 1
rm -f /tmp/.cache-update
