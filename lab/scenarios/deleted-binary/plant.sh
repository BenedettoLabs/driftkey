#!/usr/bin/env bash
# Attack: a binary runs from a hidden file in /tmp, then the file is deleted.
# Runs as root inside the VM. Expect: P1 (deleted exe), P2 (runs from /tmp).
set -euo pipefail
cd /

# Copy the real file behind `sleep` (Ubuntu 26.04 may use a multi-call
# coreutils binary), and start it as "sleep" so a multi-call binary still
# picks the right applet.
src="$(readlink -f "$(command -v sleep)")"
cp "$src" /tmp/.cache-update
chmod 755 /tmp/.cache-update

setsid nohup bash -c 'exec -a sleep /tmp/.cache-update 3600' </dev/null >/dev/null 2>&1 &
sleep 1
rm -f /tmp/.cache-update
