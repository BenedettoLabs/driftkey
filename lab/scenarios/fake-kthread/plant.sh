#!/usr/bin/env bash
# Attack: a normal program renames itself "[kworker/0:2-events]" so it looks
# like a kernel thread in ps. Runs as root inside the VM. Expect: P4.
set -euo pipefail
cd /

# bash is used instead of sleep: Ubuntu's multi-call coreutils picks the applet
# from argv[0], which would break once argv[0] is changed.
setsid nohup bash -c 'exec -a "[kworker/0:2-events]" "$(command -v bash)" -c "sleep 3600; :"' </dev/null >/dev/null 2>&1 &
sleep 1
