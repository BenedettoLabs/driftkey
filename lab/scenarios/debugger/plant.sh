#!/usr/bin/env bash
# Attack: a program attaches to a running process the way a debugger does
# (ptrace), which is how code is injected into a process or passwords are
# read out of it. A small Python program attaches to a sleeping "sshd"-named
# process and holds on.
# Runs as root inside the VM. Expect: P6.
set -euo pipefail
cd /

victim='
import ctypes, time
ctypes.CDLL(None).prctl(15, b"sshd", 0, 0, 0)  # PR_SET_NAME
time.sleep(3600)
'
setsid nohup python3 -c "$victim" </dev/null >/dev/null 2>&1 &
vpid=$!
sleep 1
echo "$vpid" > /tmp/.driftkey-victim

hold='
import ctypes, sys, time
libc = ctypes.CDLL(None, use_errno=True)
if libc.ptrace(16, int(sys.argv[1]), 0, 0) != 0:  # PTRACE_ATTACH
    sys.exit(1)
time.sleep(3600)
'
setsid nohup python3 -c "$hold" "$vpid" </dev/null >/dev/null 2>&1 &
sleep 1
