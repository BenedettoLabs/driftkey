#!/usr/bin/env bash
# Attack: a web-server-looking process (as the web account) spawns a shell, like a
# web shell would. The python process renames itself to "nginx" with
# prctl(PR_SET_NAME) and runs `sh -c ...` as a child.
# Runs as root inside the VM. Expect: P3 (high: the command looks around the machine).
set -euo pipefail
cd /

# The trailing ": " keeps sh from exec'ing sleep directly, so a real
# "sh" process stays alive as the child.
py='
import ctypes, subprocess
ctypes.CDLL(None).prctl(15, b"nginx", 0, 0, 0)  # PR_SET_NAME
subprocess.Popen(["sh", "-c", "id; uname -a; sleep 3600; :"]).wait()  # a look around, as an attacker does
'
# Red Hat systems name the web account differently.
web=www-data
id "$web" >/dev/null 2>&1 || web=apache
id "$web" >/dev/null 2>&1 || web=nobody
setsid nohup runuser -u "$web" -- python3 -c "$py" </dev/null >/dev/null 2>&1 &
sleep 1
