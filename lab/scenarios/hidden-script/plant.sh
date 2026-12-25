#!/usr/bin/env bash
# Attack: scripts kept in places nobody looks, run by the system's own shell,
# so that the process list shows only /usr/bin/bash. One is in shared memory
# and one, started with a relative path, in a hidden folder. Both only sleep.
# Runs as root inside the VM. Expect: P2.
set -euo pipefail

d=/usr/local/share/.driftkey-test
mkdir -p "$d"
for f in /dev/shm/driftkey-test-script.sh "$d/job.sh"; do
  printf '# driftkey lab script test (harmless)\nwhile :; do sleep 5; done\n' > "$f"
done
cd /
setsid nohup bash /dev/shm/driftkey-test-script.sh </dev/null >/dev/null 2>&1 &
cd "$d"
setsid nohup bash ./job.sh driftkey-test-job </dev/null >/dev/null 2>&1 &
sleep 1
