#!/usr/bin/env bash
# Attack: startup places that are easy to forget. A kernel module setting that
# runs a program from /tmp (for a module that does not exist, so it never
# runs), and a line in root's .bash_aliases that does nothing (":") and only
# mentions a /dev/tcp reverse shell. Expect: S7 and S4.
set -euo pipefail

mkdir -p /etc/modprobe.d
cat > /etc/modprobe.d/driftkey-test.conf <<'CONF'
# driftkey lab modprobe test
install driftkey_none /tmp/driftkey-test-none
CONF

f=/root/.bash_aliases
if [ -e "$f" ] && ! grep -q driftkey-lab-test "$f"; then
  echo "$f exists and is not ours, leaving it alone" >&2
  exit 1
fi
echo ': driftkey-lab-test bash -i /dev/tcp/127.0.0.1/9' > "$f"
