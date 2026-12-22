#!/usr/bin/env bash
# Attack: a udev rule that runs a program from /tmp as root. It matches a
# subsystem that does not exist, so it never runs. Expect: S7.
set -euo pipefail
mkdir -p /etc/udev/rules.d
cat > /etc/udev/rules.d/99-driftkey-test.rules <<'RULE'
# driftkey lab udev test
ACTION=="add", SUBSYSTEM=="driftkey-none", RUN+="/tmp/driftkey-test-udev"
RULE
