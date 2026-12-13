#!/usr/bin/env bash
# Attack: a login hook. A file in /etc/profile.d runs for every login shell.
# The planted line is a no-op (":") that only mentions a /dev/tcp reverse
# shell, so it matches the pattern without connecting anywhere. Expect: S4.
set -euo pipefail
cat > /etc/profile.d/driftkey-test.sh <<'SH'
# driftkey lab login-hook test (harmless: ":" does nothing)
: driftkey-lab-test bash -i /dev/tcp/127.0.0.1/9
SH
chmod 644 /etc/profile.d/driftkey-test.sh
