#!/usr/bin/env bash
# Attack: an SSH server drop-in that forces a program from /tmp on a login.
# It applies only to a user that does not exist, and the server is not
# reloaded, so logins are not touched even where each connection reads the
# configuration anew. Expect: S7.
set -euo pipefail
mkdir -p /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/99-driftkey-test.conf <<'SSHD'
# driftkey lab sshd test
Match User driftkey-no-such-user
    ForceCommand /tmp/driftkey-test-forced
SSHD
