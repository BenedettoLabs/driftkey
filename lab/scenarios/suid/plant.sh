#!/usr/bin/env bash
# Attack: a set-user-id program hidden in /tmp. It is a copy of /bin/true,
# so running it does nothing, but a copy of a shell here would give root
# to anyone. Expect: A3.
set -euo pipefail
install -m 4755 -o root -g root /bin/true /tmp/.driftkey-suid-test
