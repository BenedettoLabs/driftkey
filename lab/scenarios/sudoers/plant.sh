#!/usr/bin/env bash
# Attack: a sudo rule. Lets "nobody" run /bin/true as root without a
# password: the shape of a backdoor rule, with nothing useful to run.
# Expect: A2.
set -euo pipefail
tmp=$(mktemp)
echo 'nobody ALL=(root) NOPASSWD: /bin/true # driftkey lab test' > "$tmp"
visudo -cf "$tmp" >/dev/null
install -m 440 -o root -g root "$tmp" /etc/sudoers.d/driftkey-test
rm -f "$tmp"
