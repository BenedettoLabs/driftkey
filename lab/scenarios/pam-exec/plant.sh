#!/usr/bin/env bash
# Attack: a PAM rule that runs a program from /tmp at every login. It is in a
# file of its own that no service uses, and the program does not exist, so
# logins are not touched. Expect: S7.
set -euo pipefail
mkdir -p /etc/pam.d
cat > /etc/pam.d/driftkey-test <<'PAM'
# driftkey lab PAM test
session optional pam_exec.so /tmp/driftkey-test-pam
PAM
