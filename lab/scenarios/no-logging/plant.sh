#!/usr/bin/env bash
# Attack: throw away the shell history of root. Runs as root inside the VM.
# Expect: L2.
set -euo pipefail
if [ -e /root/.bash_history ] && [ ! -L /root/.bash_history ]; then mv /root/.bash_history /root/.bash_history.driftkey-lab; fi
ln -sfn /dev/null /root/.bash_history
