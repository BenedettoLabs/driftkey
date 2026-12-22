#!/usr/bin/env bash
# Undo the no-logging scenario. Safe to run twice.
set -uo pipefail
if [ -L /root/.bash_history ]; then rm -f /root/.bash_history; fi
if [ -f /root/.bash_history.driftkey-lab ]; then mv /root/.bash_history.driftkey-lab /root/.bash_history; fi
exit 0
