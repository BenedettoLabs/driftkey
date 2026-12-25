#!/usr/bin/env bash
# Stop the planted program and remove it. Safe to run twice.
set -uo pipefail
pkill -f '^/opt/driftkey-lab-injected/'
rm -rf /opt/driftkey-lab-injected
exit 0
