#!/usr/bin/env bash
# Stop the planted program and remove it. Safe to run twice.
set -uo pipefail
pkill -f '^(python3 |perl )?/var/tmp/driftkey-lab-sniff/'
rm -rf /var/tmp/driftkey-lab-sniff
exit 0
