#!/usr/bin/env bash
# Remove the planted generator. Safe to run twice.
set -uo pipefail

d=/etc/systemd/system-generators
rm -f "$d/driftkey-test"
rmdir "$d" 2>/dev/null || true
exit 0
