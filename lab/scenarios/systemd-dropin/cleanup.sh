#!/usr/bin/env bash
# Remove the planted drop-in. Safe to run twice.
set -uo pipefail

d=/etc/systemd/system/systemd-tmpfiles-clean.service.d
rm -f "$d/driftkey-test.conf"
rmdir "$d" 2>/dev/null || true
systemctl daemon-reload 2>/dev/null || true
exit 0
