#!/usr/bin/env bash
# Remove the dropped tool. Safe to run twice.
set -uo pipefail

rm -f /usr/sbin/systemd-netlogd
exit 0
