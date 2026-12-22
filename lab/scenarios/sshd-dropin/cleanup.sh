#!/usr/bin/env bash
# Remove the planted file. Safe to run twice.
rm -f /etc/ssh/sshd_config.d/99-driftkey-test.conf
exit 0
