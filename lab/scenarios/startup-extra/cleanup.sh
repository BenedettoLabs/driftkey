#!/usr/bin/env bash
# Remove the planted files. Safe to run twice.
rm -f /etc/modprobe.d/driftkey-test.conf
if grep -q driftkey-lab-test /root/.bash_aliases 2>/dev/null; then rm -f /root/.bash_aliases; fi
exit 0
