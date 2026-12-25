#!/usr/bin/env bash
# Undo the locked-files scenario. Safe to run twice.
set -uo pipefail
for f in /var/tmp/driftkey-locked.sh /etc/cron.d/driftkey-locked; do
  if [ -e "$f" ]; then chattr -i "$f"; rm -f "$f"; fi
done
if [ -e /var/tmp/driftkey-locked.dir ]; then rmdir /etc/cron.d; rm -f /var/tmp/driftkey-locked.dir; fi
exit 0
