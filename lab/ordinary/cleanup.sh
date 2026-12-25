#!/usr/bin/env bash
# Undo the ordinary changes. Safe to run twice.
set -uo pipefail
if [ -d /run/systemd/system ]; then
  systemctl disable --now reports-web.service >/dev/null 2>&1
  rm -f /etc/systemd/system/reports-web.service; systemctl daemon-reload
fi
rm -f /etc/sudoers.d/reports /etc/cron.d/nightly-backup /usr/local/sbin/nightly-backup /var/backups/etc.tar.gz
rm -rf /srv/reports
if id reports >/dev/null 2>&1; then userdel -r reports >/dev/null 2>&1; fi
exit 0
