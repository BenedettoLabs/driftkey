#!/usr/bin/env bash
# Remove everything the persistence scenario added. Safe to run twice.
set -uo pipefail

rm -f /etc/cron.d/driftkey-test /etc/init.d/driftkey-test
[ -f /etc/crontabs/root ] && sed -i '/driftkey lab persistence test/d' /etc/crontabs/root
rm -f /etc/systemd/system/driftkey-test.service
systemctl daemon-reload 2>/dev/null || true

# Drop every line with the planted key, also one another test left under a
# different comment: a key that is already known is no change to report. Keep
# any other keys of the account.
if [ -f /home/deploy/.ssh/authorized_keys ]; then
  grep -v 'AAAAC3NzaC1lZDI1NTE5AAAAIIbRPqAIBFQryAhKTzxe1in0KLLwH5KzaWBMLdLC31AO' /home/deploy/.ssh/authorized_keys > /tmp/.dk-keys.$$ || true
  cat /tmp/.dk-keys.$$ > /home/deploy/.ssh/authorized_keys
  rm -f /tmp/.dk-keys.$$
  # An authorized_keys file that is now empty was ours: remove it.
  [ -s /home/deploy/.ssh/authorized_keys ] || rm -f /home/deploy/.ssh/authorized_keys
fi

userdel --remove svc-backup 2>/dev/null || true
exit 0
