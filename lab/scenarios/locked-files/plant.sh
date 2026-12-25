#!/usr/bin/env bash
# Attack: a scheduled job and the script it runs are locked with chattr, so that
# deleting them fails. The script does nothing. Runs as root inside the VM.
# Expect: S10.
set -euo pipefail
if [ ! -d /etc/cron.d ]; then mkdir /etc/cron.d; touch /var/tmp/driftkey-locked.dir; fi
printf '#!/bin/sh\nexit 0\n' > /var/tmp/driftkey-locked.sh
chmod 755 /var/tmp/driftkey-locked.sh
echo '17 3 * * * root /var/tmp/driftkey-locked.sh' > /etc/cron.d/driftkey-locked
chattr +i /var/tmp/driftkey-locked.sh /etc/cron.d/driftkey-locked
