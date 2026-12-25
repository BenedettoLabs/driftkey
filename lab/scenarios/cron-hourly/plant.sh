#!/usr/bin/env bash
# Attack: a script dropped into /etc/cron.hourly. It only exits. Expect: S1.
set -euo pipefail
mkdir -p /etc/cron.hourly
printf '#!/bin/sh\n# driftkey lab cron.hourly test\nexit 0\n' > /etc/cron.hourly/driftkey-test
chmod 755 /etc/cron.hourly/driftkey-test
