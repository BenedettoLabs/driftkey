#!/usr/bin/env bash
# Baseline setup shared by every lab VM: a small, realistic "known-good" server.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq cron rsyslog net-tools netcat-openbsd python3 >/dev/null
systemctl enable --now cron rsyslog

# A normal service account and a normal scheduled job, so baselines are not empty.
id deploy >/dev/null 2>&1 || useradd --create-home --shell /bin/bash deploy
cat > /etc/cron.d/logrotate-extra <<'CRON'
15 3 * * * root /usr/sbin/logrotate /etc/logrotate.conf
CRON
