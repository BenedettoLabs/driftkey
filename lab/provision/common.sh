#!/bin/sh
# Baseline setup shared by every lab VM: a small, realistic "known-good" server.
# POSIX sh, because not every distro ships bash.
set -eu

if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq cron rsyslog net-tools netcat-openbsd python3 sudo procps >/dev/null
  systemctl enable --now cron rsyslog
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y -q cronie nmap-ncat python3 sudo procps-ng util-linux kmod >/dev/null
  systemctl enable --now crond
elif command -v zypper >/dev/null 2>&1; then
  zypper --non-interactive --quiet install cron netcat-openbsd python3 sudo procps util-linux kmod >/dev/null
  systemctl enable --now cron
elif command -v apk >/dev/null 2>&1; then
  # No iproute2 on purpose: a stock Alpine has only BusyBox netstat.
  apk add --quiet bash netcat-openbsd python3 sudo shadow procps-ng runuser
else
  echo "unsupported package manager" >&2
  exit 1
fi

# A normal service account, a web server account for the web shell scenario,
# and a normal scheduled job, so baselines are not empty.
id deploy >/dev/null 2>&1 || useradd --create-home --shell /bin/bash deploy
if ! id www-data >/dev/null 2>&1; then
  # Some distros ship the group without the user.
  if grep -q '^www-data:' /etc/group; then
    useradd --system -g www-data www-data
  else
    useradd --system www-data
  fi
fi
if [ -d /etc/cron.d ]; then
  echo '15 3 * * * root /usr/sbin/logrotate /etc/logrotate.conf' > /etc/cron.d/logrotate-extra
fi
