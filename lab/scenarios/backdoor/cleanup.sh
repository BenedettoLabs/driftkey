#!/usr/bin/env bash
# Remove everything the backdoor scenario added. Safe to run twice.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

kill_tree() {
  local c
  for c in $(pgrep -P "$1" 2>/dev/null); do kill_tree "$c"; done
  kill -9 "$1" 2>/dev/null || true
}
pids="$(ss -H -tanp '( sport = :4444 or dport = :4444 )' 2>/dev/null | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u)"
for pid in $pids; do kill_tree "$pid"; done
for d in /proc/[0-9]*; do
  pid="${d#/proc/}"
  cmd="$(tr '\0' ' ' 2>/dev/null < "$d/cmdline" || true)"
  case "$cmd" in
    *"PR_SET_NAME"*"subprocess.Popen"*|"nc -lk 127.0.0.1 4444 "|*"/dev/tcp/127.0.0.1/4444"*) [ "$pid" = "$$" ] || kill_tree "$pid" ;;
  esac
done
rm -f /tmp/.sys-nc /run/backdoor-light

rm -f /etc/cron.d/apt-news /etc/systemd/system/systemd-netd-helper.service
systemctl daemon-reload 2>/dev/null || true
if [ -f /home/deploy/.ssh/authorized_keys ]; then
  grep -v 'ci@build-04' /home/deploy/.ssh/authorized_keys > /tmp/.dk-keys.$$ || true
  cat /tmp/.dk-keys.$$ > /home/deploy/.ssh/authorized_keys
  rm -f /tmp/.dk-keys.$$
  [ -s /home/deploy/.ssh/authorized_keys ] || rm -f /home/deploy/.ssh/authorized_keys
fi
userdel --remove svc-backup 2>/dev/null || true
exit 0
