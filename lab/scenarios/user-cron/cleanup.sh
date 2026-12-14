#!/usr/bin/env bash
# Remove the planted crontab line, and the crontab if it is then empty.
# Safe to run twice.
set -uo pipefail
current=$(crontab -u deploy -l 2>/dev/null) || exit 0
case $current in *'driftkey lab user-cron test'*) ;; *) exit 0 ;; esac
rest=$(grep -v -e 'driftkey lab user-cron test' -e '^#' <<<"$current")
if [ -n "$rest" ]; then echo "$rest" | crontab -u deploy -; else crontab -u deploy -r; fi
exit 0
