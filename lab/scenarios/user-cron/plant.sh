#!/usr/bin/env bash
# Attack: a job in one user's own crontab, which lives in a different folder
# on each distro family. Expect: S1.
set -euo pipefail
id deploy >/dev/null 2>&1 || useradd --create-home --shell /bin/bash deploy
{ crontab -u deploy -l 2>/dev/null || true; echo '*/7 * * * * /bin/true # driftkey lab user-cron test'; } | crontab -u deploy -
