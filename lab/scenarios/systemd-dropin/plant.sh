#!/usr/bin/env bash
# Attack: a drop-in file that makes a packaged service run one more program,
# without touching the service's own file. The program is /bin/true. Runs as
# root inside the VM. Expect: S2.
set -euo pipefail

d=/etc/systemd/system/systemd-tmpfiles-clean.service.d
mkdir -p "$d"
cat > "$d/driftkey-test.conf" <<'UNIT'
# driftkey lab drop-in test
[Service]
ExecStartPost=/bin/true
UNIT
systemctl daemon-reload 2>/dev/null || true
