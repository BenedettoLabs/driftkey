#!/usr/bin/env bash
# Weakness an attacker leaves or uses: the cluster's credentials can be read by
# every account. Runs as root inside the VM. Expect: K5.
set -euo pipefail
for f in /etc/rancher/k3s/k3s.yaml /etc/kubernetes/admin.conf; do
  [ -f "$f" ] || continue
  [ -e /root/.driftkey-lab-mode ] || stat -c '%a %n' "$f" > /root/.driftkey-lab-mode
  chmod 644 "$f"
  break
done
