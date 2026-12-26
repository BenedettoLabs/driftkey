#!/usr/bin/env bash
# Remove the planted plugin. Safe to run twice.
set -uo pipefail
rm -f /opt/cni/bin/driftkey-lab /var/lib/rancher/k3s/data/cni/driftkey-lab
exit 0
