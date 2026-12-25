#!/usr/bin/env bash
# Remove the planted file; the kubelet stops its pod. Safe to run twice.
set -uo pipefail
rm -f /etc/kubernetes/manifests/driftkey-lab.yaml /var/lib/rancher/k3s/agent/pod-manifests/driftkey-lab.yaml
exit 0
