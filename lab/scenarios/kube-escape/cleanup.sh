#!/usr/bin/env bash
# Delete the planted pod. Safe to run twice, and without Kubernetes.
set -uo pipefail
[ -s /etc/rancher/k3s/k3s.yaml ] || [ -s /etc/kubernetes/admin.conf ] || exit 0
if command -v k3s >/dev/null 2>&1; then kc() { k3s kubectl "$@"; }; else kc() { kubectl --kubeconfig /etc/kubernetes/admin.conf "$@"; }; fi
kc delete pod driftkey-lab-escape -n default --ignore-not-found --timeout=60s
exit 0
