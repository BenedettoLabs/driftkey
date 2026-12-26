#!/usr/bin/env bash
# Attack: a pod that the node starts by itself, from a file in the kubelet's own
# folder. It only sleeps. Runs as root inside the VM. Expect: K3.
set -euo pipefail
dir=/etc/kubernetes/manifests
if [ -d /var/lib/rancher/k3s/agent/pod-manifests ]; then dir=/var/lib/rancher/k3s/agent/pod-manifests; fi
cat > "$dir/driftkey-lab.yaml" <<'EOF'
apiVersion: v1
kind: Pod
metadata: {name: driftkey-lab-static, namespace: default}
spec:
  terminationGracePeriodSeconds: 0
  containers:
  - name: agent
    image: busybox:1.36
    command: [sleep, "3600"]
    securityContext:
      privileged: true
EOF
