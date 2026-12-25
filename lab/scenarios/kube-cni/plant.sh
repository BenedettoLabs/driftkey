#!/usr/bin/env bash
# Attack: one more program among the network plugins, which run as root. It does
# nothing, and no network setting names it. Runs as root inside the VM. Expect: K6.
set -euo pipefail
dir=/opt/cni/bin
if [ -d /var/lib/rancher/k3s/data/cni ]; then dir=/var/lib/rancher/k3s/data/cni; fi
printf '#!/bin/sh\nexit 0\n' > "$dir/driftkey-lab"
chmod 755 "$dir/driftkey-lab"
