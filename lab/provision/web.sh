#!/usr/bin/env bash
# Web server role: nginx on port 80.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get install -y -qq nginx >/dev/null
systemctl enable --now nginx
