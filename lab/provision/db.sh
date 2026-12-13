#!/usr/bin/env bash
# Database role: PostgreSQL listening on localhost.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get install -y -qq postgresql >/dev/null
systemctl enable --now postgresql
