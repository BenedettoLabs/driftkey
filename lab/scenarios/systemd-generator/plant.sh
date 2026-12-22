#!/usr/bin/env bash
# Attack: a systemd generator, a program systemd runs at boot and on every
# reload. This one does nothing. Runs as root inside the VM. Expect: S2.
set -euo pipefail

d=/etc/systemd/system-generators
mkdir -p "$d"
printf '#!/bin/sh\n# driftkey lab generator test\nexit 0\n' > "$d/driftkey-test"
chmod 755 "$d/driftkey-test"
