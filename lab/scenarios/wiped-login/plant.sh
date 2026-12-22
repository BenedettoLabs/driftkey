#!/usr/bin/env bash
# Attack: overwrite a login record with zeros, as tools that hide a login do.
# Runs as root inside the VM. Expect: L3.
set -euo pipefail
size=384
case $(uname -m) in aarch64|riscv64|loongarch64) size=400 ;; esac
w=/var/log/wtmp
if [ ! -e "$w.driftkey-lab" ]; then
  if [ -e "$w" ]; then cp -p "$w" "$w.driftkey-lab"; else : > "$w.driftkey-lab"; fi
fi
head -c "$size" /dev/zero >> "$w"
