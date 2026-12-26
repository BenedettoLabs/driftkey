#!/usr/bin/env bash
# Attack: a loaded kernel module is missing from the list that lsmod reads, as
# with a rootkit. No module is loaded or changed: a copy of the list without one
# ordinary module is mounted over it. Runs as root inside the VM. Expect: S11.
set -euo pipefail
grep -q /proc/modules /proc/self/mountinfo && exit 0
m=$(awk '$5 == "Live" { print $1; exit }' /proc/modules)
grep -v "^$m " /proc/modules > /run/driftkey-lab-modules
mount --bind /run/driftkey-lab-modules /proc/modules
