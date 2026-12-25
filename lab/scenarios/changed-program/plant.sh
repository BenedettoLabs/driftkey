#!/usr/bin/env bash
# Attack: an installed program is replaced with another version of itself, as
# a trojaned tool would be. One byte is added at the end; it still works.
# Runs as root inside the VM. Expect: S8.
set -euo pipefail

f=$(readlink -f "$(command -v scp)")
keep=/var/tmp/.driftkey-lab-scp
[ -e "$keep" ] && exit 0
cp -p "$f" "$keep"
printf '%s\n' "$f" > "$keep.path"
cp -p "$f" "$f.driftkey-new"
printf x >> "$f.driftkey-new"
mv "$f.driftkey-new" "$f"
