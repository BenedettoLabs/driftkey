#!/usr/bin/env bash
# Put the original program back. Safe to run twice.
set -uo pipefail

keep=/var/tmp/.driftkey-lab-scp
[ -e "$keep" ] && [ -e "$keep.path" ] || exit 0
f=$(cat "$keep.path")
cp -p "$keep" "$f.driftkey-new" && mv "$f.driftkey-new" "$f" && rm -f "$keep" "$keep.path"
exit 0
