#!/usr/bin/env bash
# Remove everything the guessed-login scenario added. The login stays in the
# log. Safe to run twice.
set -uo pipefail
D=/var/lib/driftkey-guess
[ -f "$D/pid" ] && kill "$(cat "$D/pid")" 2>/dev/null
rm -rf "$D"
userdel --remove dk-guess 2>/dev/null || true
exit 0
