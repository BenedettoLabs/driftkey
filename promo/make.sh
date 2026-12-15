#!/usr/bin/env bash
# Rebuilds the promo video from the real dashboard. macOS only (Swift, Chrome).
#
# It scans the two lab VMs (lab/lab.sh up), plants attacks in them, scans again
# into a throwaway database, takes screenshots of the dashboard, renders title
# cards and a staged terminal, and joins them with music into promo/driftkey-promo.mp4.
# The attacks are removed again at the end. Nothing here touches your own
# Driftkey database.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
WORK="$HERE/work"
PORT="${DEMO_PORT:-8777}"
mkdir -p "$WORK"
cd "$ROOT"
export PATH="$HOME/.local/bin:$PATH"

go build -o bin/driftkey ./cmd/driftkey
DB="$WORK/demo.db"; rm -f "$DB" "$DB-shm" "$DB-wal"
SSHC=(--ssh-config "$HOME/.lima/lab-web/ssh.config" --ssh-config "$HOME/.lima/lab-db/ssh.config")
SC=(--no-ai --accept-new-host-keys "${SSHC[@]}")
UIPID=""
cleanup() {
  [ -n "$UIPID" ] && kill "$UIPID" 2>/dev/null || true
  lab/lab.sh cleanup persistence web >/dev/null 2>&1 || true
  lab/lab.sh cleanup persistence db >/dev/null 2>&1 || true
  lab/lab.sh cleanup webshell web >/dev/null 2>&1 || true
  lab/lab.sh cleanup reverse-shell web >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "== clean baseline"
for h in lima-lab-web lima-lab-db; do
  bin/driftkey --store "$DB" scan "${SC[@]}" "$h" >/dev/null || true
  bin/driftkey --store "$DB" baseline accept "$h" >/dev/null
done
echo "== planting attacks"
lab/lab.sh attack persistence web >/dev/null
lab/lab.sh attack persistence db >/dev/null
lab/lab.sh attack webshell web >/dev/null
lab/lab.sh attack reverse-shell web >/dev/null
sleep 5
for h in lima-lab-web lima-lab-db; do bin/driftkey --store "$DB" scan "${SC[@]}" "$h" >/dev/null || true; done

echo "== dashboard"
bin/driftkey --store "$DB" ui --no-open --addr "127.0.0.1:$PORT" "${SSHC[@]}" >"$WORK/ui.log" 2>&1 &
UIPID=$!
sleep 3
grep -o 'token=[0-9a-f]*' "$WORK/ui.log" | head -1 | cut -d= -f2 >"$WORK/token.txt"

echo "== scenes, music, video"
DEMO_PORT="$PORT" python3 "$HERE/build_scenes.py"
python3 "$HERE/music.py"
swiftc -O "$HERE/render.swift" -o "$WORK/render" 2>/dev/null
"$WORK/render" "$WORK" "$HERE/driftkey-promo.mp4"
echo "Done: $HERE/driftkey-promo.mp4"
