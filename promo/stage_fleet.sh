#!/usr/bin/env bash
# Builds the 20-host demo database in promo/work/fleet.db and starts the dashboard on it.
# web-01 and db-01 are the real lab VMs, scanned over SSH. The other 18 hosts are made up
# by promo/seed (they are not real machines). Prints nothing but writes work/token.txt and work/ui.pid.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; ROOT="$(cd "$HERE/.." && pwd)"; WORK="$HERE/work"
PORT="${DEMO_PORT:-8777}"; DB="$WORK/fleet.db"
mkdir -p "$WORK"; cd "$ROOT"; export PATH="$HOME/.local/bin:$PATH"
[ -f "$WORK/ui.pid" ] && kill "$(cat "$WORK/ui.pid")" 2>/dev/null || true
go build -o bin/driftkey ./cmd/driftkey
go build -o "$WORK/seed" ./promo/seed
rm -f "$DB" "$DB-shm" "$DB-wal"
# Two aliases for the lab VMs, so the demo shows web-01 and db-01.
{ sed 's/^Host lima-lab-web$/Host web-01/' "$HOME/.lima/lab-web/ssh.config"
  sed 's/^Host lima-lab-db$/Host db-01/' "$HOME/.lima/lab-db/ssh.config"; } > "$WORK/ssh.config"
DK=(bin/driftkey --store "$DB")
"$WORK/seed" hosts "$DB" >/dev/null
for h in web-01 db-01; do
  "${DK[@]}" scan --no-ai --accept-new-host-keys --ssh-config "$WORK/ssh.config" "$h" >/dev/null || true
done
for h in $("${DK[@]}" hosts 2>/dev/null | awk 'NR>1 {print $1}'); do "${DK[@]}" baseline accept "$h" >/dev/null 2>&1 || true; done
"${DK[@]}" ui --no-open --addr "127.0.0.1:$PORT" --ssh-config "$WORK/ssh.config" >"$WORK/ui.log" 2>&1 &
echo $! > "$WORK/ui.pid"; sleep 3
grep -o 'token=[0-9a-f]*' "$WORK/ui.log" | head -1 | cut -d= -f2 > "$WORK/token.txt"
"${DK[@]}" hosts 2>&1 | head -30
