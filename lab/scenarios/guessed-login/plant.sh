#!/usr/bin/env bash
# Attack: guess a password over SSH until one works. A second SSH server on
# 127.0.0.1:2299 takes the guesses, so the VM's own settings stay as they are.
# Runs as root inside the VM. Expect: L1.
set -euo pipefail
D=/var/lib/driftkey-guess
mkdir -p "$D" /run/sshd
id dk-guess >/dev/null 2>&1 || useradd --create-home --shell /bin/sh dk-guess
echo 'dk-guess:Winter2026!' | chpasswd
[ -f "$D/key" ] || ssh-keygen -q -t ed25519 -N '' -f "$D/key"
cat > "$D/config" <<CONF
Port 2299
ListenAddress 127.0.0.1
HostKey $D/key
PidFile $D/pid
PasswordAuthentication yes
AllowUsers dk-guess
MaxStartups 100
CONF
# Newer servers slow guessing down; this one must not.
if "$(command -v sshd)" -T -f "$D/config" -o PerSourcePenalties=no >/dev/null 2>&1; then echo 'PerSourcePenalties no' >> "$D/config"; fi
"$(command -v sshd)" -f "$D/config"

printf '#!/bin/sh\ncat "$DK_PASS"\n' > "$D/ask"
chmod 755 "$D/ask"
try() {
  echo "$2" > "$D/pass.$3"
  DK_PASS="$D/pass.$3" DISPLAY=:0 SSH_ASKPASS="$D/ask" SSH_ASKPASS_REQUIRE=force setsid ssh -p 2299 \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 \
    -o PreferredAuthentications=password "$1@127.0.0.1" true >/dev/null 2>&1 < /dev/null
}
for i in $(seq 1 24); do
  case $((i % 3)) in 0) u=admin;; 1) u=oracle;; *) u=dk-guess;; esac
  try "$u" "wrong$i" "$i" &
done
wait
try dk-guess 'Winter2026!' last
sleep 1
