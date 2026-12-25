#!/usr/bin/env bash
# Attack: a program in /var/tmp holds a socket that sees all network traffic, as
# sniffers and backdoors without an open port do. The stand-in only opens the
# socket and sleeps; it never reads from it. Runs as root inside the VM.
# Expect: P10.
set -euo pipefail
cd /
d=/var/tmp/driftkey-lab-sniff
mkdir -p "$d"
if command -v python3 >/dev/null 2>&1; then
  cat > "$d/sniff.py" <<'PY'
import socket, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
time.sleep(3600)
PY
  setsid nohup python3 "$d/sniff.py" </dev/null >/dev/null 2>&1 &
elif command -v perl >/dev/null 2>&1; then
  cat > "$d/sniff.pl" <<'PL'
socket(my $s, 17, 3, unpack("S", pack("n", 3))) or die;
sleep 3600;
PL
  setsid nohup perl "$d/sniff.pl" </dev/null >/dev/null 2>&1 &
else
  # Alpine has neither. This DHCP client asks on the loopback interface, where
  # nobody answers, and would change nothing if somebody did.
  cp /bin/busybox "$d/udhcpc"
  setsid nohup "$d/udhcpc" -f -i lo -s /bin/true -t 1000 -T 3 </dev/null >/dev/null 2>&1 &
fi
sleep 1
pgrep -f "$d/" >/dev/null
