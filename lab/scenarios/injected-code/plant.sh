#!/usr/bin/env bash
# Attack: a trusted program has code in its memory that comes from no file. The
# stand-in is a copy of sleep whose file header asks for one empty memory area
# that may be executed. Nothing is put into it and no other process is touched.
# Runs as root inside the VM. Expect: P11.
set -euo pipefail
cd /
d=/opt/driftkey-lab-injected
mkdir -p "$d"
python3 - "$d/sleep" <<'PY'
import os, shutil, struct, sys
src = shutil.which("sleep")
data = bytearray(open(src, "rb").read())
if os.path.basename(os.path.realpath(src)) not in ("sleep", "gnusleep"):
    sys.exit("sleep is part of a bigger program here")
at, size, count = struct.unpack_from("<Q", data, 32)[0], *struct.unpack_from("<HH", data, 54)
heads = [struct.unpack_from("<IIQQQQQQ", data, at + i * size) for i in range(count)]
end = max(h[3] + h[6] for h in heads if h[0] == 1)
note = max(i for i, h in enumerate(heads) if h[0] in (4, 0x6474e553))
assert note > max(i for i, h in enumerate(heads) if h[0] == 1)
start = (end + 0x1ffff) & ~0xffff
struct.pack_into("<IIQQQQQQ", data, at + note * size, 1, 5, 0, start, start, 0, 0x10000, 0x10000)
open(sys.argv[1], "wb").write(data)
PY
chmod 755 "$d/sleep"
setsid nohup "$d/sleep" 3600 </dev/null >/dev/null 2>&1 &
sleep 1
grep -qE '^[^ ]+ r.xp 00000000 00:00 0 *$' "/proc/$(pgrep -f "^$d/sleep" | head -n 1)/maps"
