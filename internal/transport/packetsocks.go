package transport

// packetSocketsScript lists the packet and raw sockets that processes hold: the
// kind that sees traffic meant for other programs. One tab-separated line for
// each socket and process:
//
//	sock  kind  proto  filter  magic  pid  root  replaced  name  exe
//
// kind is packet (/proc/net/packet) or raw (/proc/net/raw, raw6), and proto the
// kernel's hexadecimal number for what it receives: 0003 is everything, 0800
// IPv4, 86dd IPv6 for packet sockets; 01 ICMP, 06 TCP, 11 UDP, 3A ICMPv6 for raw
// ones. filter is the number of steps of the attached filter, or "-" when
// there is none or it is not known: only ss tells it, only for packet sockets of
// the host's own network, and only when the kernel can answer without loading
// a module. magic is 1 when a filter compares with a number
// that the BPFDoor backdoor waits for. root is other for a process with another
// root folder, as in a container, else host. replaced is 1 when a deleted
// program's path holds a file again. pid 0 means that no process was found to
// hold it, twice, a second apart.
//
// "#SKIP root" says that other accounts' processes could not be read, "#SKIP
// tools" that awk or ls is missing, "#CAP <what>" that a limit was hit, and "#END" comes last.
//
// Sockets of every network namespace with a process in it are read, 64 at most.
// ls escapes control characters in the names of open files (busybox prints a
// question mark), so such a name cannot pass for another line.
const packetSocketsScript = cfunc + `LC_ALL=C; export LC_ALL
PATH=$PATH:/usr/sbin:/sbin
if ! { command -v awk && command -v ls; } >/dev/null 2>&1; then printf "#SKIP tools\n#END\n"; exit 0; fi
me=$(while read -r k a b x; do if [ "$k" = Uid: ]; then printf %s "$b"; fi; done 2>/dev/null < /proc/self/status)
if [ "$me" != 0 ]; then printf "#SKIP root\n"; fi
B=
if ls -b /proc/self/fd >/dev/null 2>&1; then B=b; fi
T=$(printf "\t")

# Up to three processes of each network namespace, in case one ends meanwhile.
spaces=$(cat <<"AWK"
NF > 2 && $(NF - 1) == "->" && $NF ~ /^net:\[[0-9]+\]$/ {
  p = $(NF - 2); sub(/\/ns\/net$/, "", p); sub(/.*\//, "", p)
  if (!($NF in n)) { if (++all > 64) { cap = 1; next } order[all] = $NF }
  if (++n[$NF] <= 3) of[$NF] = of[$NF] " " p
}
END { for (i = 1; i <= all && i <= 64; i++) print substr(of[order[i]], 2); if (cap) print "cap" }
AWK
)
tables=$(cat <<"AWK"
FNR == 1 { f = FILENAME; sub(/.*\//, "", f); next }
f == "packet" && $9 ~ /^[0-9]+$/ && $9 != 0 && $4 ~ /^[0-9a-f]+$/ { print "s packet " $4 " " $9 }
f != "packet" && $10 ~ /^[0-9]+$/ && $10 != 0 { p = $2; sub(/.*:/, "", p); sub(/^00/, "", p); if (p ~ /^[0-9A-F]+$/) print "s raw " p " " $10 }
AWK
)
join=$(cat <<"AWK"
$1 == "s" && !fds { if (!($4 in kind)) { if (++n > 500) { cap = 1; next } inode[n] = $4 } kind[$4] = $2 " " $3; next }
$0 == "fds" { fds = 1; next }
/\/[0-9]+\/fd:$/ { pid = $0; sub(/\/fd:$/, "", pid); sub(/.*\//, "", pid); next }
$NF ~ /^socket:\[[0-9]+\]$/ {
  for (i = 1; i <= NF && $i != "->"; i++);
  if (i != NF - 1) next
  s = $NF; gsub(/[^0-9]/, "", s)
  if ((s in kind) && !((s, pid) in seen)) { seen[s, pid] = 1; if (++held[s] <= 20) print kind[s] " " s " " pid }
}
END { for (i = 1; i <= n; i++) if (!(inode[i] in held)) print kind[inode[i]] " " inode[i] " 0"; if (cap) print "cap" }
AWK
)
snap() {
  {
    ls -ldn /proc/[0-9]*/ns/net 2>/dev/null | awk "$spaces" | {
      any=
      while read -r l; do
        if [ "$l" = cap ]; then printf "#CAP spaces\n" >&3; continue; fi
        for p in $l; do
          if [ -r "/proc/$p/net/packet" ]; then
            any=1
            awk "$tables" "/proc/$p/net/packet" "/proc/$p/net/raw" 2>/dev/null
            if [ -r "/proc/$p/net/raw6" ]; then awk "$tables" "/proc/$p/net/raw6" 2>/dev/null; fi
            break
          fi
        done
      done
      if [ -z "$any" ]; then for n in packet raw raw6; do if [ -r "/proc/net/$n" ]; then awk "$tables" "/proc/net/$n" 2>/dev/null; fi; done; fi
    }
    printf "fds\n"
    ls -ln$B /proc/[0-9]*/fd 2>/dev/null
  } | awk "$join"
}
exec 3>&1
S=$(snap)
case "$me $S
" in "0 "*" 0
"*)
  # A socket can be closed between the two listings: look again.
  sleep 1
  S=$(printf "%s\n" "$S" | { cat; printf "again\n"; snap 3>/dev/null; } | awk "\$0 == \"again\" { a = 1; next } !a { was[\$0] = 1; next } \$4 != \"0\" || (\$0 in was)");;
esac
filters=$(cat <<"AWK"
$0 == "found" { found = 1; next }
found { if ($0 == "cap") print; else if (NF == 4) print $0 " " (($3 in f) ? f[$3] : "- -"); next }
{ for (i = 1; i <= NF; i++) if ($i ~ /^ino:[0-9]+$/) ino = substr($i, 5) }
/^[ \t]+bpf filter \([0-9]+\):/ && ino != "" {
  n = $3; gsub(/[^0-9]/, "", n); m = "-"
  sub(/^[^:]*: */, "")
  k = split($0, step, ",")
  for (i = 1; i <= k; i++) { split(step[i], w, " "); if (w[1] == "0x15" && (w[4] == 21139 || w[4] == 29269 || w[4] == 960051513)) m = 1 }
  f[ino] = n " " m
  ino = ""
}
AWK
)
home=$(stat -L -c %d:%i / 2>/dev/null)
{
  # Asking for filters makes the kernel load a module when it has no support for
  # it yet. A scan must not change the host, so then nothing is asked.
  case $S in *packet*)
    if command -v ss >/dev/null 2>&1 && { [ -d /sys/module/af_packet_diag ] || grep -q "/af_packet_diag\.ko" "/lib/modules/$(uname -r)/modules.builtin" 2>/dev/null; }; then ss -0 -n -e -b 2>/dev/null; fi;;
  esac
  printf "found\n%s\n" "$S"
} | awk "$filters" | {
  n=0
  while read -r kind proto ino p fl mg; do
    if [ "$kind" = cap ]; then printf "#CAP sockets\n"; continue; fi
    n=$((n+1))
    if [ "$n" -gt 500 ]; then printf "#CAP sockets\n"; break; fi
    if [ "$p" = 0 ] && [ "$me" != 0 ]; then continue; fi
    root=host; rep=-; comm=; exe=
    if [ "$p" != 0 ]; then
      IFS= read -r comm 2>/dev/null < "/proc/$p/comm" || continue
      v=$comm; c; comm=$v
      v=$(readlink "/proc/$p/exe" 2>/dev/null); c; exe=$v
      r=$(stat -L -c %d:%i "/proc/$p/root" 2>/dev/null)
      if [ -n "$r" ] && [ "$r" != "$home" ]; then root=other; fi
      case $exe in *" (deleted)") if [ -f "/proc/$p/root${exe%" (deleted)"}" ]; then rep=1; fi;; esac
    fi
    printf "sock\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n" "$kind" "$proto" "$fl" "$mg" "$p" "$root" "$rep" "$comm" "$exe"
  done
}
printf "#END\n"
`

// PacketSockets lists the packet and raw sockets and the processes that hold
// them.
func PacketSockets() Command { return script("packet-sockets", packetSocketsScript, true) }
