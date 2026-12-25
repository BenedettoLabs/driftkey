package transport

// tracksScript looks for logging that was turned off. One tab-separated line
// each:
//
//	history  account  path  target   shell history that is a link
//	log      -        path  target   a login or system log that is a link
//	unit     name  load  active  enabled  ran   a logging service
//	session  account  from  epoch  pid  how     a live SSH session the login
//	                                            records know nothing of
//	blank    path  records  epoch               login records overwritten with
//	                                            zeros, and the time of the
//	                                            record before the last of them
//
// how is "missing" when the records from before and after are there, and "gone"
// when nothing that old is left and no older file either.
//
// ran says it stopped since the last boot. Only links that end at /dev/null, /dev/zero or /dev/full are listed. Units that are not
// installed, or that systemd leaves off on this machine by a condition of
// their own, are left out. "#END" ends a complete answer.
const tracksScript = `
H=
# A link into a network folder that is gone must not hold up the scan.
T=
if command -v timeout >/dev/null 2>&1; then T="timeout 3"; fi
ends() {
  if ! [ -L "$1" ]; then return 1; fi
  e=$($T readlink -f "$1" 2>/dev/null)
  case $e in /dev/null|/dev/zero|/dev/full) return 0;; esac
  return 1
}
show() { printf "%s\t%s\t%s\n" "$1" "$(printf "%s\t%s" "$2" "${3#"$H"}" | tr -d "\n\r")" "$e"; }
while IFS=: read -r u x x x x d s || [ -n "$u" ]; do
  case $s in */nologin|*/false|*/sync|*/halt|*/shutdown) continue;; esac
  case $d in /?*) ;; *) continue;; esac
  for f in .bash_history .zsh_history .ash_history .sh_history .history .local/share/fish/fish_history; do
    if ends "$H$d/$f"; then show history "$u" "$H$d/$f"; fi
  done
done 2>/dev/null < "$H/etc/passwd" | head -n 1000
for f in auth.log secure messages syslog wtmp btmp lastlog audit/audit.log journal; do
  if ends "$H/var/log/$f"; then show log - "$H/var/log/$f"; fi
done
if [ -d "$H/run/systemd/system" ] && command -v systemctl >/dev/null 2>&1; then
  for n in systemd-journald auditd rsyslog syslog-ng; do
    systemctl show -p LoadState -p ActiveState -p UnitFileState -p ConditionResult -p ConditionTimestampMonotonic -p InactiveEnterTimestampMonotonic "$n.service" 2>/dev/null | {
      l=; a=; u=; c=; m=; r=0
      while IFS="=" read -r k v; do
        case $k in LoadState) l=$v;; ActiveState) a=$v;; UnitFileState) u=$v;; ConditionResult) c=$v;; ConditionTimestampMonotonic) m=$v;; InactiveEnterTimestampMonotonic) r=${v:-0};; esac
      done
      if [ -z "$l" ] || [ "$l" = not-found ]; then exit; fi
      if [ "$c" = no ] && [ "${m:-0}" != 0 ]; then exit; fi
      # Removing the package can leave a mask behind.
      if [ "$l" = masked ] && ! [ -f "$H/usr/lib/systemd/system/$n.service" ] && ! [ -f "$H/lib/systemd/system/$n.service" ]; then exit; fi
      # systemd forgets a unit once it is stopped and disabled, but the
      # journal still has its start or stop.
      if [ "$r" = 0 ] && [ "$a" = inactive ] && [ -n "$(journalctl -q -b -n 1 -o cat _PID=1 UNIT="$n.service" 2>/dev/null)" ]; then r=1; fi
      if [ "$r" != 0 ]; then r=ran; else r=; fi
      printf "unit\t%s\t%s\t%s\t%s\t%s\n" "$n.service" "$l" "$a" "$u" "$r"
    }
  done
fi
# Login records have a fixed size: 400 bytes on newer 64-bit machines, 384 on
# all others.
R=384
case $(uname -m) in aarch64*|riscv64|loongarch64) R=400;; esac
J=$(cat <<"AWK"
{
  if (n + NF <= R) { l = l " " $0; n += NF }
  else for (i = 1; i <= NF; i++) { l = l " " $i; if (++n == R) { print tag l; l = ""; n = 0 } }
  if (n == R) { print tag l; l = ""; n = 0 }
}
END { if (n) print tag l }
AWK
)
# recs prints the last records of a file as one line of hex each.
recs() {
  if ! [ -f "$2" ] || ! [ -r "$2" ]; then return; fi
  s=$(wc -c < "$2")
  if [ $((s % R)) != 0 ]; then echo "$1 odd"; return; fi
  # Where od cannot do this, nothing is said about the file.
  if [ "$s" -gt 0 ] && [ -z "$(head -c "$R" "$2" | od -An -v -tx1 -w"$R" 2>/dev/null)" ]; then echo "$1 odd"; return; fi
  if [ "$s" -gt $((R * 4000)) ]; then echo "$1 cut"; fi
  # The od of newer Ubuntu also starts a new line every 8192 bytes, so the
  # records are put together again from what it prints.
  tail -c $((R * 4000)) "$2" | od -An -v -tx1 -w"$R" 2>/dev/null | LC_ALL=C awk -v R="$R" -v tag="$1" "$J"
}
P=$(cat <<"AWK"
function num(i,  v, k) { v = 0; for (k = 3; k >= 0; k--) v = v * 256 + hex($(i + k)); return v }
function hex(h) { return (index("0123456789abcdef", substr(h, 1, 1)) - 1) * 16 + index("0123456789abcdef", substr(h, 2, 1)) - 1 }
function str(i, n,  s, k, c) { s = ""; for (k = 0; k < n; k++) { c = hex($(i + k)); if (c == 0) break; s = s (c > 32 && c < 127 ? sprintf("%c", c) : "?") } return s }
$2 == "odd" { odd[$1] = 1; next }
$2 == "cut" { cut[$1] = 1; next }
NF != R + 1 { odd[$1] = 1; next }
/^[a-z] ( *00)+ *$/ { zero[$1]++; near[$1] = last[$1] + 0; next }
{ last[$1] = num(at) }
{ t = last[$1]; p = num(6) }
$1 != "u" && t && (!($1 in first) || t < first[$1]) { first[$1] = t }
$2 != "07" { next }
$1 == "u" { n++; pid[n] = p; when[n] = t; user[n] = str(46, 32); from[n] = str(78, 256); next }
$1 == "w" || $1 == "o" { seen[p] = 1 }
END {
  # Without the record before it, a blank one cannot be told from others.
  if (zero["w"] && !odd["w"] && (near["w"] || !cut["w"])) print "blank\t/var/log/wtmp\t" zero["w"] "\t" near["w"]
  if (zero["b"] && !odd["b"] && (near["b"] || !cut["b"])) print "blank\t/var/log/btmp\t" zero["b"] "\t" near["b"]
  if (odd["u"] || odd["w"] || odd["o"] || !have) exit
  # Nothing is known of what came before the oldest record that was read. The
  # older file only leads up to this one when this one was read whole.
  since = first["w"] + 0
  if (!cut["w"] && ("o" in first) && (!since || first["o"] < since)) since = first["o"]
  for (i = 1; i <= n && i <= 500; i++) {
    if (from[i] == "" || user[i] == "" || (pid[i] in seen) || when[i] >= now - 60) continue
    how = ""
    if (since && when[i] > since) how = "missing"
    else if (!old && !cut["w"]) how = "gone"
    if (how != "") print "session\t" user[i] "\t" from[i] "\t" when[i] "\t" pid[i] "\t" how
  }
}
AWK
)
# Older records may have been moved to another file. A log that is a link was
# reported above.
old=0; have=0; new=
for f in "$H/var/log/wtmp"?*; do if ! [ -e "$f" ]; then continue; fi; old=1; if [ -z "$new" ] || [ "$f" -nt "$new" ]; then new=$f; fi; done
# Only the newest of them leads up to the current file, and only when it can be
# read as it is.
case $new in *.1|*-*[0-9]) ;; *) new=;; esac
if [ -f "$H/var/log/wtmp" ] && [ -r "$H/var/log/wtmp" ]; then have=1; fi
# The list of sessions is read first: a login is added to it before it is added
# to the records.
{
  recs u "$H/run/utmp"
  recs w "$H/var/log/wtmp"
  recs b "$H/var/log/btmp"
  if [ -n "$new" ]; then recs o "$new"; fi
} | LC_ALL=C awk -v R="$R" -v at="$((R == 400 ? 346 : 342))" -v now="$(date +%s)" -v old="$old" -v have="$have" "$P" 2>/dev/null | while IFS="$(printf "\t")" read -r k a b c p how; do
  if [ "$k" = blank ]; then printf "blank\t%s\t%s\t%s\n" "$a" "$b" "$c"; continue; fi
  # Only what sshd wrote down: others may keep no records on purpose.
  # The process is the shell sshd started or its own child, never the sshd that
  # waits for connections.
  up=$(sed -n "s/^PPid:[^0-9]*//p" "$H/proc/$p/status" 2>/dev/null)
  case $(cat "$H/proc/${up:-0}/comm" 2>/dev/null) in sshd*) printf "session\t%s\t%s\t%s\t%s\t%s\n" "$a" "$b" "$c" "$p" "$how";; esac
done
echo "#END"
`

// Tracks looks for shell history, logs and logging services that were turned
// off, and for login records that were erased.
func Tracks() Command { return script("tracks", tracksScript, true) }
