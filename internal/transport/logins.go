package transport

// loginsScript sums up the SSH server's log of the last 7 days: who logged in
// from where, and logins with a password right after many wrong ones from the
// same address. Counting happens on the host, since a server on the internet
// logs a great many failures. One tab-separated line each:
//
//	from   epoch of the first SSH line read
//	login  user  address  method  key  count  first  last
//	guess  user  address  method  failures  names  first-failure  last-failure  login  stamp
//	fails  failures  addresses
//
// stamp is the time as the log has it. "#SKIP perm" means the log can only be
// read with more rights, "#SKIP nolog" that there is none, "#CAP" that some
// lines were left out. "#END" ends a complete answer.
//
// From the journal only lines sent by root count, which other accounts cannot
// fake. Whoever writes a user name into a failed login picks the text up to the
// last " from ", so the address is read from there.
const loginsScript = `
H=
sum=$(cat <<"AWK"
function days(y, m, d) {
  if (m < 3) { y--; m += 12 }
  return 365 * y + int(y / 4) - int(y / 100) + int(y / 400) + int((153 * m - 457) / 5) + d - 719469
}
function clock(s,  c) { split(s, c, ":"); return c[1] * 3600 + c[2] * 60 + int(c[3]) }
# when reads the time a line starts with, and sets stamp and the number of
# fields it takes.
function when(  p, d, z, s, y, m) {
  skip = 1
  if ($1 ~ /^[0-9]+\.[0-9]+$/ || $1 ~ /^[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]+$/) { stamp = $1; return int($1) }
  if ($1 ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T/) {
    stamp = $1; split(substr($1, 1, 10), d, "-")
    s = off
    if ($1 ~ /Z$/) s = 0
    else if (match($1, /[-+][0-9][0-9]:?[0-9][0-9]$/)) { z = substr($1, RSTART); sub(/:/, "", z); s = zone(z) }
    return days(d[1] + 0, d[2] + 0, d[3] + 0) * 86400 + clock(substr($1, 12, 8)) - s
  }
  p = index("JanFebMarAprMayJunJulAugSepOctNovDec", $1)
  if (length($1) != 3 || p % 3 != 1 || $3 !~ /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]$/) return 0
  skip = 3; stamp = $1 " " $2 " " $3; m = (p + 2) / 3; y = year; if (m > month) y--
  return days(y, m, $2 + 0) * 86400 + clock($3) - off
}
function zone(z,  s) { s = substr(z, 2, 2) * 3600 + substr(z, 4, 2) * 60; return substr(z, 1, 1) == "-" ? -s : s }
function forget(a) { if (a in n) held--; delete n[a]; delete names[a]; delete ff[a]; delete lf[a]; gen[a]++ }
BEGIN { off = zone(tz); year += 0; month += 0 }
{
  t = when(); if (!t || t < now - 7 * 86400 || t > now + 86400) next
  # Only the sender counts, not a line that quotes one of sshd.
  msg = $0; for (i = 0; i < skip; i++) sub(/^[^ ]+ +/, "", msg)
  if (!match(msg, /^[^ ]+ ([a-z0-9]+\.[a-z]+ )?sshd(-[a-z]+)?(\.[a-z]+)?(\[[0-9]+\])?: /)) next
  msg = substr(msg, RSTART + RLENGTH)
  if (!from) from = t
  times = 1
  if (msg ~ /^message repeated [0-9]+ times: \[ /) {
    split(msg, w, " "); times = w[3] + 0; sub(/^message repeated [0-9]+ times: \[ /, "", msg); sub(/\]$/, "", msg)
  }
  if (msg ~ /^Failed (password|keyboard-interactive[^ ]*) for /) {
    sub(/^Failed [^ ]+ for /, "", msg); sub(/^(invalid|illegal) user /, "", msg)
    if (!match(msg, / from [^ ]+ port [0-9]+( ssh2)?$/)) next
    u = substr(msg, 1, RSTART - 1); split(substr(msg, RSTART + 1), w, " "); a = w[2]
    total += times
    if (!(a in any) && addrs < 20000) { any[a] = 1; addrs++ }
    if ((a in n) && t - lf[a] > 21600) forget(a)
    # A flood of addresses must not keep the next one from being counted.
    if (!(a in n)) {
      if (held >= 20000 && t - swept > 600) { swept = t; for (x in n) if (t - lf[x] > 21600) forget(x) }
      if (held >= 20000) { cap = 1; next }
      held++; n[a] = 0
    }
    if (!n[a]) ff[a] = t
    n[a] += times; lf[a] = t; k = a SUBSEP gen[a] SUBSEP u
    if (names[a] < 50 && kept < 200000 && !(k in tried)) { tried[k] = 1; names[a]++; kept++ }
    next
  }
  if (msg !~ /^Accepted [^ ]+ for /) next
  split(msg, w, " "); how = w[2]; sub(/^Accepted [^ ]+ for /, "", msg)
  if (!(p = index(msg, " from "))) next
  u = substr(msg, 1, p - 1); split(substr(msg, p + 1), w, " "); a = w[2]; key = ""
  for (i = 6; i in w; i++) if (w[i] ~ /^(SHA256|MD5):/) { key = w[i]; break }
  k = u "\t" a "\t" how "\t" key; gsub(/[\001-\010\013-\037\177]/, " ", k)
  if (!(k in count)) { if (groups >= 2000) cap = 1; else { groups++; first[k] = t } }
  if (k in first) { count[k]++; last[k] = t }
  if (how ~ /^(password|keyboard-interactive)/) {
    if ((a in n) && n[a] >= 10 && t - lf[a] <= 21600 && !((u, a) in told) && guesses < 200) {
      told[u, a] = 1; guesses++; gsub(/[\001-\037\177]/, " ", u)
      print "guess\t" u "\t" a "\t" how "\t" n[a] "\t" names[a] "\t" ff[a] "\t" lf[a] "\t" t "\t" stamp
    }
    forget(a)
  }
}
END {
  if (from) print "from\t" from
  for (k in count) print "login\t" k "\t" count[k] "\t" first[k] "\t" last[k]
  if (total) print "fails\t" total "\t" addrs
  if (cap) print "#CAP"
  exit !from
}
AWK
)
sumup() { $low awk -v now="$(date +%s)" -v tz="$(date +%z)" -v year="$(date +%Y)" -v month="$(date +%m)" "$sum"; }
low=; if command -v nice >/dev/null 2>&1; then low="nice -n 19"; fi
L="$H/var/log"
files() {
  for b in auth.log secure messages; do
    old=
    for f in "$L/$b.0" "$L/$b.1" "$L/$b"-[0-9]*; do
      case $f in *.gz|*.xz|*.bz2|*.zst) continue;; esac
      if [ -f "$f" ] && [ -r "$f" ]; then old=$f; fi
    done
    if [ -f "$L/$b" ] || [ -n "$old" ]; then
      for f in "$old" "$L/$b"; do
        if [ -n "$f" ] && [ -f "$f" ]; then tail -c 200000000 "$f" 2>/dev/null | grep -a "sshd"; fi
      done
      return
    fi
  done
}
journal() {
  command -v journalctl >/dev/null 2>&1 || return
  journalctl -q --no-pager -o short-unix --since -7d -n 1000000 _UID=0 SYSLOG_IDENTIFIER=sshd SYSLOG_IDENTIFIER=sshd-session SYSLOG_IDENTIFIER=sshd-auth 2>/dev/null
}
if ! command -v awk >/dev/null 2>&1; then printf "#SKIP nolog\n#END\n"; exit 0; fi
if [ -d "$L/journal" ]; then journal | sumup || files | sumup || none=1
else files | sumup || journal | sumup || none=1
fi
if [ -n "$none" ]; then
  if [ "$(id -u)" = 0 ]; then echo "#SKIP nolog"; else echo "#SKIP perm"; fi
fi
echo "#END"
`

// Logins sums up the SSH server's log: who logged in from where, and logins
// that followed many wrong passwords.
func Logins() Command { return script("ssh-logins", loginsScript, true) }
