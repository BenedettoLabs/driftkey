package transport

// loginsScript sums up the SSH server's log of the last 7 days: who logged in
// from where, and logins with a password right after many wrong ones from the
// same address. Counting happens on the host, since a server on the internet
// logs a great many failures. One tab-separated line each:
//
//	from   epoch of the first SSH line read
//	login  user  address  method  key  count  first  last
//	guess  user  address  method  failures  names  first-failure  last-failure  login  stamp  own
//	fails  failures  addresses
//
// stamp is the time as the log has it, own the failures for the account that
// then got in. names and own are -1 when not known. "#SKIP perm" means the log can only be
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
# forget drops what address a tried.
function forget(a,  l, i, c) {
  if (!(a in n)) return
  c = split(tried[a], l, "\n")
  for (i = 1; i < c; i++) { delete by[a, l[i]]; kept-- }
  held--; delete n[a]; delete names[a]; delete tried[a]; delete ff[a]; delete lf[a]; delete unsure[a]
}
# room makes space when very many addresses try: first those idle for 6 hours,
# then those with few tries.
function room(t,  x) {
  if (t < full) return
  for (x in n) if (t - lf[x] > 21600) forget(x)
  if (held < 20000) return
  cap = 1
  for (x in n) if (n[x] < 10) forget(x)
  if (held >= 20000) full = t + 600
}
# restart drops everything read so far.
function restart() {
  split("", n); split("", names); split("", tried); split("", by); split("", ff); split("", lf); split("", unsure)
  split("", count); split("", first); split("", last); split("", ways); split("", any); split("", guess)
  held = kept = groups = addrs = total = guesses = from = full = 0
}
function plain(s) { gsub(/[\001-\037\177]/, " ", s); return substr(s, 1, 64) }
BEGIN { off = zone(tz); year += 0; month += 0 }
{
  t = when(); if (!t || t > now + 7200) next
  # Lines without a year that jump back in time: those before were from an
  # earlier year.
  if (skip == 3) { if (t < prev - 172800) restart(); prev = t }
  if (t < now - 7 * 86400) next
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
    if (!(a in n)) {
      if (held >= 20000) room(t)
      if (held >= 20000) next
      held++; n[a] = 0; ff[a] = t
    }
    n[a] += times; lf[a] = t; u = plain(u)
    if ((a, u) in by) by[a, u] += times
    else if (names[a] < 50 && kept < 200000) { by[a, u] = times; tried[a] = tried[a] u "\n"; names[a]++; kept++ }
    else unsure[a] = 1
    next
  }
  if (msg !~ /^Accepted [^ ]+ for /) next
  split(msg, w, " "); how = w[2]; sub(/^Accepted [^ ]+ for /, "", msg)
  if (!(p = index(msg, " from "))) next
  u = substr(msg, 1, p - 1); split(substr(msg, p + 1), w, " "); a = w[2]; key = ""
  for (i = 6; i in w; i++) if (w[i] ~ /^(SHA256|MD5):/) { key = w[i]; break }
  u = plain(u); way = a; fp = key
  # One account cannot fill the list for the others.
  if (!((u "\t" a "\t" how "\t" key) in count) && ways[u] >= 100) { way = "other addresses"; fp = "" }
  k = u "\t" way "\t" how "\t" fp; gsub(/[\001-\010\013-\037\177]/, " ", k)
  if (!(k in count)) { if (groups >= 2000) cap = 1; else { groups++; ways[u]++; first[k] = t } }
  if (k in first) { count[k]++; last[k] = t }
  if (how !~ /^(password|keyboard-interactive)/ || !(a in n)) next
  if (t - lf[a] > 21600) { forget(a); next }
  own = ((a, u) in by) ? by[a, u] : unsure[a] ? -1 : 0
  if (n[a] >= 10) {
    # The latest 200 are kept.
    guess[guesses++ % 200] = u "\t" a "\t" how "\t" n[a] "\t" (unsure[a] && names[a] < 50 ? -1 : names[a]) "\t" ff[a] "\t" lf[a] "\t" t "\t" stamp "\t" own
    forget(a)
  } else if (own > 0) {
    # Typos of whoever got in are no guesses; what else was tried stays.
    n[a] -= own; by[a, u] = 0
  }
}
END {
  if (from) print "from\t" from
  for (k in count) print "login\t" k "\t" count[k] "\t" first[k] "\t" last[k]
  for (k in guess) print "guess\t" guess[k]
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
        if [ -n "$f" ] && [ -f "$f" ]; then tail -c 60000000 "$f" 2>/dev/null | grep -a "sshd"; fi
      done
      return
    fi
  done
}
journal() {
  command -v journalctl >/dev/null 2>&1 || return
  journalctl -q --no-pager -o short-unix --since -7d -n 400000 _UID=0 SYSLOG_IDENTIFIER=sshd SYSLOG_IDENTIFIER=sshd-session SYSLOG_IDENTIFIER=sshd-auth 2>/dev/null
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
