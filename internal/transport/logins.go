package transport

// loginsScript sums up the SSH server's log of the last 7 days: who logged in
// from where, and logins with a password right after many wrong ones from the
// same address. Counting happens on the host, since a server on the internet
// logs a great many failures. One tab-separated line each:
//
//	from   epoch of the first SSH line read
//	login  user  address  method  key  count  first  last
//	guess  user  address  method  shared  times  days  least  <try>  <try>
//	fails  failures  addresses
//
// guess sums up the logins of one account from one address after 10 or more
// wrong passwords: how many times, on how many days, the fewest failures, and
// then the one with the most failures and the latest, each as
//
//	failures  names  own  first-failure  last-failure  login  stamp
//
// own counts the failures for the account that then got in. With fewer than 5
// of those shared is 1: the address was guessing, but mostly at others. stamp
// is the time as the log has it. names is -1 when not known. "#SKIP perm"
// means the log can only be read with more rights, "#SKIP nolog" that there is
// none, "#CAP" that not everything was counted, "#YEAR" that lines without a
// year go back in time, so some may be a year older. "#END" ends a complete
// answer.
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
# then the least active. It always frees a quarter, so it runs seldom.
function room(t,  x, sum, mean) {
  for (x in n) if (t - lf[x] > 21600) forget(x)
  if (held <= 15000) return
  cap = 1
  for (x in n) sum += n[x]
  mean = sum / held
  for (x in n) if (n[x] <= mean) forget(x)
  for (x in n) if (held > 15000 && n[x] <= 2 * mean) forget(x)
  for (x in n) if (held > 15000) forget(x)
}
# got notes a login of account u from address a after n[a] failures.
function got(u, a, how, own, t,  p, try, d) {
  p = u "\t" a "\t" how "\t" (own < 5 ? 1 : 0)
  if (!(p in times)) {
    if (pairs[u] >= 50) { cap = 1; return }
    pairs[u]++; least[p] = n[a]; most[p] = -1
  }
  try = n[a] "\t" (unsure[a] ? -1 : names[a] + 0) "\t" own "\t" ff[a] "\t" lf[a] "\t" t "\t" stamp
  times[p]++; d = int(t / 86400); if (d != day[p]) { day[p] = d; ondays[p]++ }
  if (n[a] < least[p]) least[p] = n[a]
  if (n[a] > most[p]) { most[p] = n[a]; worst[p] = try }
  latest[p] = try
}
function plain(s) { gsub(/[\001-\037\177]/, " ", s); return substr(s, 1, 64) }
BEGIN { off = zone(tz); year += 0; month += 0 }
/^#cut$/ { cap = 1; next }
{
  if (NR >= 400000) cap = 1
  t = when(); if (!t || t > now + 7200) next
  # Only the sender counts, not a line that quotes one of sshd.
  msg = $0; for (i = 0; i < skip; i++) sub(/^[^ ]+ +/, "", msg)
  if (!match(msg, /^[^ ]+ ([a-z0-9]+\.[a-z]+ )?sshd(-[a-z]+)?(\.[a-z]+)?(\[[0-9]+\])?: /)) next
  msg = substr(msg, RSTART + RLENGTH)
  if (skip == 3) { if (from && t < prev - 172800) undated = 1; prev = t }
  if (t < now - 7 * 86400) next
  if (!from) from = t
  rep = 1
  if (msg ~ /^message repeated [0-9]+ times: \[ /) {
    split(msg, w, " "); rep = w[3] + 0; sub(/^message repeated [0-9]+ times: \[ /, "", msg); sub(/\]$/, "", msg)
  }
  if (msg ~ /^Failed (password|keyboard-interactive[^ ]*) for /) {
    sub(/^Failed [^ ]+ for /, "", msg); real = !sub(/^(invalid|illegal) user /, "", msg)
    if (!match(msg, / from [^ ]+ port [0-9]+( ssh2)?$/)) next
    u = substr(msg, 1, RSTART - 1); split(substr(msg, RSTART + 1), w, " "); a = w[2]
    total += rep
    if (!(a in any) && addrs < 20000) { any[a] = 1; addrs++ }
    if ((a in n) && t - lf[a] > 21600) forget(a)
    if (!(a in n)) {
      if (held >= 20000) room(t)
      held++; n[a] = 0; ff[a] = t
    }
    n[a] += rep; lf[a] = t; u = plain(u)
    # Only an account that exists can get in later, so those are always
    # counted. Of made-up names 50 are enough.
    if ((a, u) in by) by[a, u] += rep
    else if (real && kept < 400000 || names[a] < 50 && kept < 200000) { by[a, u] = rep; tried[a] = tried[a] u "\n"; names[a]++; kept++ }
    else if (names[a] < 50) unsure[a] = 1
    next
  }
  if (msg !~ /^Accepted [^ ]+ for /) next
  split(msg, w, " "); how = w[2]; sub(/^Accepted [^ ]+ for /, "", msg)
  if (!(p = index(msg, " from "))) next
  u = substr(msg, 1, p - 1); split(substr(msg, p + 1), w, " "); a = w[2]; key = ""
  for (i = 6; i in w; i++) if (w[i] ~ /^(SHA256|MD5):/) { key = w[i]; break }
  u = plain(u); way = a; fp = key
  # One account cannot fill the list for the others.
  if (!((u "\t" a "\t" how "\t" key) in count) && ways[u] >= 200) { way = "other addresses"; fp = ""; cap = 1 }
  k = u "\t" way "\t" how "\t" fp; gsub(/[\001-\010\013-\037\177]/, " ", k)
  if (!(k in count)) { if (groups >= 2000) cap = 1; else { groups++; ways[u]++; first[k] = t } }
  if (k in first) { count[k]++; last[k] = t }
  if (how !~ /^(password|keyboard-interactive)/ || !(a in n)) next
  if (t - lf[a] > 21600) { forget(a); next }
  own = by[a, u] + 0; if (!((a, u) in by)) delete by[a, u]
  if (n[a] >= 10) got(u, a, how, own, t)
  # Typos of whoever got in are no guesses later on; what else this address
  # tried stays.
  if (own) { n[a] -= own; by[a, u] = 0; if (n[a] <= 0) forget(a) }
}
END {
  if (from) print "from\t" from
  for (k in count) print "login\t" k "\t" count[k] "\t" first[k] "\t" last[k]
  for (p in times) print "guess\t" p "\t" times[p] "\t" ondays[p] "\t" least[p] "\t" worst[p] "\t" latest[p]
  if (undated) print "#YEAR"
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
        if [ -n "$f" ] && [ -f "$f" ]; then
          if [ "$(wc -c < "$f")" -gt 60000000 ]; then echo "#cut"; fi
          tail -c 60000000 "$f" 2>/dev/null | grep -a "sshd"; fi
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
