package transport

// GuardPrograms check who may log in, or are what people use to look for an
// intruder. GuardLibraries are the starts of names of libraries that most
// programs, or those that log people in, load. Replacing one gives a way in or
// hides one, so they are compared first and always listed.
const (
	GuardPrograms = "sshd|sshd-session|sshd-auth|ssh|scp|sftp-server|su|sudo|doas|login|passwd|chpasswd|unix_chkpwd|sulogin|agetty|" +
		"cron|crond|atd|init|systemd|systemd-logind|sh|bash|dash|ash|busybox|coreutils|" +
		"ls|ps|top|htop|ss|netstat|lsof|ip|ifconfig|find|grep|cat|stat|awk|gawk|mawk|md5sum|sha1sum|sha256sum|dpkg|rpm|apk|" +
		"w|who|last|lastlog|journalctl|systemctl|auditd|auditctl|rsyslogd|lsmod|kmod"
	GuardLibraries = "libc.so|libc-2|ld-linux|ld-musl|libpam.so|libpam_|libkeyutils.so|libselinux.so|libcrypto.so|libaudit.so|liblzma.so|libsystemd.so|libnss_"
)

// packageSetup and packageFuncs are shared by the two package scripts.
const packageSetup = cfunc + `LC_ALL=C; export LC_ALL
# H is always empty; tests set it to try a made-up system.
H=
T=$(printf "\t")
M=
for d in bin sbin lib lib32 lib64 libx32; do if [ -L "$H/$d" ]; then M="$M $d"; fi; done
`

const packageFuncs = `
# stamp changes when packages are installed or removed.
stamp() {
  stat -c "%n %Y %Z" "$H/var/lib/dpkg/info" "$H/var/lib/dpkg/status" "$H/lib/apk/db/installed" \
    "$H/var/lib/rpm/Packages" "$H/var/lib/rpm/Packages.db" "$H/var/lib/rpm/rpmdb.sqlite" \
    "$H/usr/lib/sysimage/rpm/Packages.db" "$H/usr/lib/sysimage/rpm/rpmdb.sqlite" 2>/dev/null
}
busy() {
  if [ "$(stamp)" != "$S" ]; then W=db; return; fi
  for d in /proc/[0-9]*; do
    n=; read -r n 2>/dev/null < "$d/comm"
    case $n in dpkg|rpm|dnf|dnf5|yum|microdnf|zypper|apk) ;; *) continue;; esac
    while read -r a u x; do
      if [ "$a" = Uid: ] && [ "$u" = 0 ]; then W=run; return; fi
    done 2>/dev/null < "$d/status"
  done
}
# spent reports that the 35 seconds are over.
spent() { [ "$(($(date +%s) - D))" -gt 35 ]; }
# hash sets x to the SHA-256 of file $1, unless the time is up, and k to its
# kind. The tools open the file themselves, so that their time limit holds.
hash() {
  x=; if ! spent; then x=$(low sha256sum "$1" 2>/dev/null); x=${x#\\}; x=${x%% *}; fi
  case $(low head -c 4 "$1" 2>/dev/null | od -An -tx1 | tr -d " \n") in
    7f454c46) k=elf;;
    2321*) k=script;;
    *) k=other;;
  esac
}
# low runs a command at low priority within what is left of 35 seconds.
low() {
  t=$((35 - $(date +%s) + D))
  if [ "$t" -lt 2 ]; then t=2; fi
  if [ "$t" -gt 35 ]; then t=35; fi
  if command -v timeout >/dev/null 2>&1; then set -- timeout "$t" "$@"; fi
  if command -v nice >/dev/null 2>&1; then set -- nice -n 19 "$@"; fi
  if command -v ionice >/dev/null 2>&1; then set -- ionice -c 2 -n 7 "$@"; fi
  "$@"
}
`

// packagesScript compares installed programs and libraries with the hashes in
// the host's own package database (dpkg, rpm or apk). It writes no files (rpm
// itself may touch its index) and runs at low priority. One tab-separated line
// per file that differs:
//
//	changed  path  real-path  package  moved-to  size  mtime  ctime  uid  mode  sha256  kind
//
// where kind is elf, script, other, odd for something that is no regular file,
// or big for one over 2 GB; those two are not read, and sha256 is also empty
// once the time is up. moved-to is set when dpkg was told to
// keep the package's own file elsewhere and no package accounts for the file
// in its place. "#OK <n>" counts the files that match, "#SET <n> <hash>" covers
// the paths, sizes and change times of all that differ, "#SKIP <reason>" says why nothing was compared,
// "#CAP <what>" that some were not, and "#END" comes last.
//
// Compared are the files in the bin and sbin folders, also those below
// /usr/lib, PAM modules, the programs of systemd, OpenSSH and sudo,
// /usr/libexec, shared libraries, and files that a command is a link to, the most important first in case the
// time runs out. A path owned by two packages is fine when it matches either.
// Missing files are not reported.
//
// A file written in the last 15 minutes is left out, with "#CAP busy", while
// root is running a package manager or the database changes; one that guards
// the host only while the database changes. Older ones never are. No user but
// root can cause that.
//
// The hashes come from the host, so someone with root can change them too.
const packagesScript = packageSetup + packageFuncs + `
# Each line of the list is: rank, hash, package, path.
common=$(cat <<"AWK"
function norm(p,  d) {
  d = substr(p, 2); sub(/\/.*/, "", d)
  return index(m " ", " " d " ") ? "/usr" p : p
}
function rank(p,  f, i, n, g) {
  if (p ~ /[\001-\040\042\047\\]/) return 0
  f = p; sub(/.*\//, "", f)
  if (p ~ /\/security\/[^\/]*\.so$/) return 1
  if (p ~ /^(\/usr)?\/s?bin\/[^\/]+$/ || p ~ /^(\/usr)?\/lib(exec)?\/(systemd|openssh|sudo)\/[^\/]+$/ || p ~ /^\/usr\/lib(64)?\/(.*\/)?s?bin\//)
    return index("|` + GuardPrograms + `|", "|" f "|") ? 1 : 2
  if (p ~ /^(\/usr)?\/lib\/systemd\/(system|user)-[a-z-]+\/[^\/]+$/) return 2
  if (p ~ /^(\/usr)?\/lib(32|64|x32)?\/.*\.so(\.[0-9][0-9A-Za-z._-]*)?$/) {
    n = split("` + GuardLibraries + `", g, "|")
    for (i = 1; i <= n; i++) if (index(f, g[i]) == 1) return 1
    return 3
  }
  if (p ~ /^\/usr\/libexec\//) return index("|` + GuardPrograms + `|", "|" f "|") ? 1 : 3
  return (p in extra) ? 2 : 0
}
function add(h, pkg, p,  r) {
  r = rank(p)
  if (r && h ~ /^[0-9a-f]+$/) print r "\t" h "\t" pkg "\t" p
}
AWK
)
# First on standard input: other files to compare, up to a line with "=".
extras=$(cat <<"AWK"
!begun { if ($0 == "=") begun = 1; else extra[$0] = 1; next }
AWK
)
dpkg=$(cat <<"AWK"
FILENAME ~ /\/diversions$/ {
  if (FNR % 3 == 1) from = norm($0)
  else if (FNR % 3 == 2) to = norm($0)
  else {
    moved[from] = to; by[from] = $0
  }
  next
}
FNR == 1 { pkg = FILENAME; sub(/.*\//, "", pkg); sub(/\.md5sums$/, "", pkg); sub(/:.*/, "", pkg) }
{
  p = substr($0, 35); sub(/^\.?\//, "", p); p = norm("/" p)
  if (p in moved) { if (by[p] == pkg) has[p] = 1; else p = moved[p] }
  if (length($1) == 32) add($1, pkg, p)
}
END { for (p in moved) if (!(p in has) && rank(p)) print "0\t-\t" moved[p] "\t" p }
AWK
)
rpm=$(cat <<"AWK"
BEGIN { FS = "\t" }
$0 == "=FAIL" { print }
# Left out: files the package says not to verify, settings files, and files it only claims.
NF == 5 && int($2) % 2 && !(int($3) % 2) && !(int($3 / 64) % 2) { add($1, $4, norm($5)) }
AWK
)
apk=$(cat <<"AWK"
function hex(s,  i, v, o) {
  o = ""
  for (i = 1; i <= length(s); i += 4) {
    v = (index(b, substr(s, i, 1)) - 1) * 262144 + (index(b, substr(s, i + 1, 1)) - 1) * 4096 + (index(b, substr(s, i + 2, 1)) - 1) * 64
    if (substr(s, i + 3, 1) == "=") o = o sprintf("%04x", int(v / 256))
    else o = o sprintf("%06x", v + index(b, substr(s, i + 3, 1)) - 1)
  }
  return o
}
BEGIN { b = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/" }
/^P:/ { pkg = substr($0, 3) }
/^F:/ { dir = substr($0, 3) }
/^R:/ { p = norm("/" dir "/" substr($0, 3)) }
/^Z:Q1/ && length($0) == 32 { if (rank(p)) add(hex(substr($0, 5)), pkg, p) }
AWK
)
join=$(cat <<"AWK"
/^#N / { want += $2; next }
/^#RC / {
  if ($2 == 124 || $2 == 137 || $2 == 143) late = 1
  if ($2 == 126 || $2 == 127) broken = 1
  next
}
/^odd\t/ { bad[substr($0, 5)] = "odd"; next }
/: OK$/ { got++; p = substr($0, length(h) + 1, length($0) - 4 - length(h)); if (!(p in ok)) n++; ok[p] = 1; next }
/: FAILED$/ { got++; p = substr($0, length(h) + 1, length($0) - 8 - length(h)); if (!(p in bad)) bad[p] = "bad" }
END {
  print "#OK " n + 0
  if (late) print "#CAP time"
  else if (broken || (got < want && u == 0)) print "#CAP unread"
  else if (got < want) print "#CAP noroot"
  for (p in bad) if (!(p in ok)) print bad[p] "\t" p
}
AWK
)

# packaged reports that some package installed file $1 just as it is.
packaged() {
  m=$(low md5sum "$1" 2>/dev/null); m=${m%% *}; q=${1#"$H"/}
  for x in "$q" "${q#usr/}"; do
    if grep -qxF "$m  $x" "$H"/var/lib/dpkg/info/*.md5sums 2>/dev/null; then return 0; fi
  done
  return 1
}

if ! { command -v awk && command -v sort && command -v stat && command -v xargs && command -v sha256sum; } >/dev/null 2>&1; then
  printf "#SKIP tools\n#END\n"; exit 0
fi
D=$(date +%s)
S=$(stamp)
K=; L=
# Files elsewhere that a command is a link to are compared too.
X=$(i=0; for f in "$H"/usr/bin/* "$H"/usr/sbin/* "$H"/bin/* "$H"/sbin/*; do
  if [ -L "$f" ] && [ -f "$f" ]; then
    i=$((i+1)); if [ "$i" -gt 5000 ]; then printf "=MANY\n"; break; fi
    r=$(readlink -f "$f" 2>/dev/null); printf "%s\n" "${r#"$H"}"
  fi
done | grep -Ev "^(/usr)?/s?bin/[^/]*$" | sort -u)
if printf "%s\n" "$X" | grep -qx "=MANY"; then printf "#CAP unread\n"; fi
more() { printf "%s\n=\n" "$X"; }
if [ -d "$H/var/lib/dpkg/info" ] && [ -s "$H/var/lib/dpkg/status" ]; then
  K=dpkg
  set -- "$H"/var/lib/dpkg/info/*.md5sums
  if [ -f "$H/var/lib/dpkg/diversions" ]; then set -- "$H/var/lib/dpkg/diversions" "$@"; fi
  L=$(more | awk -v m="$M" "$common
$extras
$dpkg" - "$@" 2>/dev/null | sort -u)
elif [ -f "$H/lib/apk/db/installed" ]; then
  K=apk
  L=$(more | awk -v m="$M" "$common
$extras
$apk" - "$H/lib/apk/db/installed" 2>/dev/null | sort -u)
elif command -v rpm >/dev/null 2>&1; then
  K=rpm
  L=$({ more; low rpm -qa --qf "[%{FILEDIGESTS}\t%{FILEVERIFYFLAGS}\t%{FILEFLAGS}\t%{=NAME}\t%{FILENAMES}\n]" 2>/dev/null || printf "=FAIL\n"; } | awk -v m="$M" "$common
$extras
$rpm" | sort -u)
fi
if [ -z "$K" ]; then printf "#SKIP nodb\n#END\n"; exit 0; fi
if printf "%s\n" "$L" | grep -qx "=FAIL"; then printf "#CAP time\n"; L=$(printf "%s\n" "$L" | grep -vx "=FAIL"); fi
if [ -z "$L" ]; then printf "#SKIP format\n#END\n"; exit 0; fi

# Paths have no spaces or quotes (see rank), so xargs keeps them whole.
R=$(printf "%s\n" "$L" | awk -F "\t" -v h="$H" "{ print h \$4 }" | sort -u | xargs stat -L -c "%f %s %n" 2>/dev/null)
G=$(printf "%s\n" "$R" | awk "substr(\$1, 1, 1) == \"8\" && length(\$1) == 4 && \$2 < 2147483648 { print \"f \" \$3; next } NF == 3 { print \"o \" \$3 }")
pick=$(cat <<"AWK"
$0 == "=" { second = 1; next }
!second { split($0, x, " "); is[substr(x[2], length(h) + 1)] = x[1]; next }
$1 > 0 && is[$4] == "o" && what == "odd" { print "odd\t" $4 }
$1 > 0 && is[$4] == "f" && length($2) == what && ($1 == 1) == (first == 1) { print $2 "  " h $4 }
AWK
)
# from gives awk both lists, the file states first.
from() { { printf "%s\n" "$G"; printf "=\n"; printf "%s\n" "$L"; } | awk -F "\t" -v h="$H" -v what="$1" -v first="$2" "$pick"; }
B=$({
  from odd 0
  for first in 1 0; do for k in 32:md5sum 64:sha256sum 40:sha1sum; do
    l=$(from "${k%:*}" "$first")
    if [ -z "$l" ]; then continue; fi
    printf "#N %s\n" "$(printf "%s\n" "$l" | wc -l)"
    printf "%s\n" "$l" | { low "${k#*:}" -c - 2>/dev/null; printf "#RC %s\n" "$?"; }
  done; done
} | awk -v h="$H" -v u="$(id -u)" "$join")

W=; busy; Q=; N=
now=$(date +%s)
# Each line is: rank, what, path, moved-to, hash in the database, package.
order=$(cat <<"AWK"
$0 == "=" { second = 1; next }
!second { if (substr($0, 1, 1) == "#") print "0\t" $0; else kind[$2] = $1; next }
$1 == 0 { print (rank($4) == 1 ? 1 : 2) "\tmoved\t" $4 "\t" $3 "\t-\t-"; next }
($4 in kind) && !($4 in done) { done[$4] = 1; print $1 "\t" kind[$4] "\t" $4 "\t-\t" $2 "\t" $3 }
AWK
)
O=$({ printf "%s\n" "$B"; printf "=\n"; printf "%s\n" "$L"; } | awk -F "\t" -v m="$M" "$common$order" | sort -t "$T" -k1,1n -k3,3)
printf "%s\n" "$O" | awk -F "\t" -v h="$H" "\$1 > 1 { print h \$3 }" | xargs stat -L -c "%n %s %Z" 2>/dev/null | {
  x=$(cat); if [ -n "$x" ]; then
    printf "#SET %s " "$(printf "%s\n" "$x" | wc -l | tr -d " ")"; x=$(printf "%s\n" "$x" | sha256sum); printf "%s\n" "${x%% *}"
  fi
}
printf "%s\n" "$O" | {
  i=0
  while IFS=$T read -r rank a p to g pkg; do
    case $a in "#"*) printf "%s\n" "$a"; continue;; "") continue;; esac
    if [ "$to" = - ]; then to=; fi
    if [ "$pkg" = - ]; then pkg=; fi
    # busybox says FAILED for a file it may not read, too.
    if [ "$a" = bad ] && ! [ -r "$H$p" ]; then N=1; continue; fi
    if [ "$K" = apk ] && [ -L "$H$p" ]; then
      # apk keeps the hash of where a link points.
      l=$(readlink "$H$p"; printf x); l=${l%x}; l=${l%?}
      x=$(printf %s "$l" | sha1sum); if [ "${x%% *}" = "$g" ]; then continue; fi
    fi
    r=$(readlink -f "$H$p" 2>/dev/null); r=${r#"$H"}
    if [ "$a" = moved ]; then
      if ! [ -e "$H$p" ]; then continue; fi
      # A link to a file that a package does account for is compared there.
      if [ -L "$H$p" ] && [ -f "$H$r" ] && packaged "$H$r"; then continue; fi
      if ! [ -f "$H$p" ]; then a=odd; fi
    fi
    set -- $(stat -L -c "%s %Y %Z %u %a" "$H$p" 2>/dev/null)
    if [ "$#" != 5 ]; then continue; fi
    if [ "$W" = db ] || { [ "$W" = run ] && [ "$rank" != 1 ]; }; then
      age=$((now - $3))
      if [ "$age" -ge 0 ] && [ "$age" -lt 900 ]; then Q=1; continue; fi
    fi
    if [ "$rank" != 1 ]; then
      i=$((i+1))
      if [ "$i" -gt 100 ]; then printf "#CAP changed\n"; break; fi
    fi
    if [ "$a" = odd ]; then
      k=odd; x=
      if [ -f "$H$p" ]; then k=big; fi
    else
      hash "$H$p"
    fi
    v=$r; c; r=$v
    v=$p; c; p=$v
    v=$pkg; c; pkg=$v
    v=$to; c
    printf "changed\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n" "$p" "$r" "$pkg" "$v" "$1" "$2" "$3" "$4" "$5" "$x" "$k"
  done
  if [ -n "$Q" ]; then printf "#CAP busy\n"; fi
  if [ -n "$N" ]; then printf "#CAP noroot\n"; fi
}
printf "#END\n"
`

// ChangedPrograms lists installed programs and libraries that differ from
// what their package holds.
func ChangedPrograms() Command {
	return script("changed-programs", packagesScript, true)
}
