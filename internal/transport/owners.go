package transport

// ownersScript says which package put files there that Driftkey reports as
// new: units, scripts and settings the system runs by itself, the programs of
// running processes, and loaded kernel modules. Listed are only files whose
// content is what the package holds, one tab-separated line each:
//
//	own  path  package  installed  module
//
// installed is when the package was last installed or updated, in seconds since
// 1970, and module the name of a kernel module, or empty. A program is left out
// when any process under its path runs another file, as one in a container
// does, or cannot be looked at. "#MERGED" names the
// folders in / that are links into /usr: paths are printed with /usr there.
// "#NOW <seconds>" is the host's clock, "#SKIP <reason>" says why nothing is
// listed, "#CAP time" that some files were not read, and "#END" comes last.
//
// apk keeps no install times, so on such a host there is nothing to say.
//
// The records are the host's own: someone with root can change them, and
// anyone with root can install a package they made.
const ownersScript = packageSetup + packageFuncs + `
if ! { command -v awk && command -v sort && command -v stat && command -v xargs && command -v sha256sum && command -v md5sum; } >/dev/null 2>&1; then
  printf "#SKIP tools\n#END\n"; exit 0
fi
D=$(date +%s)
printf "#NOW %s\n#MERGED%s\n" "$D" "$M"
common=$(cat <<"AWK"
function norm(p,  d) {
  d = substr(p, 2); sub(/\/.*/, "", d)
  return index(m " ", " " d " ") ? "/usr" p : p
}
function plain(p) { return p ~ /^\/[A-Za-z0-9_.@:+,%~=\/-]+$/ && p !~ /\/\.\.?(\/|$)/ }
AWK
)
# Files, as "f path". One that others may write to is not just its package's.
O="-user 0 ! -perm -0002 ( ! -perm -0020 -o -group 0 )"
files() {
  for d in /usr/lib/systemd/system /usr/lib/systemd/user /lib/systemd/system /lib/systemd/user; do
    if [ -d "$H$d" ]; then find "$H$d/" -maxdepth 2 -type f $O \( -name "*.service" -o -name "*.timer" -o -name "*.socket" -o -name "*.path" -o -name "*.conf" \) 2>/dev/null; fi
  done
  for d in cron.d cron.hourly cron.daily cron.weekly cron.monthly profile.d udev/rules.d update-motd.d apt/apt.conf.d pam.d ssh/sshd_config.d modules-load.d modprobe.d; do
    if [ -d "$H/etc/$d" ]; then find "$H/etc/$d/" -maxdepth 1 -type f $O 2>/dev/null; fi
  done
}
# Programs, as "p pid path", "i /proc/pid/exe device:inode" and
# "j path device:inode owner group mode".
progs() {
  x=$(for p in "$H"/proc/[0-9]*; do
    r=$(readlink "$p/exe" 2>/dev/null); case $r in (""|*[!A-Za-z0-9_.@:+,%~=/-]*) continue;; esac
    printf "%s %s\n" "${p##*/}" "$r"
  done)
  printf "%s\n" "$x" | sed "s/^/p /"
  low stat -L -c "i %n %d:%i" "$H"/proc/[0-9]*/exe 2>/dev/null
  printf "%s\n" "$x" | awk -v h="$H" "NF == 2 { print h \$2 }" | sort -u | low xargs stat -L -c "j %n %d:%i %u %g %a" 2>/dev/null
}
same=$(cat <<"AWK"
$1 == "p" { path[$2] = $3; next }
$1 == "i" { p = $2; sub(/\/exe$/, "", p); sub(/.*\//, "", p); run[p] = $3; next }
function w(n) { return substr($6, length($6) - n, 1) ~ /[2367]/ }
$1 == "j" && $4 == 0 && !w(0) && (!w(1) || $5 == 0) { file[substr($2, length(h) + 1)] = $3 }
END {
  for (p in path) { q = path[p]; if ((p in run) && (q in file) && run[p] == file[q]) ok[q] = 1; else bad[q] = 1 }
  for (q in ok) if (!(q in bad)) print "f " h q
}
AWK
)
# Loaded modules, as "m name path".
mods=$(cat <<"AWK"
FNR == 1 { n++ }
n == 1 { is[$1] = 1; next }
{
  p = $1; sub(/:$/, "", p)
  b = p; sub(/.*\//, "", b); sub(/\.ko(\.[a-z0-9]+)?$/, "", b); gsub(/-/, "_", b)
  if (b in is) print "m " b " " (substr(p, 1, 1) == "/" ? h p : d "/" p)
}
AWK
)
k=$H/lib/modules/$(uname -r)
want=$(cat <<"AWK"
NF < 2 { next }
{
  p = norm(substr($NF, length(h) + 1))
  if (plain(p)) print "=" p "\t" ($1 == "m" ? $2 : "")
}
AWK
)
C=$({
  files | sed "s/^/f /"
  progs | awk -v h="$H" "$same"
  if [ -r "$H/proc/modules" ] && [ -r "$k/modules.dep" ]; then awk -v h="$H" -v d="$k" "$mods" "$H/proc/modules" "$k/modules.dep" 2>/dev/null; fi
} | awk -v h="$H" -v m="$M" "$common$want" | sort -u)
# Every line of what follows is: hash, package, installed, path, module.
add=$(cat <<"AWK"
substr($0, 1, 1) == "=" && !begun { split(substr($0, 2), x, "\t"); is[x[1]] = 1; mod[x[1]] = x[2]; next }
$0 == "@" && !begun { begun = 1; next }
function add(h, pkg, at, p) {
  p = norm(p)
  if ((p in is) && at ~ /^[0-9]+$/ && h ~ /^[0-9a-f]+$/ && pkg ~ /^[A-Za-z0-9+._-]+$/) print h "\t" pkg "\t" at "\t" p "\t" mod[p]
}
AWK
)
dpkg=$(cat <<"AWK"
!begun {
  split($0, x, " "); f = x[2]; sub(/.*\//, "", f); sub(/\.list$/, "", f); sub(/:.*/, "", f)
  if (x[1] > at[f]) at[f] = x[1]
  next
}
FILENAME ~ /\/status$/ {
  if ($0 ~ /^Package: /) { pkg = substr($0, 10); in_ = 0; there = 0 }
  else if ($0 ~ /^Status: .* installed$/) there = 1
  else if ($0 ~ /^Conffiles:/) in_ = there
  else if (in_ && $0 ~ /^ \//) { split($0, x, " "); if (length(x[2]) == 32) add(x[2], pkg, at[pkg], x[1]) }
  else in_ = 0
  next
}
FNR == 1 { pkg = FILENAME; sub(/.*\//, "", pkg); sub(/\.md5sums$/, "", pkg); sub(/:.*/, "", pkg) }
length($1) == 32 { p = substr($0, 35); sub(/^\.?\//, "", p); add($1, pkg, at[pkg], "/" p) }
AWK
)
rpm=$(cat <<"AWK"
{ n = split($0, x, "\t"); if (n == 4) add(x[1], x[3], x[2], x[4]) }
AWK
)
L=
if [ -d "$H/var/lib/dpkg/info" ] && [ -s "$H/var/lib/dpkg/status" ]; then
  L=$({ printf "%s\n" "$C"; find "$H/var/lib/dpkg/info/" -maxdepth 1 -name "*.list" -exec stat -c "%Y %n" {} + 2>/dev/null; printf "@\n"; } |
    awk -v m="$M" "$common$add
$dpkg" - "$H"/var/lib/dpkg/info/*.md5sums "$H/var/lib/dpkg/status" 2>/dev/null | sort -u)
elif [ -f "$H/lib/apk/db/installed" ]; then
  printf "#SKIP times\n#END\n"; exit 0
elif command -v rpm >/dev/null 2>&1; then
  L=$({ printf "%s\n@\n" "$C"; low rpm -qa --qf "[%{FILEDIGESTS}\t%{=INSTALLTIME}\t%{=NAME}\t%{FILENAMES}\n]" 2>/dev/null; } | awk -v m="$M" "$common$add
$rpm" | sort -u)
else
  printf "#SKIP nodb\n#END\n"; exit 0
fi
join=$(cat <<"AWK"
$0 == "@" { begun = 1; next }
!begun { h1 = $0; sub(/ .*/, "", h1); p = $0; sub(/^[0-9a-f]+  /, "", p); got[substr(p, length(h) + 1) " " h1] = 1; next }
{ split($0, x, "\t"); if ((x[4] " " x[1]) in got) print "own\t" x[4] "\t" x[2] "\t" x[3] "\t" x[5] }
AWK
)
{
  for k in 32:md5sum 64:sha256sum 40:sha1sum; do
    l=$(printf "%s\n" "$L" | awk -F "\t" -v h="$H" -v n="${k%:*}" "length(\$1) == n { print h \$4 }" | sort -u)
    # The paths have no spaces or quotes (see plain), so xargs keeps them whole.
    if [ -n "$l" ] && ! spent; then printf "%s\n" "$l" | low xargs "${k#*:}" 2>/dev/null; fi
  done
  printf "@\n%s\n" "$L"
} | awk -v h="$H" "$join" | sort -u | head -n 20000
if spent; then printf "#CAP time\n"; fi
printf "#END\n"
`

// FileOwners lists which packages put the files there that Driftkey reports as
// new, for files that are still what the package holds.
func FileOwners() Command {
	return script("file-owners", ownersScript, true)
}
