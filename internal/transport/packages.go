package transport

// packagesScript compares installed programs and libraries with the hashes in
// the host's own package database (dpkg, rpm or apk). It writes nothing and
// runs at low priority. One tab-separated line per file that differs:
//
//	changed  path  real-path  package  moved-to  size  mtime  ctime  uid  mode  sha256  kind
//
// where kind is elf, script or other, and moved-to is set when someone told
// dpkg by hand to keep the package's own file elsewhere. "#OK <n>" counts the
// files that match, "#SKIP <reason>" says why nothing was compared, "#CAP
// <what>" that a limit was hit, and "#END" comes last.
//
// Compared are the files in the bin and sbin folders, also those below
// /usr/lib, PAM modules, the programs of systemd, OpenSSH and sudo,
// /usr/libexec, and shared libraries; programs first, in case the time runs out. A path owned by two
// packages is fine when it matches either. Missing files are not reported.
//
// The hashes come from the host, so someone with root can change them too.
const packagesScript = cfunc + `LC_ALL=C; export LC_ALL
T=$(printf "\t")
M=
for d in bin sbin lib lib32 lib64 libx32; do if [ -L "/$d" ]; then M="$M $d"; fi; done

# Each line of the list is: rank, hash, package, path.
common=$(cat <<"AWK"
function norm(p,  d) {
  d = substr(p, 2); sub(/\/.*/, "", d)
  return index(m " ", " " d " ") ? "/usr" p : p
}
function rank(p) {
  if (p ~ /[\001-\037\\]/) return 0
  if (p ~ /^(\/usr)?\/s?bin\/[^\/]+$/) return 1
  if (p ~ /\/security\/pam_[^\/]*\.so$/) return 1
  if (p ~ /^(\/usr)?\/lib(exec)?\/(systemd|openssh|sudo)\/[^\/]+$/) return 1
  if (p ~ /^(\/usr)?\/lib\/systemd\/(system|user)-[a-z-]+\/[^\/]+$/) return 1
  if (p ~ /^\/usr\/lib(64)?\/(.*\/)?s?bin\//) return 1
  if (p ~ /^(\/usr)?\/lib(32|64|x32)?\/.*\.so(\.[0-9.]+)?$/) return 2
  if (p ~ /^\/usr\/libexec\//) return 2
  return 0
}
function add(h, pkg, p,  r) {
  r = rank(p)
  if (r && h ~ /^[0-9a-f]+$/) print r "\t" h "\t" pkg "\t" p
}
AWK
)
dpkg=$(cat <<"AWK"
FILENAME ~ /\/diversions$/ {
  if (FNR % 3 == 1) from = norm($0)
  else if (FNR % 3 == 2) to = norm($0)
  else {
    moved[from] = to; by[from] = $0
    if ($0 == ":" && rank(from)) print "0\t-\t" to "\t" from
  }
  next
}
FNR == 1 { pkg = FILENAME; sub(/.*\//, "", pkg); sub(/\.md5sums$/, "", pkg); sub(/:.*/, "", pkg) }
{
  p = substr($0, 35); sub(/^\.?\//, "", p); p = norm("/" p)
  if ((p in moved) && by[p] != pkg) p = moved[p]
  if (length($1) == 32) add($1, pkg, p)
}
AWK
)
rpm=$(cat <<"AWK"
BEGIN { FS = "\t" }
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
/^#RC / {
  if ($2 == 124 || $2 == 137 || $2 == 143) late = 1
  if ($2 == 126 || $2 == 127) print "#SKIP tools"
  next
}
/: OK$/ { p = substr($0, 1, length($0) - 4); if (!(p in ok)) n++; ok[p] = 1; next }
/: FAILED$/ { bad[substr($0, 1, length($0) - 8)] = 1 }
END {
  print "#OK " n + 0
  if (late) print "#CAP time"
  for (p in bad) if (!(p in ok)) print "bad\t" p
}
AWK
)

# stamp changes when packages are installed or removed.
stamp() {
  stat -c "%n %Y %Z" /var/lib/dpkg/info /var/lib/dpkg/status /lib/apk/db/installed \
    /var/lib/rpm/Packages /var/lib/rpm/Packages.db /var/lib/rpm/rpmdb.sqlite \
    /usr/lib/sysimage/rpm/Packages.db /usr/lib/sysimage/rpm/rpmdb.sqlite 2>/dev/null
}
busy() {
  if [ "$(stamp)" != "$S" ]; then return 0; fi
  for d in /proc/[0-9]*; do
    n=; read -r n 2>/dev/null < "$d/comm"
    case $n in dpkg|rpm|dnf|dnf5|yum|microdnf|zypper|apk) return 0;; esac
  done
  return 1
}

if ! { command -v awk && command -v sort && command -v stat && command -v sha256sum; } >/dev/null 2>&1; then
  printf "#SKIP tools\n#END\n"; exit 0
fi
S=$(stamp)
K=; L=
if [ -d /var/lib/dpkg/info ] && [ -s /var/lib/dpkg/status ]; then
  K=dpkg
  set -- /var/lib/dpkg/info/*.md5sums
  if [ -f /var/lib/dpkg/diversions ]; then set -- /var/lib/dpkg/diversions "$@"; fi
  L=$(awk -v m="$M" "$common$dpkg" "$@" 2>/dev/null | sort -u)
elif [ -f /lib/apk/db/installed ]; then
  K=apk
  L=$(awk -v m="$M" "$common$apk" /lib/apk/db/installed 2>/dev/null | sort -u)
elif command -v rpm >/dev/null 2>&1; then
  K=rpm
  L=$(rpm -qa --qf "[%{FILEDIGESTS}\t%{FILEVERIFYFLAGS}\t%{FILEFLAGS}\t%{=NAME}\t%{FILENAMES}\n]" 2>/dev/null | awk -v m="$M" "$common$rpm" | sort -u)
fi
if [ -z "$K" ]; then printf "#SKIP nodb\n#END\n"; exit 0; fi
if [ -z "$L" ]; then printf "#SKIP format\n#END\n"; exit 0; fi

N=
if command -v timeout >/dev/null 2>&1; then N="timeout 30"; fi
if command -v nice >/dev/null 2>&1; then N="$N nice -n 19"; fi
if command -v ionice >/dev/null 2>&1; then N="$N ionice -c 2 -n 7"; fi
B=$(for k in 32:md5sum 64:sha256sum 40:sha1sum; do
  l=$(printf "%s\n" "$L" | awk -F "\t" -v n="${k%:*}" "\$1 > 0 && length(\$2) == n { print \$2 \"  \" \$4 }")
  if [ -z "$l" ]; then continue; fi
  printf "%s\n" "$l" | { $N "${k#*:}" -c - 2>/dev/null; printf "#RC %s\n" "$?"; }
done | awk "$join")
B="$B
$(printf "%s\n" "$L" | awk -F "\t" "\$1 == 0 { print \"moved\\t\" \$4 \"\\t\" \$3 }")"

O=$(printf "%s\n" "$B" | sort | {
  i=0
  while IFS=$T read -r a p to; do
    case $a in
      ("") continue;;
      ("#"*) printf "%s\n" "$a"; continue;;
    esac
    pkg=; h=
    if [ "$a" = bad ]; then
      pkg=$(printf "%s\n" "$L" | awk -F "\t" -v p="$p" "\$4 == p { print \$2 \" \" \$3; exit }")
      h=${pkg%% *}; pkg=${pkg#* }
    fi
    if [ "$K" = apk ] && [ -L "$p" ]; then
      # apk keeps the hash of where a link points.
      l=$(readlink "$p"; printf x); l=${l%x}; l=${l%?}
      x=$(printf %s "$l" | sha1sum); if [ "${x%% *}" = "$h" ]; then continue; fi
    fi
    if ! [ -f "$p" ]; then continue; fi
    i=$((i+1))
    if [ "$i" -gt 100 ]; then printf "#CAP changed\n"; break; fi
    set -- $(stat -L -c "%s %Y %Z %u %a" "$p" 2>/dev/null)
    x=$(sha256sum < "$p" 2>/dev/null)
    case $(head -c 4 "$p" 2>/dev/null | od -An -tx1 | tr -d " \n") in
      (7f454c46) k=elf;;
      (2321*) k=script;;
      (*) k=other;;
    esac
    v=$(readlink -f "$p" 2>/dev/null); c; r=$v
    v=$p; c; p=$v
    v=$pkg; c; pkg=$v
    v=$to; c
    printf "changed\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n" "$p" "$r" "$pkg" "$v" "$1" "$2" "$3" "$4" "$5" "${x%% *}" "$k"
  done
})
case $O in
  *"changed$T"*) if busy; then O="#SKIP busy"; fi;;
esac
printf "%s\n#END\n" "$O"
`

// ChangedPrograms lists installed programs and libraries that differ from
// what their package holds.
func ChangedPrograms() Command {
	return script("changed-programs", packagesScript, true)
}
