package transport

// strayScript lists what no package installed in the system's own folders: in
// the bin and sbin folders below / and /usr (not /usr/local) and in those of
// PAM modules. One tab-separated line each:
//
//	stray  path  real-path  taken  size  mtime  ctime  uid  mode  sha256  kind
//
// where taken is 1 when a package did install the name, but as a link that now
// ends elsewhere, or that is a file now (real-path is then path). kind is elf,
// script, other, big (not read), folder, or odd for what is no regular file.
// "#OK <n>" counts the names looked at; the other "#" lines are those of
// packagesScript. PAM modules, taken names and those of GuardPrograms
// come first and are not subject to the limit of 100; hidden names are next.
//
// Links to a packaged file are fine wherever they came from; that covers
// /etc/alternatives. packagesScript compares the files they lead to. A link of
// a package's own that was pointed at another packaged file is not noticed.
const strayScript = packageSetup + packageFuncs + `
B=; if [ -L "$H/usr/sbin" ] && [ "$(readlink -f "$H/usr/sbin")" = "$(readlink -f "$H/usr/bin")" ]; then B=1; fi
own=$(cat <<"AWK"
function norm(p,  d) {
  d = substr(p, 2); sub(/\/.*/, "", d)
  if (index(m " ", " " d " ")) p = "/usr" p
  if (b) sub(/^\/usr\/sbin\//, "/usr/bin/", p)
  return p
}
!ready && $0 == "=" { ready = 1; next }
!ready { n++; path[n] = $1; real[n] = $2; type[n] = $3; need[norm($1)] = 1; need[norm($2)] = 1; next }
$0 == "=FAIL" { fail = 1; next }
AWK
)
# The lists of files, the diversions, and the hashes, with "@" before the
# name of the file they are from. Files of a package with hashes have one;
# links do not.
dpkg=$(cat <<"AWK"
$0 == "==" { part++; next }
substr($0, 1, 1) == "@" { pkg = $0; sub(/.*\//, "", pkg); sub(/\.[a-z0-9]*$/, "", pkg); if (part == 2) sums[pkg] = 1; next }
!part { lines++; p = norm($0); if (p in need) { has[p] = 1; by[p] = by[p] pkg "\n" }; next }
part == 1 { k = (k + 1) % 3; if (k == 1) from = norm($0); else if (k == 2) to[from] = norm($0); else div[from] = $0; next }
{ p = substr($0, 35); sub(/^\.?\//, "", p); p = norm("/" p); if (p in need || p in to) hash[p] = 1; q = pkg; sub(/:.*/, "", q); if ((p in to) && q != div[p]) other[p] = 1 }
function setup(  f, p, i, c, l) {
  for (f in to) if (f in other) moved[to[f]] = 1; else if (to[f] in need) linkto[to[f]] = 1
  for (p in moved) has[p] = 1
  for (p in by) if (!(p in hash) && !(p in to)) {
    c = split(by[p], l, "\n"); waslink[p] = 1
    for (i = 1; i < c; i++) if (!(l[i] in sums)) delete waslink[p]
  }
}
AWK
)
apk=$(cat <<"AWK"
/^F:/ { dir = substr($0, 3); p = norm("/" dir); if (p in need) has[p] = 1 }
/^R:/ { lines++; p = norm("/" dir "/" substr($0, 3)); if (p in need) has[p] = 1 }
function setup() { }
AWK
)
rpm=$(cat <<"AWK"
{
  lines++; p = norm($3)
  if (p in need) {
    has[p] = 1
    if (int($1 / 64) % 2) free[p] = 1
    else if ($2 != "") waslink[p] = 1
    else file[p] = 1
  }
}
function setup(  p) { for (p in file) delete waslink[p]; for (p in free) delete waslink[p] }
AWK
)
last=$(cat <<"AWK"
END {
  if (fail || !lines) { print "0\tfail"; exit }
  setup()
  for (i = 1; i <= n; i++) {
    p = norm(path[i]); r = norm(real[i]); t = 0
    if (type[i] == "l" && (p in linkto)) has[p] = 1
    if (type[i] == "f" && (p in waslink)) t = 1
    else if (r in has) continue
    else if ((p in has) && !(p in free)) t = 1
    f = path[i]; sub(/.*\//, "", f)
    first = t || path[i] ~ /\/security\// || index("|` + GuardPrograms + `|", "|" f "|")
    print (first ? 1 : substr(f, 1, 1) == "." ? 1.5 : 2) "\t" t "\t" path[i] "\t" real[i]
  }
}
AWK
)

if ! { command -v awk && command -v sort && command -v stat && command -v readlink && command -v sha256sum; } >/dev/null 2>&1; then
  printf "#SKIP tools\n#END\n"; exit 0
fi
D=$(date +%s)
S=$(stamp)
K=
if [ -d "$H/var/lib/dpkg/info" ] && [ -s "$H/var/lib/dpkg/status" ]; then K=dpkg
elif [ -f "$H/lib/apk/db/installed" ]; then K=apk
elif command -v rpm >/dev/null 2>&1; then K=rpm
fi
if [ -z "$K" ]; then printf "#SKIP nodb\n#END\n"; exit 0; fi

# one prints file $1, where it ends, and whether it is a link (l), a file (f),
# a folder (d) or something else (o). Names with control characters are
# cleaned here, so they match no package and are listed. With $2 the folder
# itself is a link and every file in it is followed.
one() {
  if [ -L "$1" ]; then
    if [ -d "$1" ] || ! [ -e "$1" ]; then return; fi
    y=l
  elif [ -f "$1" ]; then y=f
  elif [ -d "$1" ]; then y=d
  elif [ -e "$1" ]; then y=o
  else return
  fi
  v=${1#"$H"}; c; p=$v
  if [ "$y" = l ] || [ -n "$2" ]; then v=$(readlink -f "$1" 2>/dev/null); v=${v#"$H"}; c; fi
  printf "%s\t%s\t%s\n" "$p" "$v" "$y"
}
# folder looks into folder $1, unless it leads to one that is looked at
# anyway, as /bin does on most systems.
folder() {
  a=
  if [ -L "$1" ]; then
    a=1; q=$(readlink -f "$1")
    for x in usr/bin usr/sbin usr/lib usr/lib64 lib lib64; do
      for z in "$H/$x" "$H/$x/security"; do
        if ! [ -L "$z" ] && [ "$q" = "$z" ]; then return; fi
      done
    done
  fi
  for f in "$1"/* "$1"/.[!.]* "$1"/..?*; do one "$f" "$a"; done
}
have() {
  for d in usr/bin usr/sbin bin sbin; do folder "$H/$d"; done
  for l in usr/lib usr/lib64 lib lib64; do
    if [ -L "$H/$l" ]; then continue; fi
    for d in "$H/$l/security" "$H/$l"/*-linux-*/security; do folder "$d"; done
  done
}
A=$(have)
names() { awk "FNR == 1 { print \"@\" FILENAME } { print }" "$@" 2>/dev/null; }
db() {
  case $K in
    dpkg)
      names "$H"/var/lib/dpkg/info/*.list; printf "==\n"
      cat "$H/var/lib/dpkg/diversions" 2>/dev/null; printf "==\n"
      names "$H"/var/lib/dpkg/info/*.md5sums;;
    apk) cat "$H/lib/apk/db/installed" 2>/dev/null;;
    rpm) low rpm -qa --qf "[%{FILEFLAGS}\t%{FILELINKTOS}\t%{FILENAMES}\n]" 2>/dev/null || printf "=FAIL\n";;
  esac
}
case $K in dpkg) mid=$dpkg;; apk) mid=$apk;; rpm) mid=$rpm;; esac
O=$({ printf "%s\n" "$A"; printf "=\n"; db; } | awk -F "\t" -v m="$M" -v b="$B" "$own
$mid
$last" | sort -t "$T" -k1,1n -k3,3)
case $O in "0${T}fail"*) printf "#SKIP format\n#END\n"; exit 0;; esac
printf "#OK %s\n" "$(($(printf "%s\n" "$A" | wc -l)))"
if [ -n "$O" ]; then
  # Size and change time too, for names that xargs can pass on whole.
  x=$({ printf "%s\n" "$O"; printf "%s\n" "$O" | awk -F "\t" -v h="$H" "\$3 !~ /[^A-Za-z0-9_.\/+-]/ { print h \$3 }" | xargs stat -L -c "%n %s %Z" 2>/dev/null; } | sha256sum)
  printf "#SET %s %s\n" "$(($(printf "%s\n" "$O" | wc -l)))" "${x%% *}"
fi

W=; busy; Q=
now=$(date +%s)
printf "%s\n" "$O" | {
  i=0; j=0
  while IFS=$T read -r rank t p r; do
    if [ -z "$p" ]; then continue; fi
    set -- $(stat -L -c "%s %Y %Z %u %a" "$H$p" 2>/dev/null)
    # A name with control characters cannot be looked at by its cleaned name.
    if [ "$#" != 5 ]; then set -- 0 0 0 -1 0; fi
    if [ "$W" = db ] || { [ "$W" = run ] && [ "$rank" != 1 ]; }; then
      age=$((now - $3))
      if [ "$age" -ge 0 ] && [ "$age" -lt 900 ]; then Q=1; continue; fi
    fi
    if [ "$rank" != 1 ]; then
      i=$((i+1))
      if [ "$i" -gt 100 ]; then printf "#CAP changed\n"; break; fi
    elif [ "$j" -ge 400 ] || spent; then printf "#CAP changed\n"; break
    else j=$((j+1))
    fi
    x=; k=odd
    if [ -d "$H$p" ]; then k=folder
    elif [ -f "$H$p" ]; then
      k=other
      if [ "$1" -ge 2147483648 ]; then k=big
      else hash "$H$p"
      fi
    fi
    printf "stray\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n" "$p" "$r" "$t" "$1" "$2" "$3" "$4" "$5" "$x" "$k"
  done
  if [ -n "$Q" ]; then printf "#CAP busy\n"; fi
}
printf "#END\n"
`

// StrayPrograms lists programs in the system's own folders that no package
// installed.
func StrayPrograms() Command {
	return script("stray-programs", strayScript, true)
}
