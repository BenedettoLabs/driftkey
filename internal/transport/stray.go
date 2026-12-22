package transport

// strayScript lists programs in the system's own folders that no package
// installed: files, and links that end at such a file, in the bin and sbin
// folders below / and /usr (not /usr/local), and PAM modules. One
// tab-separated line each:
//
//	stray  path  real-path  taken  size  mtime  ctime  uid  mode  sha256  kind
//
// where taken is 1 when a package did install the name, as a link that now
// ends elsewhere, and kind is elf, script, other or big (not read). "#OK <n>"
// counts the names looked at; the other "#" lines are those of packagesScript.
// PAM modules and taken names come first and are always listed.
//
// Links to a packaged file are fine wherever they came from; that covers
// /etc/alternatives. A link of a package's own that was pointed at another
// packaged file is therefore not noticed.
const strayScript = packageSetup + packageFuncs + `
if [ -L "$H/usr/sbin" ]; then B=1; else B=; fi
own=$(cat <<"AWK"
function norm(p,  d) {
  d = substr(p, 2); sub(/\/.*/, "", d)
  if (index(m " ", " " d " ")) p = "/usr" p
  if (b) sub(/^\/usr\/sbin\//, "/usr/bin/", p)
  return p
}
function owned(p) { p = norm(p); if (p in need) { has[p] = 1 } }
!ready && $0 == "=" { ready = 1; next }
!ready {
  # An awk that splits at tabs gives: path, real path.
  n++; path[n] = $1; real[n] = $2; need[norm($1)] = 1; need[norm($2)] = 1
  next
}
AWK
)
dpkg=$(cat <<"AWK"
!div && $0 == "==" { div = 1; next }
!div { owned($0); next }
{
  k = (k + 1) % 3
  if (k == 1) from = $0
  else if (k == 2) to[from] = $0
}
END { for (f in to) if (norm(f) in has) moved[norm(to[f])] = 1; for (p in moved) has[p] = 1 }
AWK
)
apk=$(cat <<"AWK"
/^F:/ { dir = substr($0, 3) }
/^R:/ { owned("/" dir "/" substr($0, 3)) }
AWK
)
last=$(cat <<"AWK"
END {
  for (i = 1; i <= n; i++) {
    if (norm(real[i]) in has) continue
    t = (norm(path[i]) in has) ? 1 : 0
    print ((t || path[i] ~ /\/security\//) ? 1 : 2) "\t" t "\t" path[i] "\t" real[i]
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

# one prints file $1 and where it ends, if it is a file. Names with control
# characters are cleaned here, so they match no package and are listed.
one() {
  if [ -d "$1" ] || ! [ -e "$1" ]; then return; fi
  v=${1#"$H"}; c; p=$v; v=$p
  if [ -L "$1" ]; then v=$(readlink -f "$1" 2>/dev/null); v=${v#"$H"}; c; fi
  printf "%s\t%s\n" "$p" "$v"
}
have() {
  for d in usr/bin usr/sbin bin sbin; do
    if [ -L "$H/$d" ]; then continue; fi
    for f in "$H/$d"/* "$H/$d"/.[!.]*; do one "$f"; done
  done
  for l in usr/lib usr/lib64 lib lib64; do
    if [ -L "$H/$l" ]; then continue; fi
    for f in "$H/$l"/security/pam_*.so "$H/$l"/*-linux-*/security/pam_*.so; do one "$f"; done
  done
}
A=$(have)
db() {
  case $K in
    dpkg)
      cat "$H"/var/lib/dpkg/info/*.list 2>/dev/null
      printf "==\n"
      cat "$H/var/lib/dpkg/diversions" 2>/dev/null;;
    apk) cat "$H/lib/apk/db/installed" 2>/dev/null;;
    rpm) low rpm -qa --qf "[%{FILENAMES}\n]" 2>/dev/null;;
  esac
}
case $K in dpkg) mid=$dpkg;; apk) mid=$apk;; rpm) mid="{ owned(\$0) }";; esac
O=$({ printf "%s\n" "$A"; printf "=\n"; db; } | awk -F "\t" -v m="$M" -v b="$B" "$own
$mid
$last" | sort -t "$T" -k1,1n -k3,3)
n=$(printf "%s\n" "$A" | wc -l)
u=$(printf "%s\n" "$O" | wc -l)
# No system has only its own programs: the list of files was not read.
if [ "$((n))" -gt 20 ] && [ "$((u * 10))" -gt "$((n * 9))" ]; then printf "#SKIP format\n#END\n"; exit 0; fi
printf "#OK %s\n" "$((n))"
if [ -n "$O" ]; then
  x=$(printf "%s\n" "$O" | sha256sum); printf "#SET %s %s\n" "$((u))" "${x%% *}"
fi

W=; busy; Q=
now=$(date +%s)
printf "%s\n" "$O" | {
  i=0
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
    fi
    x=; k=other
    if [ -f "$H$p" ]; then
      if [ "$1" -ge 2147483648 ]; then k=big
      else
        if ! spent; then x=$(low sha256sum < "$H$p" 2>/dev/null); fi
        case $(head -c 4 "$H$p" 2>/dev/null | od -An -tx1 | tr -d " \n") in
          7f454c46) k=elf;;
          2321*) k=script;;
        esac
      fi
    fi
    printf "stray\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n" "$p" "$r" "$t" "$1" "$2" "$3" "$4" "$5" "${x%% *}" "$k"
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
