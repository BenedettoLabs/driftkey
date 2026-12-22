package transport

// Fixed POSIX sh scripts run on the target as `sh -c <script>`. They are Go
// constants: nothing from the target or from Driftkey's configuration is ever
// interpolated into them, and every one is read-only. They avoid single
// quotes so the quoted command line stays easy to read in logs.
//
// Output is untrusted. Free-text values are stripped of control characters
// (tabs and newlines included) so one value cannot forge a field or a
// record. Scripts that dump whole files frame them with a header line that
// starts with a nonce the target generates per run (read from the kernel's
// uuid source), so file content cannot forge a header either.

// cfunc defines c, which replaces control characters in $v with spaces.
const cfunc = `
c() { case $v in *[[:cntrl:]]*) v=$(printf %s "$v" | tr "[:cntrl:]" " ");; esac; }
`

// prelude defines c, which replaces control characters in $v with spaces,
// and prints the framing nonce as the first output line.
const prelude = cfunc + `
IFS= read -r U 2>/dev/null < /proc/sys/kernel/random/uuid || U=$$.$(date +%s)
M=DK$U
printf "DKMARK %s\n" "$M"
`

// processesScript prints one tab-separated line per process:
//
//	pid ppid uid comm exe cwd fd0 fd1 fd2 cmdline [replaced]
//
// The last field is added when the program file was removed but a file is at
// its path again, as after a package update. A descriptor on a local (Unix)
// socket, such as a service's line to the system log, reads "unix:[inode]", so
// that "socket:[inode]" is left for network sockets.
//
// followed by a final "#END" line so a cut-off run is detectable. It skips
// its own shell and any process that vanishes while being read.
const processesScript = cfunc + `l() {
  case $v in "socket:["*"]") n=${v#socket:?}; n=${n%?}
    if awk -v n="$n" "\$7 == n { f = 1; exit } END { exit !f }" "$d/net/unix" 2>/dev/null; then v="unix:[$n]"; fi;;
  esac
}
for d in /proc/[0-9]*; do
  p=${d#/proc/}
  if [ "$p" = "$$" ]; then continue; fi
  ppid=; uid=
  while read -r k v; do
    case $k in
      PPid:) ppid=$v;;
      Uid:) uid=${v%%[[:space:]]*};;
    esac
  done 2>/dev/null < "$d/status" || continue
  comm=; IFS= read -r comm 2>/dev/null < "$d/comm"
  v=$comm; c; comm=$v
  v=$(readlink "$d/exe" 2>/dev/null); c; exe=$v
  v=$(readlink "$d/cwd" 2>/dev/null); c; cwd=$v
  v=$(readlink "$d/fd/0" 2>/dev/null); c; l; f0=$v
  v=$(readlink "$d/fd/1" 2>/dev/null); c; l; f1=$v
  v=$(readlink "$d/fd/2" 2>/dev/null); c; l; f2=$v
  v=$(tr "[:cntrl:]" " " 2>/dev/null < "$d/cmdline" | head -c 4096)
  r=
  case $exe in
    *" (deleted)") if [ -f "$d/root${exe%" (deleted)"}" ]; then r="\treplaced"; fi;;
  esac
  printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s%b\n" "$p" "$ppid" "$uid" "$comm" "$exe" "$cwd" "$f0" "$f1" "$f2" "$v" "$r"
done
printf "#END\n"
`

// procmemScript prints what is odd about each process's memory and
// environment, one tab-separated line each:
//
//	traced   pid  tracer-pid  tracer-name
//	library  pid  flags       path   (an executable file mapping that is deleted, in a temporary or hidden folder, or from memory;
//	                                 deleted system libraries are left out, they are what a package update leaves)
//	preload  pid  variable    value  (LD_PRELOAD or LD_AUDIT in the process's own environment)
//
// followed by "#END". Only these lines leave the host: the rest of a process's
// environment is read here and dropped, because it can hold secrets. A system
// without awk prints "#NOAWK" and skips the library lines.
const procmemScript = cfunc + `prog=$(cat <<"AWK"
{
  path = $6
  for (i = 7; i <= NF; i++) path = path " " $i
  if (substr(path, 1, 1) != "/" || substr($2, 3, 1) != "x" || path == exe) next
  if (path ~ /^\/(SYSV|anon_hugepage|dev\/zero|drm)/) next
  f = ""
  if (path ~ /^\/memfd:/) f = "memfd"
  else if (path ~ /^\/(tmp|var\/tmp|dev\/shm)\//) f = "temp"
  else if (path ~ /\/\.[^\/.]|\/\.\.[^\/]/) f = "hidden"
  if (path ~ / \(deleted\)$/) f = (f == "" ? "deleted" : f ",deleted")
  if (f == "deleted" && path ~ /^\/(usr|lib)/) next
  if (f == "" || seen[path]++ || ++n > 20) next
  printf "library\t%s\t%s\t%s\n", pid, f, path
}
AWK
)
awk=1
command -v awk >/dev/null 2>&1 || { awk=; printf "#NOAWK\n"; }
for d in /proc/[0-9]*; do
  p=${d#/proc/}
  if [ "$p" = "$$" ]; then continue; fi
  t=0
  while read -r k v; do
    case $k in
      TracerPid:) t=$v;;
    esac
  done 2>/dev/null < "$d/status" || continue
  case $t in
    0|"") ;;
    *[!0-9]*) ;;
    *) tc=; IFS= read -r tc 2>/dev/null < "/proc/$t/comm"; v=$tc; c; printf "traced\t%s\t%s\t%s\n" "$p" "$t" "$v";;
  esac
  if [ -n "$awk" ]; then
    v=$(readlink "$d/exe" 2>/dev/null); c
    awk -v pid="$p" -v exe="$v" -v n=0 "$prog" "$d/maps" 2>/dev/null | head -n 20
  fi
  tr "\0" "\n" 2>/dev/null < "$d/environ" | while IFS= read -r l; do
    case $l in
      LD_PRELOAD=*|LD_AUDIT=*) k=${l%%=*}; v=${l#*=}; c; printf "preload\t%s\t%s\t%s\n" "$p" "$k" "$v";;
    esac
  done
done
printf "#END\n"
`

// socketsScript lists TCP and UDP sockets with ss. Old ss has no -H (its
// header line is skipped by the parser), and minimal systems have only
// netstat.
const socketsScript = `
PATH=$PATH:/usr/sbin:/sbin
if command -v ss >/dev/null 2>&1; then
  ss -H -tunap 2>/dev/null || ss -tunap
else
  netstat -tunap
fi
`

// cronScript prints each crontab file under a "<nonce> FILE <path>" header.
const cronScript = prelude + `
# User crontabs: Debian uses crontabs/, SUSE tabs/, Red Hat and Arch the
# spool directory itself, and BusyBox /etc/crontabs.
for f in /etc/crontab /etc/cron.d/* /var/spool/cron/* /var/spool/cron/crontabs/* /var/spool/cron/tabs/* /etc/crontabs/*; do
  # Some systems link these folders together; print each file once.
  r=$(readlink -f "$f" 2>/dev/null) || r=$f
  case "$seen" in *"|$r|"*) continue ;; esac
  seen="$seen|$r|"
  [ -f "$f" ] || continue
  v=$f; c
  printf "%s FILE %s\n" "$M" "$v"
  head -c 65536 "$f" 2>/dev/null
  printf "\n"
done
exit 0
`

// systemdScript prints each unit and drop-in file under a "<nonce> FILE
// <path>" header, followed by a Link=<resolved target> line when it is a
// symlink, a "Cmd=ExecX=<command>" line for each Exec line (continued lines
// joined, spaces around "=" removed) and, for service and timer files in admin
// and user folders, the ExecStart= lines as written. Generators are listed with
// a hash of their content. A "#CUT" header says that a folder had too many
// files, "#NOAWK" that the Exec lines could not be read.
// Directories that resolve to the same place (/lib -> /usr/lib) are read once.
// Symlinked units count only at the top level of a directory, so the enablement
// links in *.wants/ do not list every unit twice; real files count at any
// depth up to two, so a unit planted in a wants directory is still seen.
// Drop-ins in packaged folders are listed only when they have Exec lines.
const systemdScript = prelude + `
prog=$(cat <<"AWK"
function emit() {
  c = 0
  sub(/^[ \t]+/, "", l)
  sub(/[ \t]*=[ \t]*/, "=", l)
  sub(/[ \t]+$/, "", l)
  gsub(/[\001-\037\177]/, " ", l)
  if (l ~ /^Exec[A-Za-z]*=$/) return
  printf "Cmd=%s\n", substr(l, 1, 2049)
  if (++n > 32) exit
}
{ sub(/\r$/, "") }
c {
  if ($0 ~ /^[ \t]*[#;]/) next
  sub(/^[ \t]+/, "")
  if (length(l) < 2100) l = l " " $0
  if ($0 !~ /\\$/) { emit(); next }
  sub(/\\$/, "", l)
  next
}
/^[ \t]*Exec(Start|StartPre|StartPost|Condition|Reload|Stop|StopPost)[ \t]*=/ {
  l = $0
  if (l ~ /\\$/) { sub(/\\$/, "", l); c = 1; next }
  emit()
}
END { if (c) emit() }
AWK
)
awk=1
command -v awk >/dev/null 2>&1 || { awk=; printf "%s FILE #NOAWK\n" "$M"; }
seen=
for d in /etc/systemd/system /lib/systemd/system /usr/lib/systemd/system /run/systemd/system /root/.config/systemd/user /home/*/.config/systemd/user /etc/systemd/user /lib/systemd/user /usr/lib/systemd/user; do
  [ -d "$d" ] || continue
  r=$(readlink -f "$d" 2>/dev/null) || r=$d
  case "|$seen|" in *"|$r|"*) continue;; esac
  seen="$seen|$r"
  case $d in /etc/systemd/system|/root/*|/home/*) ex=1;; *) ex=;; esac
  case $d in /lib/*|/usr/lib/*) pk=1;; *) pk=;; esac
  { find "$d" -maxdepth 2 -type f \( -name "*.service" -o -name "*.timer" -o -name "*.socket" -o -name "*.path" \)
    find "$d" -maxdepth 1 -type l \( -name "*.service" -o -name "*.timer" -o -name "*.socket" -o -name "*.path" \)
    find "$d" -maxdepth 2 \( -type f -o -type l \) -name "*.conf"
  } 2>/dev/null | { n=0; while IFS= read -r f; do
    drop=
    case $f in
      *.conf)
        p=${f%/*}; p=${p##*/}
        case $p in *.service.d|*.timer.d|*.socket.d|*.path.d|service.d|timer.d|socket.d|path.d) drop=1;; *) continue;; esac;;
    esac
    cmds=
    if [ -n "$awk" ] && [ -f "$f" ]; then cmds=$(LC_ALL=C awk "$prog" "$f" 2>/dev/null); fi
    if [ -n "$drop" ] && [ -n "$pk" ] && [ -z "$cmds" ]; then continue; fi
    n=$((n+1))
    if [ "$n" -gt 5000 ]; then v=$d; c; printf "%s FILE #CUT %s\n" "$M" "$v"; break; fi
    v=$f; c
    printf "%s FILE %s\n" "$M" "$v"
    if [ -L "$f" ]; then
      v=$(readlink -f "$f" 2>/dev/null); c
      printf "Link=%s\n" "$v"
    fi
    if [ -n "$cmds" ]; then printf "%s\n" "$cmds"; fi
    if [ -n "$ex" ] && [ -f "$f" ]; then
      grep -h "^ExecStart=" "$f" 2>/dev/null | head -n 8 | cut -c1-2048
    fi
  done; }
done
# Generators are programs systemd runs as it loads units. These folders are
# normally empty; packaged generators live elsewhere.
for d in /etc/systemd/system-generators /etc/systemd/user-generators /run/systemd/system-generators /run/systemd/user-generators /usr/local/lib/systemd/system-generators /usr/local/lib/systemd/user-generators; do
  [ -d "$d" ] || continue
  find "$d" -maxdepth 1 \( -type f -o -type l \) 2>/dev/null | { n=0; while IFS= read -r f; do
    n=$((n+1))
    if [ "$n" -gt 200 ]; then printf "%s FILE #CUT %s\n" "$M" "$d"; break; fi
    v=$f; c
    printf "%s FILE %s\n" "$M" "$v"
    if [ -L "$f" ]; then
      v=$(readlink -f "$f" 2>/dev/null); c
      printf "Link=%s\n" "$v"
    fi
    if [ -f "$f" ]; then
      h=$(sha256sum "$f" 2>/dev/null); h=${h%% *}
      printf "ExecStart=generator sha256:%s\n" "$h"
    fi
  done; }
done
# Without systemd, services are the scripts in /etc/init.d (SysV, OpenRC).
# Their hash stands in for the start command, so an edit shows as a change.
if [ ! -d /run/systemd/system ]; then
  for f in /etc/init.d/*; do
    [ -f "$f" ] || continue
    v=$f; c
    printf "%s FILE %s\n" "$M" "$v"
    h=$(sha256sum "$f" 2>/dev/null); h=${h%% *}
    printf "ExecStart=init script sha256:%s\n" "$h"
  done
fi
exit 0
`

// authorizedKeysScript prints each account's authorized_keys and
// authorized_keys2 under a "<nonce> FILE <user><TAB><path>" header.
const authorizedKeysScript = prelude + `
seen=
while IFS=: read -r u x uid gid gecos home shell; do
  [ -n "$home" ] || continue
  for n in authorized_keys authorized_keys2; do
    f=$home/.ssh/$n
    [ -f "$f" ] || continue
    case "|$seen|" in *"|$f|"*) continue;; esac
    seen="$seen|$f"
    v=$u; c; hu=$v
    v=$f; c
    printf "%s FILE %s\t%s\n" "$M" "$hu" "$v"
    head -c 65536 "$f" 2>/dev/null
    printf "\n"
  done
done < /etc/passwd
exit 0
`

// watchedFilesScript prints the shell startup files, the dynamic loader's
// preload list and the sudo rules, each under a "<nonce> FILE <path>"
// header. The first line after a header is "#DK <sha256> <bytes>
// <owner>:<mode>", written by the script; then come the file's lines that
// are not blank or comments, at most 60, each cut to 512 bytes.
const watchedFilesScript = prelude + `
for f in /etc/ld.so.preload /etc/sudoers /etc/sudoers.d/* /etc/profile /etc/profile.d/* /etc/bash.bashrc /etc/bashrc /etc/environment /etc/zsh/zshrc /etc/zsh/zshenv /etc/zshrc /etc/zshenv /etc/zprofile /etc/rc.local /etc/rc.d/rc.local /etc/local.d/*.start /root/.bashrc /root/.profile /root/.bash_profile /root/.bash_login /root/.zshrc /home/*/.bashrc /home/*/.profile /home/*/.bash_profile /home/*/.bash_login /home/*/.zshrc; do
  [ -f "$f" ] || continue
  v=$f; c
  printf "%s FILE %s\n" "$M" "$v"
  h=$(sha256sum "$f" 2>/dev/null); h=${h%% *}
  s=$(wc -c < "$f" 2>/dev/null)
  v=$(stat -c %U:%a "$f" 2>/dev/null); c
  printf "#DK %s %s %s\n" "$h" "$s" "$v"
  grep -v "^[[:space:]]*#" "$f" 2>/dev/null | grep -v "^[[:space:]]*$" | head -n 60 | cut -c1-512
done
exit 0
`

// suidScript prints one "<path><TAB><owner>:<mode>" line per set-user-id or
// set-group-id file on the local file systems of the usual program and data
// directories, then "#END". Container image layers are skipped.
const suidScript = cfunc + `
find /usr /bin /sbin /opt /srv /home /root /tmp /var /dev/shm -xdev \( -path /var/lib/docker -o -path /var/lib/containers -o -path /var/lib/lxcfs \) -prune -o -type f \( -perm -4000 -o -perm -2000 \) -print 2>/dev/null | head -n 2000 | while IFS= read -r f; do
  v=$f; c; p=$v
  v=$(stat -c %U:%a "$f" 2>/dev/null); c
  printf "%s\t%s\n" "$p" "$v"
done
printf "#END\n"
`
