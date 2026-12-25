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

// sizefunc defines z, which sets $s to the size of file $1.
const sizefunc = `
z() { s=$(stat -L -c %s "$1" 2>/dev/null) || s=$(wc -c 2>/dev/null < "$1"); s=${s:-0}; }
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
// The kernel's list of Unix sockets holds names that any program chooses, so
// it is not trusted alone. The inodes read as "unix" are looked up at the end
// in the tables of network sockets, which hold only numbers, in this network
// namespace and in those of the processes concerned. Each one found there is
// printed as "#INET <inode>", then "#INETOK" says the lookup finished.
//
// Working directories and descriptors are cut with "..." at the end. A
// command line over 4096 bytes ends with " [cut, sha256 <hash of all of it>]".
// Its arguments are each followed by the byte 037 (octal); other control
// characters in them become spaces.
//
// A process in a container is followed by "#BOX pid cgroup [host]", where "host"
// says that it is in a Kubernetes pod but its root folder is the host's own.
//
// A final "#END" line makes a cut-off run detectable. The script skips its
// own shell and any process that vanishes while being read.
const processesScript = cfunc + `LC_ALL=C; export LC_ALL
u=$(cat <<"AWK"
$7 == n && $1 ~ /^[0-9A-Fa-f]+:$/ && length($2) == 8 && length($3) == 8 && length($4) == 8 && length($5) == 4 && length($6) == 2 && ($2 $3 $4 $5 $6) ~ /^[0-9A-Fa-f]+$/ { f = 1; exit }
END { exit !f }
AWK
)
t=$(cat <<"AWK"
$1 == "i" { w[$2] = 1; next }
$10 in w { print "#INET " $10; delete w[$10] }
END { print "#INETOK" }
AWK
)
I=; P=; S="|$(readlink /proc/self/ns/net 2>/dev/null)|"
l() {
  case $v in "socket:["*"]") ;; *) return;; esac
  n=${v#socket:?}; n=${n%?}
  if [ "$n" != "$ln" ]; then
    ln=$n; lu=
    if awk -v n="$n" "$u" "$d/net/unix" 2>/dev/null; then
      lu=1; I="$I $n"
      w=$(readlink "$d/ns/net" 2>/dev/null)
      case $S in *"|$w|"*) ;; *) S="$S$w|"; P="$P $p";; esac
    fi
  fi
  if [ -n "$lu" ]; then v="unix:[$n]"; fi
}
k() { if [ "${#v}" -gt "$1" ]; then v=$(printf %s "$v" | head -c "$1")...; fi; }
for d in /proc/[0-9]*; do
  p=${d#/proc/}
  if [ "$p" = "$$" ]; then continue; fi
  ppid=; uid=; ln=
  while read -r k v; do
    case $k in
      PPid:) ppid=$v;;
      Uid:) uid=${v%%[[:space:]]*};;
    esac
  done 2>/dev/null < "$d/status" || continue
  if [ -z "$ppid" ] || [ -z "$uid" ]; then [ -d "$d" ] || continue; fi
  comm=; IFS= read -r comm 2>/dev/null < "$d/comm"
  v=$comm; c; comm=$v
  v=$(readlink "$d/exe" 2>/dev/null); c; exe=$v
  v=$(readlink "$d/cwd" 2>/dev/null); c; k 1024; cwd=$v
  v=$(readlink "$d/fd/0" 2>/dev/null); c; l; k 512; f0=$v
  v=$(readlink "$d/fd/1" 2>/dev/null); c; l; k 512; f1=$v
  v=$(readlink "$d/fd/2" 2>/dev/null); c; l; k 512; f2=$v
  v=$(tr "\000\001-\037\177" "\037 " 2>/dev/null < "$d/cmdline" | head -c 4097)
  if [ "${#v}" -gt 4096 ]; then
    h=$(sha256sum "$d/cmdline" 2>/dev/null); h=${h%% *}
    v="$(printf %s "$v" | head -c 4000) [cut, sha256 $h]"
  fi
  r=
  case $exe in
    *" (deleted)") if [ -f "$d/root${exe%" (deleted)"}" ]; then r="\treplaced"; fi;;
  esac
  printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s%b\n" "$p" "$ppid" "$uid" "$comm" "$exe" "$cwd" "$f0" "$f1" "$f2" "$v" "$r"
  while IFS= read -r v; do
    case $v in *kubepods*|*docker*|*libpod*|*crio-*|*containerd-*) ;; *) continue;; esac
    v=${v#*:}; v=${v#*:}; c; k 512; r=
    case $v in *kubepods*) if [ "$d/root/" -ef / ]; then r=host; fi;; esac
    printf "#BOX\t%s\t%s\t%s\n" "$p" "$v" "$r"
    break
  done 2>/dev/null < "$d/cgroup"
done
if [ -n "$I" ]; then
  {
    for n in $I; do printf "i %s\n" "$n"; done
    for p in self $P; do
      for n in tcp tcp6 udp udp6 udplite udplite6 raw raw6 icmp icmp6; do cat "/proc/$p/net/$n"; done
    done
  } 2>/dev/null | awk "$t"
fi
printf "#END\n"
`

// procmemScript prints what is odd about each process's memory and
// environment, one tab-separated line each:
//
//	traced   pid  tracer-pid  tracer-name
//	library  pid  flags       path   (an executable file mapping that is deleted, in a temporary or hidden folder, or from memory;
//	                                 deleted system libraries are left out, they are what a package update leaves)
//	preload  pid  variable    value  (LD_PRELOAD or LD_AUDIT in the process's own environment)
//	code     pid  flags       size   (executable memory with no file behind it, in kB. Flags are rwx when some can be written to as well,
//	                                 else rx; hollow when nothing of the program's own file is mapped as code; and engine when a
//	                                 library that generates code while it runs is loaded)
//
// followed by "#END". Only these lines leave the host: the rest of a process's
// environment is read here and dropped, because it can hold secrets. A system
// without awk prints "#NOAWK" and skips the library lines.
const procmemScript = cfunc + `prog=$(cat <<"AWK"
{
  path = $6
  for (i = 7; i <= NF; i++) path = path " " $i
  if (path ~ /\/lib(jvm|node|v8|mozjs|luajit|pcre|LLVM|ffi|ruby|python|pypy|webkit|javascriptcore|QtQml|Qt[0-9]Qml|Qt[0-9]*WebEngine|xul|coreclr|clrjit|mono|gallium|hs|wasm|guile|julia|clamav|php)/) engine = 1
  if (substr($2, 3, 1) == "x") {
    if (path == exe) own = 1
    if (path == "" || path ~ /^\[(heap|anon)/ || path ~ /^\/(dev\/zero|SYSV|anon_hugepage)/) {
      split($1, a, "-")
      size += (num(a[2]) - num(a[1])) / 1024
      if (substr($2, 2, 1) == "w") w = 1
    }
  }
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
END { if (size) printf "code\t%s\t%s%s%s\t%d\n", pid, (w ? "rwx" : "rx"), (own || exe ~ /  / || exe !~ /^\/[A-Za-z0-9_.@:+,%~= ()\/-]+$/ ? "" : ",hollow"), (engine ? ",engine" : ""), size }
function num(h,  i, v) { v = 0; for (i = 1; i <= length(h); i++) v = v * 16 + index("0123456789abcdef", substr(h, i, 1)) - 1; return v }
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
    awk -v pid="$p" -v exe="$v" -v n=0 "$prog" "$d/maps" 2>/dev/null | head -n 21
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

// cronScript prints each crontab file under a "<nonce> FILE <path>" header,
// and a "<nonce> CUT" line after a file that is over the size limit.
const cronScript = prelude + sizefunc + `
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
  head -c 262144 "$f" 2>/dev/null
  printf "\n"
  z "$f"; if [ "$s" -gt 262144 ]; then printf "%s CUT\n" "$M"; fi
done
exit 0
`

// systemdScript prints each unit and drop-in file under a "<nonce> FILE
// <path>" header, followed by a Link=<resolved target> line when it is a
// symlink, "Alias=yes" when that target asks for the link's name and no
// installed unit has it, a "Cmd=ExecX=<command>" line for each Exec line (continued lines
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
      b=${f##*/}
      if [ "$d" = /etc/systemd/system ] && [ -f "$f" ] && ! [ -e "/usr/lib/systemd/system/$b" ] && ! [ -e "/lib/systemd/system/$b" ] &&
        grep "^Alias=" "$f" 2>/dev/null | cut -c7- | tr " \t" "\n\n" | grep -Fxq -e "$b"; then printf "Alias=yes\n"; fi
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
// authorized_keys2 under a "<nonce> FILE <user><TAB><path>" header, and a
// "<nonce> CUT" line after a file that is over the size limit. The last
// account counts even when /etc/passwd does not end with a new line.
const authorizedKeysScript = prelude + sizefunc + `
seen=
while IFS=: read -r u x uid gid gecos home shell || [ -n "$u" ]; do
  [ -n "$home" ] || continue
  for n in authorized_keys authorized_keys2; do
    f=$home/.ssh/$n
    [ -f "$f" ] || continue
    case "|$seen|" in *"|$f|"*) continue;; esac
    seen="$seen|$f"
    v=$u; c; hu=$v
    v=$f; c
    printf "%s FILE %s\t%s\n" "$M" "$hu" "$v"
    head -c 524288 "$f" 2>/dev/null
    printf "\n"
    z "$f"; if [ "$s" -gt 524288 ]; then printf "%s CUT\n" "$M"; fi
  done
done < /etc/passwd
exit 0
`

// watchedFilesScript prints the shell startup files, what the SSH server runs
// at login, the dynamic loader's preload list and the sudo rules, each under a "<nonce> FILE <path>"
// header. The first line after a header is "#DK <sha256> <bytes>
// <owner>:<mode>", written by the script; then come the file's lines that
// are not blank or comments, at most 60, each cut to 512 bytes. After a line
// that ends in a backslash, one that starts with "#" is no comment.
const watchedFilesScript = prelude + `
for f in /etc/ld.so.preload /etc/sudoers /etc/sudoers.d/* /etc/profile /etc/profile.d/* /etc/bash.bashrc /etc/bashrc /etc/environment /etc/zsh/zshrc /etc/zsh/zshenv /etc/zshrc /etc/zshenv /etc/zprofile /etc/rc.local /etc/rc.d/rc.local /etc/local.d/*.start /root/.bashrc /root/.profile /root/.bash_profile /root/.bash_login /root/.zshrc /home/*/.bashrc /home/*/.profile /home/*/.bash_profile /home/*/.bash_login /home/*/.zshrc /root/.bash_aliases /home/*/.bash_aliases /root/.bash_logout /home/*/.bash_logout /etc/ssh/sshrc /root/.ssh/rc /home/*/.ssh/rc; do
  [ -f "$f" ] || continue
  v=$f; c
  printf "%s FILE %s\n" "$M" "$v"
  h=$(sha256sum "$f" 2>/dev/null); h=${h%% *}
  s=$(wc -c < "$f" 2>/dev/null)
  v=$(stat -c %U:%a "$f" 2>/dev/null); c
  printf "#DK %s %s %s\n" "$h" "$s" "$v"
  LC_ALL=C awk "/^[ \t]*#/ && !j { next } { j = /\\\\\$/ } /[^ \t\r\f\v]/" "$f" 2>/dev/null | head -n 60 | cut -c1-512
done
exit 0
`

// suidScript prints one "<path><TAB><owner>:<mode>" line per set-user-id or
// set-group-id file on the local file systems of the usual program and data
// directories, then "#END". Container image layers are skipped; those of
// containerd only while other accounts cannot get to them, because a
// set-user-id program is of no use to anyone there.
//
// /etc, /run, /boot, /mnt and /media are searched too, unless they are a
// network mount, and so are the local file systems mounted below them, for at
// most 40 seconds. File systems mounted nosuid are left out there: the bit
// does nothing on them. "#SLOW" says that time ran out and "#MORE" that there
// are over 2000 files.
const suidScript = cfunc + `
X=
for r in /var/lib/containerd /var/lib/rancher/k3s/agent/containerd /var/lib/rancher/rke2/agent/containerd /var/snap/microk8s/common/var/lib/containerd /var/lib/k0s/containerd; do
  if [ ! -d "$r" ]; then continue; fi
  for n in overlayfs native btrfs zfs blockfile erofs fuse-overlayfs stargz; do
    f=$r/io.containerd.snapshotter.v1.$n
    for d in "$r" "$f"; do
      case $(stat -c %a "$d" 2>/dev/null) in *[0246]) X="$X -o -path $f"; break;; esac
    done
  done
done
q() {
  "$@" -xdev \( -path /var/lib/docker -o -path /var/lib/containers -o -path /var/lib/lxcfs $X \) -prune -o -type f \( -perm -4000 -o -perm -2000 \) -print 2>/dev/null
}
s=
for d in /etc /run /boot /mnt /media; do
  if [ ! -d "$d" ] || [ -L "$d" ]; then continue; fi
  t=
  while read -r a m y o; do if [ "$m" = "$d" ]; then t=$y; fi; done 2>/dev/null < /proc/mounts
  case $t in
    nfs*|cifs|smb*|fuse*|9p|virtiofs|ceph|glusterfs|lustre|gpfs|afs|autofs|davfs*) ;;
    *) s="$s $d";;
  esac
done
set --
seen=
while read -r a m y o z; do
  case $m in
    /run/docker*|/run/containerd*|/run/containers*|/run/k3s*|/run/crio*) continue;;
    /etc/*|/run/*|/boot/*|/mnt/*|/media/*) ;;
    *) continue;;
  esac
  case $y in ext2|ext3|ext4|xfs|btrfs|f2fs|zfs|jfs|reiserfs|bcachefs|nilfs2|tmpfs|ramfs) ;; *) continue;; esac
  case ",$o," in *,nosuid,*) continue;; esac
  m=$(printf %b "$m")
  i=$(stat -c %d:%i "$m" 2>/dev/null)
  if [ -n "$i" ]; then
    case "$seen" in *"|$i|"*) continue;; esac
    seen="$seen|$i|"
  fi
  set -- "$@" "$m"
done 2>/dev/null < /proc/mounts
{
  q find /usr /bin /sbin /opt /srv /home /root /tmp /var /dev/shm $s
  if [ $# -gt 0 ]; then
    if timeout 5 true 2>/dev/null; then
      q timeout 40 find "$@"
      case $? in 124|137|143) printf "#SLOW\n";; esac
    else
      q find "$@"
    fi
  fi
} | head -n 2001 | {
  n=0
  while IFS= read -r f; do
    if [ "$f" = "#SLOW" ]; then printf "#SLOW\n"; continue; fi
    n=$((n+1))
    if [ "$n" -gt 2000 ]; then printf "#MORE\n"; break; fi
    v=$f; c; p=$v
    v=$(stat -c %U:%a "$f" 2>/dev/null); c
    printf "%s\t%s\n" "$p" "$v"
  done
}
printf "#END\n"
`
