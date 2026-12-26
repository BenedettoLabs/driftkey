package transport

// immutableScript lists files that were made unchangeable or append-only
// (chattr +i or +a) in the places an intruder uses to stay, one tab-separated
// line each:
//
//	locked  flags  owner:mode  changed  path
//
// flags is i, a or both, and changed the time of the last change to the file or
// its settings, in seconds since 1970. "#SKIP tools" says that the host has no
// lsattr, "#SKIP fs" that its file system does not keep these settings, "#CAP
// files" that more than 200 were found, "#CAP time" that there was too much to
// look at, and "#END" comes last.
//
// lsattr gets its file names from find, never as text the shell reads. Of a name
// with a new line in it only the first line is kept: the rest could look like the
// line of another file.
const immutableScript = cfunc + `LC_ALL=C; export LC_ALL
# H is always empty; tests set it to try a made-up system.
H=
T=$(printf "\t")
N=$(printf "\nx"); N=${N%x}
if ! { command -v lsattr && command -v find && command -v awk; } >/dev/null 2>&1; then printf "#SKIP tools\n#END\n"; exit 0; fi
W=
if command -v timeout >/dev/null 2>&1; then W="timeout 5"; fi
# look depth path...
look() {
  n=$1; shift
  # Two runs: BusyBox leaves out files when "+" comes after "-o".
  $W find -H "$@" -maxdepth "$n" \( -type f -o -type d \) ! -path "*$N*" -exec lsattr -d {} + 2>/dev/null
  if [ $? = 124 ]; then printf "#CAP time\n"; fi
  $W find -H "$@" -maxdepth "$n" \( -type f -o -type d \) -path "*$N*" -exec sh -c "lsattr -d \"\$1\" | head -n 1" x {} \; 2>/dev/null
  if [ $? = 124 ]; then printf "#CAP time\n"; fi
}
prog=$(cat <<"AWK"
/^#CAP / { cap = 1; next }
!/^[-A-Za-z]+ +\// { next }
{ n++ }
$1 !~ /[ia]/ { next }
{
  f = ($1 ~ /i/ ? "i" : "") ($1 ~ /a/ ? "a" : "")
  sub(/^[^ ]+ +/, "")
  if (seen[$0]++) next
  if (++m > 200) { more = 1; next }
  print f " " $0
}
END { if (!n) print "#SKIP fs"; if (cap) print "#CAP time"; if (more) print "#CAP files" }
AWK
)
{
  set --
  for d in /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers /etc/sudoers.d /etc/ld.so.preload /etc/ld.so.conf /etc/ld.so.conf.d \
    /etc/crontab /etc/anacrontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/crontabs /etc/periodic /var/spool/cron /var/spool/at \
    /etc/ssh /etc/pam.d /etc/pam.conf /etc/security /etc/profile /etc/profile.d /etc/bash.bashrc /etc/bashrc /etc/environment /etc/zsh /etc/zshrc /etc/zshenv /etc/zprofile \
    /etc/init.d /etc/rc.d /etc/rc.local /etc/inittab /etc/local.d /etc/systemd /etc/modules-load.d /etc/modprobe.d /etc/udev/rules.d; do
    if [ -e "$H$d" ]; then set -- "$@" "$H$d"; fi
  done
  if [ $# != 0 ]; then look 3 "$@"; fi
  set --
  # /lib and /lib64 are often links into /usr, which would show files twice.
  for d in "$H"/usr/lib/systemd/system "$H"/usr/lib/systemd/user "$H"/lib/systemd/system "$H"/run/systemd/system \
    "$H"/usr/lib/security "$H"/usr/lib64/security "$H"/usr/lib/*/security "$H"/lib/security "$H"/lib64/security "$H"/lib/*/security; do
    case ${d#"$H"} in /lib/*) if [ -L "$H/lib" ]; then continue; fi;; /lib64/*) if [ -L "$H/lib64" ]; then continue; fi;; esac
    if [ -d "$d" ]; then set -- "$@" "$d"; fi
  done
  if [ $# != 0 ]; then look 2 "$@"; fi
  set --
  for d in "$H"/root "$H"/home/*; do
    for f in .ssh .bashrc .profile .bash_profile .bash_login .bash_logout .bash_aliases .zshrc .zshenv .zprofile .config/systemd/user; do
      if [ -e "$d/$f" ]; then set -- "$@" "$d/$f"; fi
    done
  done
  while IFS=: read -r u x x x x d x || [ -n "$u" ]; do
    case $d in /root|/home/*|/|"") ;; /*) if [ -d "$H$d/.ssh" ]; then set -- "$@" "$H$d/.ssh"; fi;; esac
  done 2>/dev/null < "$H/etc/passwd"
  if [ $# != 0 ]; then look 2 "$@"; fi
  set --
  for d in /tmp /var/tmp /dev/shm; do if [ -d "$H$d" ]; then set -- "$@" "$H$d"; fi; done
  if [ $# != 0 ]; then look 4 "$@"; fi
} | awk "$prog" | while IFS= read -r l; do
  case $l in "#"*) printf "%s\n" "$l"; continue;; esac
  p=${l#* }
  # In the order of the finding: the name comes last, so it can hold anything.
  o=$(stat -c "%U:%a$T%Z" "$p" 2>/dev/null) || o=$T
  v=${p#"$H"}; c
  printf "locked\t%s\t%s\t%s\n" "${l%% *}" "$o" "$v"
done
printf "#END\n"
`

// ImmutableFiles lists files made unchangeable or append-only where an intruder
// would keep a way back in.
func ImmutableFiles() Command { return script("immutable-files", immutableScript, true) }
