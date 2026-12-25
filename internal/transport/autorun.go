package transport

// autorunScript prints other files the system runs code from by itself: PAM,
// the SSH server, udev rules that run programs, login message scripts, package
// manager hooks, kernel module settings, the cron script folders, at jobs, and the startup files that
// every new account gets. Each file is framed as
// in watchedFilesScript: a "<nonce> FILE <path>" header, a "#DK <sha256>
// <bytes> <owner>:<mode>" line, then the lines that are not blank or comments,
// at most 400, each cut to 512 bytes. A "FILE #MORE" header says that there
// were too many files. A folder that is not there is skipped.
//
// An at job file holds the whole environment of the person who queued it, so
// only the lines after its "cd" block, the commands, are printed.
const autorunScript = prelude + `
n=0
# h prints the header of file $f, and fails when there is nothing to print.
h() {
  [ -f "$f" ] || return 1
  if [ "$n" -ge 500 ]; then
    if [ "$n" -eq 500 ]; then printf "%s FILE #MORE\n" "$M"; n=501; fi
    return 1
  fi
  n=$((n+1))
  v=$f; c
  printf "%s FILE %s\n" "$M" "$v"
  x=$(sha256sum "$f" 2>/dev/null); x=${x%% *}
  s=$(wc -c 2>/dev/null < "$f")
  v=$(stat -L -c %U:%a "$f" 2>/dev/null); c
  printf "#DK %s %s %s\n" "$x" "$s" "$v"
}
# Lines of $f without blank lines and "#" comments; a "#!" line stays, and so
# does one after a backslash, which is no comment.
l() {
  head -c 262144 "$f" 2>/dev/null | LC_ALL=C awk "/^[ \t]*#(\$|[^!])/ && !j { next } { j = /\\\\\$/ } /[^ \t\r\f\v]/" | head -n 400 | cut -c1-512
}
# Files for new accounts are shown with their comments: after a backslash or
# inside quotes, a line that starts with "#" is not one. "#DK-CUT" says that a
# file is not shown whole.
for f in /etc/skel/.bashrc /etc/skel/.profile /etc/skel/.bash_profile /etc/skel/.bash_login /etc/skel/.zshrc /etc/skel/.bash_logout /etc/skel/.bash_aliases; do
  h && head -c 262144 "$f" 2>/dev/null | grep -a -v "^[[:space:]]*\$" | head -n 400 | cut -c1-512 && head -c 262144 "$f" 2>/dev/null | tr "\000" x | LC_ALL=C awk "length > 500 || NR > 390 { print \"#DK-CUT\"; exit }"
done
for f in /etc/pam.d/* /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf /etc/update-motd.d/* /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/* /etc/periodic/*/* /etc/dnf/plugins/post-transaction-actions.d/*.action /etc/yum/post-actions/*.action /etc/dnf/libdnf5-plugins/actions.d/*.actions /etc/modules-load.d/*.conf /etc/modprobe.d/*.conf; do
  case $f in */.placeholder) continue;; esac
  h && l
done
for f in /etc/udev/rules.d/*.rules /run/udev/rules.d/*.rules; do
  [ -f "$f" ] || continue
  grep -a -v "^[[:space:]]*#" "$f" 2>/dev/null | grep -E -q "(RUN([{][a-z]+[}])?|PROGRAM|IMPORT[{]program[}])[[:space:]]*[-+!:=]" || continue
  h && l
done
for f in /etc/apt/apt.conf /etc/apt/apt.conf.d/*; do
  [ -f "$f" ] || continue
  grep -a -v "^[[:space:]]*//" "$f" 2>/dev/null | grep -E -i -q "Invoke|Pre-Install-Pkgs|Post-Install-Pkgs|Dir::Bin" || continue
  h && head -c 262144 "$f" 2>/dev/null | grep -a -v -e "^[[:space:]]*//" -e "^[[:space:]]*#" -e "^[[:space:]]*\$" | head -n 400 | cut -c1-512
done
p=$(cat <<"AWK"
/^cd .*[|][|] [{]$/ && !s { c = 1; next }
c && /^}$/ { c = 0; s = 1; next }
c { next }
s { if (++m <= 400) print; next }
!/^[A-Za-z_][A-Za-z0-9_]*=/ && !/; export [A-Za-z_][A-Za-z0-9_]*$/ && !/^[ \t]*(#|$)/ { b[++k] = $0 }
END { if (!s) for (i = 1; i <= k && i <= 400; i++) print b[i] }
AWK
)
for f in /var/spool/cron/atjobs/* /var/spool/at/* /var/spool/atd/*; do
  case ${f##*/} in "="*) continue;; esac
  h && LC_ALL=C awk "$p" "$f" 2>/dev/null | cut -c1-512
done
exit 0
`

// AutorunFiles prints other files the system runs code from by itself.
func AutorunFiles() Command {
	return script("autorun-files", autorunScript, true)
}
