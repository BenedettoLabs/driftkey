package transport

// tracksScript looks for logging that was turned off. One tab-separated line
// each:
//
//	history  account  path  target   shell history that is a link
//	log      -        path  target   a login or system log that is a link
//	unit     name  load  active  enabled   a logging service
//
// Only links that end at /dev/null or /dev/zero are listed. Units that are not
// installed, or that systemd leaves off on this machine by a condition of
// their own, are left out. "#END" ends a complete answer.
const tracksScript = `
H=
ends() {
  if ! [ -L "$1" ]; then return 1; fi
  e=$(readlink -f "$1" 2>/dev/null)
  case $e in /dev/null|/dev/zero) return 0;; esac
  return 1
}
show() { printf "%s\t%s\t%s\n" "$1" "$(printf "%s\t%s" "$2" "${3#"$H"}" | tr -d "\n\r")" "$e"; }
while IFS=: read -r u x x x x d s; do
  case $s in */nologin|*/false|*/sync|*/halt|*/shutdown) continue;; esac
  case $d in /?*) ;; *) continue;; esac
  for f in .bash_history .zsh_history .ash_history .sh_history .history .local/share/fish/fish_history; do
    if ends "$H$d/$f"; then show history "$u" "$H$d/$f"; fi
  done
done 2>/dev/null < "$H/etc/passwd" | head -n 1000
for f in auth.log secure messages syslog wtmp btmp lastlog audit/audit.log journal; do
  if ends "$H/var/log/$f"; then show log - "$H/var/log/$f"; fi
done
if [ -d "$H/run/systemd/system" ] && command -v systemctl >/dev/null 2>&1; then
  for n in systemd-journald auditd rsyslog syslog-ng; do
    systemctl show -p LoadState -p ActiveState -p UnitFileState -p ConditionResult -p ConditionTimestampMonotonic "$n.service" 2>/dev/null | {
      l=; a=; u=; c=; m=
      while IFS="=" read -r k v; do
        case $k in LoadState) l=$v;; ActiveState) a=$v;; UnitFileState) u=$v;; ConditionResult) c=$v;; ConditionTimestampMonotonic) m=$v;; esac
      done
      if [ -z "$l" ] || [ "$l" = not-found ]; then exit; fi
      if [ "$c" = no ] && [ "${m:-0}" != 0 ]; then exit; fi
      printf "unit\t%s\t%s\t%s\t%s\n" "$n.service" "$l" "$a" "$u"
    }
  done
fi
echo "#END"
`

// Tracks looks for shell history, logs and logging services that were turned
// off.
func Tracks() Command { return script("tracks", tracksScript, true) }
