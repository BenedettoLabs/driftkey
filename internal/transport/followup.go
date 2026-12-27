package transport

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// Follow-up checks look closer at one thing a scan found: a file, a
// process, an account or a service. They are a fixed catalog of read-only
// commands, like the scan's own. A caller (an AI model, or a person) picks
// a check and an argument; the argument is validated here and passed to a
// constant script as a positional parameter ($1), never spliced into it.

// Argument kinds.
const (
	ArgNone = ""
	ArgPath = "path" // an absolute file path
	ArgDir  = "dir"  // an absolute directory path
	ArgPID  = "pid"
	ArgUser = "user"
	ArgUnit = "unit" // a systemd unit or Windows service name
)

// FollowUpSpec describes one follow-up check.
type FollowUpSpec struct {
	ID      string `json:"id"`
	Arg     string `json:"arg,omitempty"`
	Title   string `json:"title"`
	Purpose string `json:"purpose"`
	// OS is "windows" for a check that only Windows hosts have.
	OS     string `json:"os,omitempty"`
	script string
	win    string // the body of the script for a Windows host
}

// FollowUps is the catalog, in the order it is offered.
var FollowUps = []FollowUpSpec{
	{ID: "file_info", Arg: ArgPath, Title: "File details", Purpose: "Owner, permissions, size, times, SHA-256 and the first bytes of a file (shows whether it is a program). Links are not followed, and no bytes of secret files are shown.", script: fileInfoScript, win: winFileInfoBody},
	{ID: "file_head", Arg: ArgPath, Title: "Start of a text file", Purpose: "The first 4 KB of a regular file, such as a script, a cron file or a startup file. Secret files are refused.", script: fileHeadScript, win: winFileHeadBody},
	{ID: "dir_list", Arg: ArgDir, Title: "Directory listing", Purpose: "Every entry of a directory, hidden ones included, with owners and times.", script: dirListScript, win: winDirListBody},
	{ID: "package_owner", Arg: ArgPath, Title: "Owning package", Purpose: "Which installed package owns a file, if any. A program no package owns was put there by hand.", script: packageOwnerScript, win: winPackageOwnerBody},
	{ID: "process_detail", Arg: ArgPID, Title: "Process details", Purpose: "State, owner, program, working directory, command line, open files and sockets, and the chain of parent processes.", script: processDetailScript, win: winProcessDetailBody},
	{ID: "process_connections", Arg: ArgPID, Title: "Process connections", Purpose: "The network connections and listening sockets of one process.", script: processConnectionsScript, win: winProcessConnectionsBody},
	{ID: "user_info", Arg: ArgUser, Title: "Account details", Purpose: "An account's entry, groups, home directory and the files in its .ssh directory.", script: userInfoScript, win: winUserInfoBody},
	{ID: "user_logins", Arg: ArgUser, Title: "Recent logins", Purpose: "The account's last logins and where they came from.", script: userLoginsScript, win: winUserLoginsBody},
	{ID: "ssh_log", Title: "SSH log", Purpose: "The last SSH server log lines: logins, failures and the keys used.", script: sshLogScript, win: winSSHLogTailBody},
	{ID: "unit_status", Arg: ArgUnit, Title: "Service details", Purpose: "Whether a systemd service or timer is running, since when, and its unit file; or the state, program and account of a Windows service.", script: unitStatusScript, win: winUnitStatusBody},
	{ID: "unit_log", Arg: ArgUnit, Title: "Service log", Purpose: "The last log lines of a systemd service, or what Windows logged about one of its services.", script: unitLogScript, win: winUnitLogBody},
	{ID: "task_info", OS: "windows", Arg: ArgTask, Title: "Scheduled task", Purpose: "What a Windows scheduled task runs, when and as whom, and its last runs when Windows keeps that history.", win: winTaskInfoBody},
	{ID: "antivirus_log", OS: "windows", Title: "Defender log", Purpose: "What Microsoft Defender found lately, and when its settings changed.", win: winAntivirusLogBody},
	{ID: "powershell_log", OS: "windows", Title: "Suspicious PowerShell", Purpose: "The last PowerShell scripts that Windows itself noted as suspicious.", win: winPowerShellLogBody},
}

// FollowUpSpecByID returns a catalog entry.
func FollowUpSpecByID(id string) (FollowUpSpec, bool) {
	for _, s := range FollowUps {
		if s.ID == id {
			return s, true
		}
	}
	return FollowUpSpec{}, false
}

// ErrSecretPath means a check would read a file that holds secrets.
var ErrSecretPath = errors.New("that file may hold secrets, so Driftkey does not read it")

var (
	userRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,31}\$?$`)
	unitRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@._:-]{0,200}\.(service|timer|socket|path)$`)
)

// FollowUpOn builds a follow-up check for a Windows host, or for a Linux one,
// after validating its argument.
func FollowUpOn(windows bool, id, arg string) (Command, error) {
	if !windows {
		return FollowUp(id, arg)
	}
	spec, ok := FollowUpSpecByID(id)
	if !ok {
		return Command{}, fmt.Errorf("unknown follow-up check %q", id)
	}
	return winFollowUp(spec, arg)
}

// ValidArgOn is ValidArg for a Windows host, or for a Linux one.
func ValidArgOn(windows bool, spec FollowUpSpec, arg string) error {
	if windows {
		return validWinArg(spec, arg)
	}
	return ValidArg(spec, arg)
}

// FollowUp builds a follow-up check for a Linux host after validating its
// argument.
func FollowUp(id, arg string) (Command, error) {
	spec, ok := FollowUpSpecByID(id)
	if !ok {
		return Command{}, fmt.Errorf("unknown follow-up check %q", id)
	}
	if spec.script == "" {
		return Command{}, errNotWindows
	}
	if err := ValidArg(spec, arg); err != nil {
		return Command{}, err
	}
	script := spec.script
	if id == "file_info" && secretPath(arg) {
		script = fileSecretScript
	}
	argv := []string{"sh", "-c", script}
	if spec.Arg != ArgNone {
		// $0 names the script in error messages; $1 is the argument.
		argv = append(argv, "driftkey-"+spec.ID, arg)
	}
	return Command{id: "followup-" + spec.ID, argv: argv, needsRoot: true}, nil
}

// ValidArg checks an argument against the kind a check takes.
func ValidArg(spec FollowUpSpec, arg string) error {
	switch spec.Arg {
	case ArgNone:
		if arg != "" {
			return fmt.Errorf("%s takes no argument", spec.ID)
		}
	case ArgPath, ArgDir:
		if err := validPath(arg); err != nil {
			return err
		}
		if spec.ID == "file_head" && secretPath(arg) {
			return ErrSecretPath
		}
	case ArgPID:
		n, err := strconv.Atoi(arg)
		if err != nil || n < 1 || n > 1<<22 || strconv.Itoa(n) != arg {
			return fmt.Errorf("%q is not a process ID", arg)
		}
	case ArgUser:
		if !userRe.MatchString(arg) {
			return fmt.Errorf("%q is not an account name", arg)
		}
	case ArgUnit:
		if !unitRe.MatchString(arg) {
			return fmt.Errorf("%q is not a systemd unit name", arg)
		}
	default:
		return fmt.Errorf("%s: unknown argument kind", spec.ID)
	}
	return nil
}

func validPath(p string) error {
	switch {
	case p == "" || p[0] != '/':
		return fmt.Errorf("%q is not an absolute path", p)
	case len(p) > 1024:
		return errors.New("that path is too long")
	case strings.ContainsFunc(p, func(r rune) bool { return r < 0x20 || r == 0x7f }):
		return errors.New("that path holds control characters")
	case path.Clean(p) != p && path.Clean(p)+"/" != p:
		return fmt.Errorf("%q is not a plain path", p)
	}
	return nil
}

// secretPath reports a file whose content is a secret, or a device or
// kernel file that is not a regular file.
func secretPath(p string) bool {
	if strings.HasPrefix(p, "/proc/") || strings.HasPrefix(p, "/sys/") ||
		(strings.HasPrefix(p, "/dev/") && !strings.HasPrefix(p, "/dev/shm/")) {
		return true
	}
	return secretName(strings.ToLower(path.Base(p)), p)
}

// secretName looks at the names of a file, in lower case, and its folders.
func secretName(base, p string) bool {
	switch base {
	case "shadow", "shadow-", "gshadow", "gshadow-", "master.passwd", ".netrc", ".pgpass", ".my.cnf",
		"credentials", "config.json", ".git-credentials", ".env", "secrets", "secrets.yaml", "secrets.yml", "known_hosts.old":
		return true
	}
	for _, s := range []string{".key", ".pem", ".p12", ".pfx", ".kdbx", ".jks", "_key"} {
		if strings.HasSuffix(base, s) {
			return true
		}
	}
	if strings.HasPrefix(base, "id_") && !strings.HasSuffix(base, ".pub") {
		return true
	}
	for _, d := range []string{"/.aws/", "/.gnupg/", "/.docker/", "/.kube/", "/etc/ssl/private/", "/.password-store/",
		"/etc/kubernetes/", "/etc/rancher/", "/var/lib/rancher/", "/var/lib/kubelet/", "/var/lib/k0s/", "/var/snap/microk8s/"} {
		if strings.Contains(p, d) {
			return true
		}
	}
	return false
}

// The follow-up scripts. Like the scan's, they are constants and read-only;
// $1 is the validated argument. Output is capped with head so a huge file or
// directory cannot flood the result.

// systemLinks is a step of the scripts below, after r is set to where $p
// really leads. Links inside the system's own program folders (/bin is
// /usr/bin on most distributions, /usr/bin/env may be a link) and /var/run
// belong to root and cannot be redirected by a user, so a path that stays in
// them counts as itself.
const systemLinks = `case $p in
  /bin/*|/sbin/*|/lib/*|/lib64/*|/usr/bin/*|/usr/sbin/*|/usr/lib/*|/usr/lib64/*)
    case $r in /bin/*|/sbin/*|/lib/*|/lib64/*|/usr/bin/*|/usr/sbin/*|/usr/lib/*|/usr/lib64/*) r=$p;; esac;;
  /var/run/*) if [ "$r" = "/run/${p#/var/run/}" ]; then r=$p; fi;;
esac
`

const fileInfoScript = fileMetaScript + `if [ -f "$p" ]; then
  r=$(readlink -f -- "$p" 2>/dev/null)
` + systemLinks + `  if [ "$r" != "$p" ]; then echo "contents not read: links are not followed, and this leads to ${r:-an unknown place}; ask for that path instead"; exit 0; fi
  sha256sum -- "$p" 2>/dev/null | cut -c1-64 | sed "s/^/sha256=/"
  printf "first bytes: "; head -c 16 -- "$p" | od -An -tx1 | tr -s " " | head -n 2
fi
`

// fileSecretScript is file_info for a secret file: no byte of it is shown.
const fileSecretScript = fileMetaScript + `if [ -f "$p" ] && [ "$(readlink -f -- "$p" 2>/dev/null)" = "$p" ]; then
  sha256sum -- "$p" 2>/dev/null | cut -c1-64 | sed "s/^/sha256=/"
  echo "first bytes: not shown, the file may hold secrets"
fi
`

const fileMetaScript = `p=$1
if [ ! -e "$p" ] && [ ! -L "$p" ]; then echo "not found: the file is gone"; exit 0; fi
ls -ld -- "$p"
stat -c "mode=%A owner=%U:%G size=%s modified=%y changed=%z" -- "$p" 2>/dev/null
if [ -L "$p" ]; then echo "link to: $(readlink -- "$p")"; fi
`

const fileHeadScript = `p=$1
if [ -L "$p" ]; then echo "a link to $(readlink -- "$p"); links are not followed"; exit 0; fi
if [ ! -f "$p" ]; then echo "not a regular file, or gone"; exit 0; fi
r=$(readlink -f -- "$p" 2>/dev/null)
` + systemLinks + `if [ "$r" != "$p" ]; then echo "not read: a linked folder leads to ${r:-an unknown place}; ask for that path instead"; exit 0; fi
ls -l -- "$p"
echo "-----"
head -c 4096 -- "$p"
`

const dirListScript = `p=$1
if [ ! -d "$p" ]; then echo "not a directory, or gone"; exit 0; fi
{ ls -la --time-style=full-iso -- "$p" 2>/dev/null || ls -la -- "$p"; } | head -n 200
`

const packageOwnerScript = `p=$1
if command -v dpkg >/dev/null 2>&1; then dpkg -S -- "$p" 2>&1 | head -n 5
elif command -v rpm >/dev/null 2>&1; then rpm -qf -- "$p" 2>&1 | head -n 5
elif command -v apk >/dev/null 2>&1; then apk info --who-owns -- "$p" 2>&1 | head -n 5
else echo "no package manager found"; fi
`

// OtherRoot starts the line that process_detail prints for a process whose
// paths are not the host's.
const OtherRoot = "root folder: "

const processDetailScript = `d=/proc/$1
if [ ! -d "$d" ]; then echo "process $1 is gone"; exit 0; fi
grep -E "^(Name|State|PPid|Uid|Gid|Threads):" $d/status 2>/dev/null
if [ -e "$d/root/" ] && ! [ "$d/root/" -ef / ]; then echo "` + OtherRoot + `another one than the host has, as in a container; the program and folder below are inside it"; fi
echo "exe: $(readlink $d/exe 2>/dev/null)"
echo "cwd: $(readlink $d/cwd 2>/dev/null)"
printf "cmdline: "; tr "\000" " " < $d/cmdline 2>/dev/null | head -c 2000; echo
echo "started: $(ps -o lstart= -p $1 2>/dev/null)"
echo "open files:"
ls -l $d/fd 2>/dev/null | sed -n "s/.* -> //p" | sort | uniq -c | sort -rn | head -n 30
p=$1; i=0
while [ $i -lt 8 ]; do
  pp=$(sed -n "s/^PPid:[[:space:]]*//p" /proc/$p/status 2>/dev/null)
  case $pp in ""|0) break;; esac
  echo "parent: $pp $(cat /proc/$pp/comm 2>/dev/null) $(readlink /proc/$pp/exe 2>/dev/null)"
  p=$pp; i=$((i+1))
done
`

const processConnectionsScript = `if command -v ss >/dev/null 2>&1; then ss -tunapH 2>/dev/null | grep "pid=$1," | head -n 50
else netstat -tunap 2>/dev/null | grep " $1/" | head -n 50; fi
echo "(end)"
`

const userInfoScript = `u=$1
getent passwd -- "$u" || grep "^$u:" /etc/passwd || { echo "no such account"; exit 0; }
id -- "$u" 2>/dev/null
h=$(getent passwd -- "$u" | cut -d: -f6)
[ -n "$h" ] || h=$(grep "^$u:" /etc/passwd | cut -d: -f6)
if [ -n "$h" ] && [ -d "$h" ]; then
  echo "home: $h"
  { ls -la --time-style=full-iso -- "$h" 2>/dev/null || ls -la -- "$h"; } | head -n 60
  if [ -d "$h/.ssh" ]; then echo "$h/.ssh:"; { ls -la --time-style=full-iso -- "$h/.ssh" 2>/dev/null || ls -la -- "$h/.ssh"; } | head -n 30; fi
fi
`

const userLoginsScript = `u=$1
if command -v wtmpdb >/dev/null 2>&1; then wtmpdb last -n 20 "$u" 2>/dev/null | head -n 22
elif command -v last >/dev/null 2>&1; then last -n 20 -w "$u" 2>/dev/null | head -n 22; fi
if command -v lastlog2 >/dev/null 2>&1; then lastlog2 -u "$u" 2>/dev/null
elif command -v lastlog >/dev/null 2>&1; then lastlog -u "$u" 2>/dev/null; fi
if command -v journalctl >/dev/null 2>&1; then
  echo "SSH log lines for $u:"
  journalctl -n 2000 --no-pager -o short-iso _COMM=sshd _COMM=sshd-session 2>/dev/null | grep -F " $u " | tail -n 20
fi
echo "(end)"
`

const sshLogScript = `if command -v journalctl >/dev/null 2>&1; then
  journalctl -n 60 --no-pager -o short-iso _COMM=sshd 2>/dev/null | tail -n 60
  journalctl -n 60 --no-pager -o short-iso _COMM=sshd-session 2>/dev/null | tail -n 60
fi
for f in /var/log/auth.log /var/log/secure /var/log/messages; do
  if [ -r $f ]; then echo "== $f"; grep -a sshd $f | tail -n 60; break; fi
done
echo "(end)"
`

const unitStatusScript = `u=$1
if ! command -v systemctl >/dev/null 2>&1; then echo "no systemd on this host"; exit 0; fi
systemctl status --no-pager --lines=0 -- "$u" 2>&1 | head -n 20
echo "-----"
systemctl cat --no-pager -- "$u" 2>&1 | head -n 80
`

const unitLogScript = `if ! command -v journalctl >/dev/null 2>&1; then echo "no systemd journal on this host"; exit 0; fi
journalctl -u "$1" -n 40 --no-pager -o short-iso 2>&1 | tail -n 40
`
