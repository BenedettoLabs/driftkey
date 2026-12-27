package remedy

// The building blocks of the commands in the guides. An admin runs them, often
// as root, on a host an attacker may control, so:
//   - copies go to one folder only root can enter, under names Driftkey makes:
//     nothing root saves there can be started, or be led elsewhere by a link;
//   - text from the host goes through cat -v, so it cannot send codes that
//     drive the terminal;
//   - a file that an ordinary account can swap for a link is moved only after a
//     check, never given to chmod, and edited with that account's rights;
//   - names that a tool would read as an option, a pattern or a number are
//     escaped or left out;
//   - no text from the host stands between double quotes, not even inside a
//     $(...) there: older versions of bash replace !! in it with the command
//     before, which can close the quotes.
// They also have to work with BusyBox and without systemd.

import (
	"crypto/sha256"
	"encoding/hex"
	"path"
	"regexp"
	"strings"
)

// saveDir is where every guide keeps its copies.
const saveDir = "/root/driftkey-evidence"

const makeDir = "sudo mkdir -p -m 700 " + saveDir + " && "

// saved is the place for a copy of p. The hash of the full path keeps two files
// of the same name apart.
func saved(kind, p string) string {
	sum := sha256.Sum256([]byte(p))
	return saveDir + "/" + kind + "-" + hex.EncodeToString(sum[:4]) + "-" + base(p)
}

// has tests for a tool with root's search path: an ordinary account on Debian
// does not find what is in /usr/sbin.
func has(tool string) string { return "sudo sh -c 'command -v " + tool + "' >/dev/null" }

// file is a path as one argument that is never an option.
func file(p string) string {
	if strings.HasPrefix(p, "-") {
		p = "./" + p
	}
	return Quote(p)
}

// arg is a name as one argument that is never an option.
func arg(s string) string {
	if strings.HasPrefix(s, "-") {
		return "-- " + Quote(s)
	}
	return Quote(s)
}

// show makes the output of one command or pipe safe to print.
func show(cmd string) string { return cmd + " | cat -v" }

// showAll does the same for commands joined with ; || or &&.
func showAll(cmd string) string { return "{ " + cmd + "; } 2>&1 | cat -v" }

// rootOnly reports a place where only root can add or swap files.
func rootOnly(p string) bool {
	if strings.Contains(p, "/../") {
		return false
	}
	for _, d := range []string{"/etc/", "/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/boot/", "/root/", "/snap/", "/run/systemd/", "/run/udev/", "/var/spool/cron/", "/var/spool/at/", "/var/log/"} {
		if strings.HasPrefix(p, d) {
			return true
		}
	}
	return false
}

// copyTo saves a file. In a folder others can write to, a pipe or a device in
// its place would hang the copy or fill the disk.
func copyTo(p, dest string) string {
	cp := "sudo cp -p " + file(p) + " " + dest
	if rootOnly(p) {
		return makeDir + cp
	}
	return "if sudo test -f " + file(p) + "; then " + makeDir + cp + "; else echo 'Nothing copied: there is no plain file at this path now.'; fi"
}

func keep(p string) Step {
	return Step{Text: "Keep a copy as evidence.", Command: copyTo(p, saved("copy", p))}
}

// moveTo moves a file to its place in the evidence folder. One that was moved
// there before, when the same path was used again, is kept under another name.
func moveTo(p string) string {
	dest := saved("removed", p)
	return "{ ! sudo test -e " + dest + " || sudo mv -T " + dest + " " + dest + ".$(date +%s); } && sudo mv -T " + file(p) + " " + dest
}

// moveAway moves a file, or a link itself, into the evidence folder. -T stops
// it from moving into a folder that an earlier link of that name leads to.
func moveAway(p string) string {
	mv := moveTo(p)
	return inPlace(p, makeDir+mv, "Nothing moved")
}

// inPlace runs a command on a file only while the folders above it are no
// links: root would then reach another file.
func inPlace(p, cmd, refused string) string {
	if rootOnly(p) {
		return cmd
	}
	dir := "/"
	if i := strings.LastIndexByte(p, '/'); i > 0 {
		dir = p[:i]
	}
	return "d=$(sudo readlink -f " + file(dir) + "); if [ \"$d\" = " + Quote(dir) + " ]; then " + cmd +
		"; else echo '" + refused + ": a folder in this path is a link. See where it leads first.'; fi"
}

func move(p, text string) Step { return Step{Text: text, Command: moveAway(p)} }

// moveNamed moves a file that a link, a unit's command or a command line names.
// Whoever wrote that can name any file, such as /etc/passwd, to have root move
// it away: a file of the system is left to the person, and one that an ordinary
// account named must be its own.
func moveNamed(p, user, text string) Step {
	ordinary := user != "" && user != "root"
	system := strings.HasPrefix(p, "/etc/") && !strings.HasPrefix(p, "/etc/systemd/") || strings.HasPrefix(p, "/boot/") || strings.HasPrefix(p, "/dev/") && !strings.HasPrefix(p, "/dev/shm/")
	if !strings.HasPrefix(p, "/") || path.Clean(p) != p || system || ordinary && (rootOnly(p) || !plainUser(user)) {
		return Step{Text: "It names " + p + ". Do not move that away before you know what it is: the name can be a trick to make you remove a file the host needs."}
	}
	if !ordinary {
		return move(p, text)
	}
	mv := "if sudo find " + file(p) + " -maxdepth 0 -user " + Quote(user) + " | grep -q .; then " + makeDir + moveTo(p) +
		"; else echo 'Nothing moved: this file is not there, or belongs to another account.'; fi"
	return Step{Text: text, Command: inPlace(p, mv, "Nothing moved")}
}

// edit is the steps that take lines out of a file.
func edit(p, user, text string) []Step {
	if rootOnly(p) {
		return []Step{keep(p), {Text: text, Command: "sudoedit " + file(p)}}
	}
	if m := homeDir.FindStringSubmatch(p); user == "" && m != nil {
		user = m[1]
	}
	if !plainUser(user) {
		return []Step{keep(p), {Text: text + " Edit it with that account's rights, not as root: the account could swap the file for a link."}}
	}
	work := saved("edited", p)
	return []Step{
		keep(p),
		{Text: text + " Do it in a second copy, because the account can change the file while root has it open.", Command: "sudo cp " + saved("copy", p) + " " + work + " && sudoedit " + work},
		{Text: "Write the result back with the account's own rights, so a link it left cannot make root change another file. If this is refused, look at who owns the file.",
			Command: "sudo test -f " + work + " && sudo cat " + work + " | sudo -u " + Quote(user) + " tee " + file(p) + " >/dev/null"},
	}
}

var homeDir = regexp.MustCompile(`^/home/([^/]+)/`)

// plainUser reports a name that tools take as one account: not a number (pkill
// and sudo read those as user ids), a list or an option.
func plainUser(s string) bool {
	return userName.MatchString(s) && strings.Trim(s, "0123456789") != ""
}

var userName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@\\-]*\$?$`)

// endSessions ends all an account runs. A second account with user id 0 shares
// it with root, and with that every service of the host.
func endSessions(user string) string {
	u := Quote(user)
	return "if [ \"$(id -u " + u + ")\" -gt 0 ]; then sudo pkill -KILL -u " + u + " || echo 'Nothing of this account was running.'; else echo 'Nothing ended: this account shares the user id of root.'; fi"
}

// literal keeps dpkg -S from reading a file name as a pattern.
var literal = strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`, `[`, `\[`)

// owners asks each package manager who installed a file. dpkg knows a file
// only by the name its package used: with or without /usr.
func owners(p string) string {
	cmd := "dpkg -S " + file(literal.Replace(p))
	if o := otherName(p); o != "" {
		cmd += " || dpkg -S " + file(literal.Replace(o))
	}
	return cmd + " || rpm -qf " + file(p) + " || apk info --who-owns " + file(p)
}

func otherName(p string) string {
	for _, d := range []string{"/lib/", "/bin/", "/sbin/", "/lib64/"} {
		if strings.HasPrefix(p, d) {
			return "/usr" + p
		}
		if strings.HasPrefix(p, "/usr"+d) {
			return strings.TrimPrefix(p, "/usr")
		}
	}
	return ""
}

func owner(p string) Step {
	return Step{Text: "Check whether a package installed it. One line that names a package means yes; errors from tools this host does not have mean nothing.", Command: owners(p)}
}

// matches compares a file with its package.
func matches(p string) Step {
	find := "dpkg -S " + file(literal.Replace(p))
	if o := otherName(p); o != "" {
		find += " || dpkg -S " + file(literal.Replace(o))
	}
	return Step{Text: "If a package installed it, see whether its content was changed: a changed file is listed with a 5.",
		Command: showAll("p=$({ " + find + "; } 2>/dev/null | head -n 1 | cut -d: -f1); dpkg -V \"$p\" || rpm -Vf " + file(p))}
}

// restore puts a package's own file back. A reinstall leaves a changed file
// under /etc as it is, but brings back a missing one.
func restore(p string) Step {
	again := "sudo apt-get install --reinstall -o Dpkg::Options::=--force-confmiss PACKAGE || sudo dnf reinstall PACKAGE || sudo apk fix PACKAGE"
	text := "Only if a package owns it and its content was changed: put the package's file back. Use the package's name for PACKAGE."
	if strings.HasPrefix(p, "/etc/") {
		return Step{Text: text + " A reinstall does not replace a changed file here, so this moves it away first.", Command: moveAway(p) + " && { " + again + "; }"}
	}
	return Step{Text: text, Command: again}
}

// digits keeps a value only if it is a plain process number, else a
// placeholder. 0 would mean every process of the caller's group.
func digits(s string) string {
	if s != "" && s[0] != '0' && len(s) <= 10 && strings.Trim(s, "0123456789") == "" {
		return s
	}
	return "PID"
}

// psOne shows one process. BusyBox ps cannot, so /proc has to do there.
func psOne(pid string) string {
	return "ps -o pid,ppid,user,lstart,args -p " + pid + " 2>/dev/null || { sudo cat /proc/" + pid + "/cmdline | tr '\\0' ' '; echo; sudo grep -E '^(Name|PPid|Uid)' /proc/" + pid + "/status; }"
}

// sockets lists connections. A stock Alpine has only BusyBox netstat.
func sockets(flags string) string {
	return "{ sudo ss " + flags + " 2>/dev/null || sudo netstat " + flags + "; }"
}

// socketsOf keeps the lines of one process, as ss or netstat writes them.
func socketsOf(pid string) string {
	return show(sockets("-tunap") + " | grep -E 'pid=" + pid + ",| " + pid + "/'")
}

const psAll = "{ ps -eo pid,ppid,user,lstart,args 2>/dev/null || ps -o pid,ppid,user,args; }"

// running lists the processes whose command holds a text.
func running(s string) string { return show(psAll + " | grep -F -- " + Quote(s)) }

// program is where the copy of a running program goes.
func program(pid string) string { return saveDir + "/program-" + pid }

func copyProgram(pid string) string {
	return makeDir + "sudo cp /proc/" + pid + "/exe " + program(pid)
}

// stop ends one process. Interactive shells ignore a plain kill, and other
// programs can catch it to clean up after themselves.
func stop(pid, text string) Step {
	if pid == "1" {
		return Step{Text: "This is process 1, which runs the whole host: do not stop it. Restart the host at a time you choose, once you have the evidence."}
	}
	return Step{Text: text + " Numbers are used again, so check first that it is still the same program.", Command: "sudo kill -9 " + pid}
}

// stopOrRestart ends a process that may be one the host needs.
func stopOrRestart(pid, exe, text string) []Step {
	name := base(exe)
	switch {
	case pid == "1" || !systemPath(exe):
	case name == "sshd" || strings.HasPrefix(name, "sshd-"):
		return []Step{
			{Text: "This is the SSH service. Keep a second session open, check the settings and restart the service: sessions that are open stay.",
				Command: "sudo sshd -t && { sudo systemctl restart ssh || sudo systemctl restart sshd || sudo rc-service sshd restart; }"},
			stop(pid, "If the process is still there after that, stop it. If it is the session you are using, do this from another one."),
		}
	case strings.HasPrefix(name, "systemd") || strings.HasPrefix(name, "dbus-") || name == "init" || name == "NetworkManager":
		return []Step{{Text: "The host cannot work without " + name + ", so do not stop it. Restart the host at a time you choose, once you have the evidence."}}
	}
	return []Step{stop(pid, text)}
}

func base(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		p = p[i+1:]
	}
	return safe(p)
}

// safe reduces a name to characters that are plain in a file name.
func safe(s string) string {
	s = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' {
			return r
		}
		return '_'
	}, s)
	s = strings.TrimLeft(s, ".")
	if s == "" {
		return "file"
	}
	if len(s) > 60 {
		s = s[:60]
	}
	return s
}
