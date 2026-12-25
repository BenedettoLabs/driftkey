package remedy

import (
	"regexp"
	"slices"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/checks"
)

// Guides for things that are new or different since the baseline, where the
// obvious fix can take away something the host needs.

// systemPath reports a file in a folder that packages install into.
func systemPath(p string) bool {
	if strings.Contains(p, "/../") {
		return false
	}
	for _, d := range []string{"/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/snap/", "/opt/"} {
		if strings.HasPrefix(p, d) && !strings.HasPrefix(p, "/usr/local/") {
			return true
		}
	}
	return false
}

func listenerGuide(e map[string]string) *Guide {
	port := digits(e["port"])
	if port == "PID" {
		port = "PORT"
	}
	g := &Guide{
		Investigate: []Step{{Text: "See which program owns the port, and note its process number (pid).", Command: show(sockets("-tulpn") + " | grep -F -- " + Quote(":"+port+" "))}},
		Verify:      "Rescan the host: the listening port should be gone.",
	}
	exe, gone := strings.CutSuffix(e["exe"], " (deleted)")
	if strings.HasPrefix(exe, "/") {
		g.Investigate = append(g.Investigate, owner(exe))
	}
	if port == "22" || e["process"] == "sshd" {
		g.Contain = []Step{{Text: "This is SSH or its port: do not block or stop it until you have a console or another way in. Then check its settings, and which program really listens."}}
		return g
	}
	block := " INPUT -p " + proto(e["proto"]) + " --dport " + port + " -j DROP"
	g.Contain = []Step{{Text: "If it is not yours, block the port until you know more. Make sure you do not connect through it. The same command with -D in place of -I takes the block away. If there is no iptables here, use the host's own firewall tool or the one in front of it.",
		Command: "sudo iptables -I" + block + "; sudo ip6tables -I" + block}}
	if e["process"] == "systemd" || strings.HasSuffix(exe, "/systemd") {
		g.Investigate = append(g.Investigate, Step{Text: "Systemd itself holds this port for a socket unit. See which one.", Command: show("systemctl list-sockets --all --no-pager")})
		g.Contain = append(g.Contain, Step{Text: "Do not stop the process: it is process 1. Follow the guide of the socket unit and of the service it starts."})
		return g
	}
	if strings.HasPrefix(exe, "/") && !gone {
		g.Investigate = append(g.Investigate, Step{Text: "Keep a copy of the program before you stop it.", Command: copyTo(exe, saved("copy", exe))})
	} else {
		g.Investigate = append(g.Investigate, Step{Text: "Keep a copy of the running program before you stop it, using the number you noted in place of PID.", Command: copyProgram("PID")})
	}
	g.Contain = append(g.Contain,
		Step{Text: "Stop the service or scheduled job that starts it, if there is one, or it comes back. This shows the service it belongs to.", Command: show("cat /proc/PID/cgroup")},
		stop("PID", "Then stop the program, using the number you noted in place of PID."))
	return g
}

func cronGuide(e map[string]string) *Guide {
	// A script in a cron folder or an at job: the finding names the file.
	if p := e["path"]; p != "" {
		return &Guide{
			Investigate: []Step{
				{Text: "Read the whole file.", Command: show("sudo cat " + file(p))},
				{Text: "Check when it was changed.", Command: show("sudo stat " + file(p))},
				owner(p),
				matches(p),
			},
			Contain: []Step{
				keep(p),
				restore(p),
				move(p, "Only if no package owns it and you do not want it: move it away."),
				{Text: "Look for what it already started, and stop that too.", Command: show(psAll)},
			},
			Verify: "Rescan the host: the finding should be gone.",
		}
	}
	src := e["source"]
	const only = "Remove only that line. Leave the other lines and the file: they may be jobs the host needs."
	change := Step{Text: only, Command: "sudoedit " + file(src)}
	if strings.HasPrefix(src, "/var/spool/cron/") || strings.HasPrefix(src, "/etc/crontabs/") {
		if u := e["user"]; plainUser(u) {
			change.Command = "sudo crontab -e -u " + Quote(u)
		}
	}
	after := Step{Text: "Look for what the job already started, and stop that too.", Command: show(psAll)}
	if p := programOf(e["command"]); p != "" && !systemPath(p) {
		after = Step{Text: "See whether the program it ran (" + p + ") is still running. Keep a copy of that program, and stop its processes by their numbers.", Command: running(p)}
	}
	return &Guide{
		Investigate: []Step{
			{Text: "Read the whole file the job is in.", Command: show("sudo cat " + file(src))},
			{Text: "Check when it was changed and by which account.", Command: show("sudo stat " + file(src))},
			owner(src),
		},
		Contain: []Step{keep(src), change, after},
		Verify:  "Rescan the host: the scheduled job should be gone, and the other jobs still listed.",
	}
}

func accountGuide(e map[string]string) *Guide {
	name := e["name"]
	g := &Guide{
		Investigate: []Step{
			{Text: "See the account's details and groups.", Command: showAll("id " + arg(name) + "; getent passwd " + arg(name))},
			{Text: "Check its logins.", Command: show("last " + arg(name) + " | head")},
		},
		Verify: "Rescan the host: the account should be gone or locked.",
	}
	switch {
	case name == "root":
		g.Contain = []Step{{Text: "This is root: do not lock or remove it. Find out what changed about it (shell, home, password, keys) and put that back, keeping a second session open."}}
		g.Verify = "Rescan the host: root should be as you expect."
		return g
	case !plainUser(name):
		g.Contain = []Step{{Text: "The account's name is not an ordinary one, so Driftkey writes no commands for it: a tool could take it for another account. Take its line out of /etc/passwd and /etc/shadow with sudo vipw and sudo vipw -s."}}
		return g
	}
	n := Quote(name)
	g.Contain = []Step{
		{Text: "Record the account and what it runs before you change it.", Command: recordUser(name)},
		{Text: "Lock the account and expire it (sudo usermod -U -e '' undoes it). Check first that it is not the one you log in with, and that no software you installed made it for its service. Hosts without usermod lock the password only: move its SSH keys away as well.",
			Command: "if " + has("usermod") + "; then sudo usermod -L -e 1 " + n + "; else sudo passwd -l " + n + "; fi"},
	}
	remove := "sudo userdel " + n
	if e["uid"] == "0" {
		remove = "sudo userdel -f " + n
		g.Contain = append(g.Contain, Step{Text: "This account shares user id 0 with root, so never end processes by its name: that would stop every service of the host. End only its own logins, by their numbers.", Command: show("who -u")})
	} else {
		g.Contain = append(g.Contain, Step{Text: "End what it still runs: locking does not close a session that is open.", Command: endSessions(name)})
	}
	g.Contain = append(g.Contain, Step{Text: "Once you are sure, remove it. This keeps its home folder as evidence; move that away before you make a new account, which can get the same number and with it these files.",
		Command: "if " + has("userdel") + "; then " + remove + "; else sudo deluser " + n + "; fi"})
	return g
}

func setuidGuide(e map[string]string) *Guide {
	path := e["path"]
	g := &Guide{
		Investigate: []Step{
			owner(path),
			{Text: "See what kind of file it is. More than one link (Links) means that the same file also has another name.", Command: showAll("file " + file(path) + "; sudo stat " + file(path))},
		},
		Verify: "Rescan the host: the file should no longer appear in the Owner-rights programs tab.",
	}
	if !systemPath(path) {
		// chmod would follow a link the attacker puts here, to sudo for one.
		g.Contain = []Step{
			move(path, "Move it to a folder only root can open, which keeps it as evidence."),
			{Text: "Take the bit off, in case a program still has it open. This does nothing when the file is a link or has another name.",
				Command: "sudo find " + saved("removed", path) + " -maxdepth 0 -type f -links 1 -exec chmod u-s,g-s {} \\;"},
			{Text: "If it had more than one link, find its other names. They still have the bit, and one can be a program the host needs.",
				Command: show("sudo find / -xdev -samefile " + saved("removed", path))},
		}
		if rootOnly(path) {
			return g
		}
		g.Contain[2].Text += " If it was on another disk (/tmp often is), search there with the inode number that stat showed: sudo find /tmp -xdev -inum NUMBER."
		return g
	}
	g.Contain = []Step{
		keep(path),
		{Text: "Packages give some programs this bit on purpose. Only if no package owns it, or its rights differ from the package's, and it has one link: remove the bit.", Command: "sudo chmod u-s,g-s " + file(path)},
	}
	switch base(path) {
	case "sudo", "sudo-rs", "su", "su-rs", "doas", "pkexec", "passwd", "newgrp", "mount", "umount":
		g.Contain[1] = Step{Text: "Do not remove the bit: this program needs it, and without it you may lose your way to root. If it was changed, reinstall its package."}
	}
	g.Verify = "Rescan the host. A program a package installed with this bit can be marked as expected."
	return g
}

func keyGuide(e map[string]string) *Guide {
	p := e["file"]
	g := &Guide{
		Investigate: []Step{
			{Text: "List the keys and their fingerprints in the file. The key in question is " + e["fingerprint"] + ".", Command: show("sudo ssh-keygen -lf " + file(p))},
			{Text: "Look for logins that used this key.", Command: show("sudo journalctl -t sshd -t sshd-session --since -14d --no-pager | grep -F -- " + Quote(strings.TrimPrefix(e["fingerprint"], "SHA256:")))},
		},
		Contain: edit(p, e["user"], "Delete the key's line, and leave the other lines."),
		Verify:  "Rescan the host: the key should no longer be listed for " + e["user"] + ".",
		Note:    "Make sure the key is not the one you log in with, and keep a second session open until you have logged in again.",
	}
	g.Contain = append(g.Contain, Step{Text: "Removing a key does not close a session that is open: check who is logged in. If the key was used to log in, treat the account as compromised.", Command: show("who -u")})
	return g
}

// separateFile is a file of its own in a folder of such files, where a new one
// can be taken away as a whole.
var separateFile = regexp.MustCompile(`^/(etc|run)/.*\.d/[^/]+$`)

// startupGuide is for the files that shells, logins and tools read.
func startupGuide(check string, e map[string]string) *Guide {
	p := e["path"]
	// A file change can arrive under another check, so go by the path.
	sudoers := check == "A2" || p == "/etc/sudoers" || strings.HasPrefix(p, "/etc/sudoers.d/")
	g := &Guide{
		Investigate: []Step{
			{Text: "Read the whole file, including comments.", Command: show("sudo cat " + file(p))},
			{Text: "Check when it changed.", Command: show("sudo stat " + file(p))},
		},
		Contain: edit(p, "", "Remove the lines you do not recognize."),
		Verify:  "Rescan the host: the finding should be gone, and the file's lines in the Startup files tab should all be yours.",
	}
	switch {
	case sudoers:
		g.Contain = []Step{keep(p),
			{Text: "Remove the lines you do not recognize. Keep the rule that gives you sudo.", Command: "sudo visudo -f " + file(p)},
			{Text: "Before you close this session, check that all sudo rules are valid and that you still have yours.", Command: show("sudo visudo -c") + "; sudo -k; sudo true && echo 'sudo still works'"}}
		g.Note = "Edit sudo rules with visudo, which checks the syntax: a broken sudoers file can lock everyone out of sudo."
	case strings.HasPrefix(p, "/etc/pam.d/"):
		g.Note = "A mistake in this file can lock everyone out: keep a root session open until a new login works."
	case strings.HasPrefix(p, "/etc/ssh/sshd_config"):
		g.Contain = append(g.Contain, Step{Text: "Check the settings. Only when this prints nothing, reload the SSH service (ssh or sshd) so it uses them, and log in from a second window before you close this one.", Command: "sudo sshd -t"})
		g.Note = "A mistake here can lock you out: keep a session open."
	case strings.Contains(p, "/udev/rules.d/"):
		g.Contain = append(g.Contain, Step{Text: "Make udev read its rules again.", Command: "if " + has("udevadm") + "; then sudo udevadm control --reload; fi"})
	}
	if e["previous_sha256"] == "" && separateFile.MatchString(p) {
		g.Investigate = append(g.Investigate, owner(p))
		whole := move(p, "Only if no package owns it and none of its lines are yours: move the whole file away, and leave out the step that edits it.")
		g.Contain = slices.Insert(g.Contain, 1, whole)
	}
	return g
}

// eachLibrary runs a command on every full path in the preload list. The list
// is an attacker's text: it is never expanded by the shell.
func eachLibrary(do string) string {
	return "sudo cat " + checks.PreloadPath + " | tr -s ' \\t:' '\\n\\n\\n' | { n=0; while IFS= read -r l; do case \"$l\" in /*) n=$((n+1)); { " + do + "; } </dev/null;; esac; done; }"
}

func preloadGuide() *Guide {
	return &Guide{
		Investigate: []Step{
			{Text: "See what is forced into every program.", Command: show("sudo cat " + checks.PreloadPath)},
			{Text: "Check which package owns each library listed.", Command: "{ " + eachLibrary(`dpkg -S "$l" || rpm -qf "$l" || apk info --who-owns "$l"`) + "; } 2>&1 | cat -v"},
		},
		Contain: []Step{
			{Text: "Save the list.", Command: copyTo(checks.PreloadPath, saved("copy", checks.PreloadPath))},
			{Text: "Save the libraries it names, as library-1.so and so on, in the order of the list.", Command: showAll(makeDir + eachLibrary(`if sudo test -f "$l"; then sudo cp -p "$l" `+saveDir+`/library-$n.so; else echo "not on disk: $l"; fi`))},
			move(checks.PreloadPath, "If nobody can explain it, move the preload list away (programs start without it). Leave the libraries where they are: programs that run now still use them."),
			{Text: "Restart the host at a time you choose: programs that were running keep the library until they restart."},
		},
		Verify: "Rescan the host. A preload rootkit can hide files and processes from the host's own tools, so the safest path is to rebuild the machine from a clean image.",
		Note:   "Some software adds a preload on purpose: check who owns each library first.",
	}
}

var moduleName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]*$`)

func moduleGuide(e map[string]string) *Guide {
	name := e["name"]
	g := &Guide{
		Verify: "Rescan the host. A kernel rootkit can hide itself; if you suspect one, rebuild the machine from a clean image.",
	}
	if !moduleName.MatchString(name) {
		g.Investigate = []Step{{Text: "List the modules. The kernel does not normally allow a name like this one.", Command: show("cat /proc/modules")}}
		g.Contain = []Step{{Text: "Treat the host as compromised: cut it off from the network, once you have another way in such as a console, and rebuild it from a clean image."}}
		return g
	}
	g.Investigate = []Step{
		{Text: "See where the module came from, whether it is signed, and what uses it.", Command: showAll("/sbin/modinfo " + name + "; grep '^" + name + " ' /proc/modules")},
		{Text: "Look for when it was loaded.", Command: show("sudo journalctl -k --since -14d --no-pager | grep -i -F -- " + name)},
	}
	g.Contain = []Step{
		{Text: "Save a copy of the module file first. This fails when its file is gone, which is a warning sign, or when it is built into the kernel.", Command: makeDir + "sudo cp -p \"$(/sbin/modinfo -n " + name + ")\" " + saveDir + "/module-" + name},
		{Text: "Unload it if nothing needs it. A network or disk driver that is in use must stay.", Command: "sudo rmmod " + name},
		{Text: "Keep it from loading again.", Command: "printf '%s\\n' 'blacklist " + name + "' 'install " + name + " /bin/false' | sudo tee /etc/modprobe.d/driftkey-blacklist-" + name + ".conf"},
	}
	return g
}
