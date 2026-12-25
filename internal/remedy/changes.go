package remedy

import "strings"

// Guides for things that are new or different since the baseline, where the
// obvious fix can take away something the host needs.

// systemPath reports a file in a folder that packages install into.
func systemPath(p string) bool {
	for _, d := range []string{"/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/snap/", "/opt/"} {
		if strings.HasPrefix(p, d) && !strings.HasPrefix(p, "/usr/local/") {
			return true
		}
	}
	return false
}

func listenerGuide(e map[string]string) *Guide {
	q := Quote
	port := digits(e["port"])
	g := &Guide{
		Investigate: []Step{{Text: "See which program owns the port.", Command: "sudo ss -tulpn | grep " + q(":"+port+" ")}},
		Verify:      "Rescan the host: the listening port should be gone.",
	}
	if exe := strings.TrimSuffix(e["exe"], " (deleted)"); exe != "" {
		g.Investigate = append(g.Investigate, Step{Text: "Check whether a package owns that program.", Command: "dpkg -S " + q(exe) + " || rpm -qf " + q(exe)},
			Step{Text: "Keep a copy of the program before you stop it.", Command: "sudo cp -p " + q(exe) + " /root/evidence-" + base(exe)})
	}
	if port == "22" || e["process"] == "sshd" {
		g.Contain = []Step{{Text: "This is SSH or its port: do not block or stop it until you have a console or another way in. Then check its settings, and which program really listens."}}
	} else {
		g.Contain = []Step{
			{Text: "If it is not yours, block the port until you know more. Make sure you do not connect through it.", Command: "sudo iptables -I INPUT -p " + proto(e["proto"]) + " --dport " + port + " -j DROP"},
			{Text: "Then stop the program and the service or job that starts it."},
		}
	}
	return g
}

func cronGuide(e map[string]string) *Guide {
	q := Quote
	// A script in a cron folder or an at job: the finding names the file.
	if p := e["path"]; p != "" {
		return &Guide{
			Investigate: []Step{
				{Text: "Read the whole file.", Command: "sudo cat " + q(p)},
				{Text: "Check when it was changed.", Command: "sudo stat " + q(p)},
				owner(p),
			},
			Contain: []Step{
				keep(p),
				{Text: "If a package owns it, do not move it: reinstall that package to put the script back."},
				move(p, "If no package owns it and you do not want it, move it away."),
			},
			Verify: "Rescan the host: the finding should be gone.",
		}
	}
	src := e["source"]
	edit := Step{Text: "Remove only that line. Leave the other lines and the file: they may be jobs the host needs.", Command: "sudo nano " + q(src)}
	if strings.HasPrefix(src, "/var/spool/cron/") {
		edit.Command = "sudo crontab -e -u " + q(e["user"])
	}
	return &Guide{
		Investigate: []Step{
			{Text: "Read the whole file the job is in.", Command: "sudo cat " + q(src)},
			{Text: "Check when it was changed and by which account.", Command: "sudo stat " + q(src)},
			owner(src),
		},
		Contain: []Step{
			{Text: "Keep a copy of the file.", Command: "sudo cp -p " + q(src) + " /root/backup-" + base(src)},
			edit,
		},
		Verify: "Rescan the host: the scheduled job should be gone, and the other jobs still listed.",
	}
}

func accountGuide(e map[string]string) *Guide {
	q := Quote
	name := e["name"]
	g := &Guide{
		Investigate: []Step{
			{Text: "See the account's details and groups.", Command: "id " + q(name) + "; getent passwd " + q(name)},
			{Text: "Check its logins.", Command: "last " + q(name) + " | head"},
		},
		Contain: []Step{
			{Text: "Record the account before you change it.", Command: "(id " + q(name) + "; getent passwd " + q(name) + ") | sudo tee /root/evidence-account-" + safe(name) + ".txt"},
			{Text: "Lock the account and expire it (reversible). Check first that it is not the one you log in with.", Command: "sudo usermod -L -e 1 " + q(name)},
			{Text: "Once you are sure, remove it and keep its home folder as evidence.", Command: "sudo userdel " + q(name)},
		},
		Verify: "Rescan the host: the account should be gone or locked.",
	}
	if name == "root" {
		g.Contain = []Step{{Text: "This is root: do not lock or remove it. Find out what changed about it (shell, home, password, keys) and put that back, keeping a second session open."}}
		g.Verify = "Rescan the host: root should be as you expect."
	}
	return g
}

func setuidGuide(e map[string]string) *Guide {
	q := Quote
	path := e["path"]
	g := &Guide{
		Investigate: []Step{
			{Text: "Check whether a package owns it.", Command: "dpkg -S " + q(path) + " || rpm -qf " + q(path)},
			{Text: "See what kind of file it is.", Command: "file " + q(path) + "; sudo stat " + q(path)},
		},
		Contain: []Step{
			{Text: "Keep a copy as evidence.", Command: "sudo cp --preserve=timestamps " + q(path) + " /root/evidence-" + base(path)},
			{Text: "Remove the set-user-id bit so it no longer grants extra rights.", Command: "sudo chmod u-s,g-s " + q(path)},
		},
		Verify: "Rescan the host: the file should no longer appear in the Owner-rights programs tab.",
	}
	if !systemPath(path) {
		return g
	}
	switch base(path) {
	case "sudo", "su", "pkexec", "passwd", "newgrp", "mount", "umount":
		g.Contain[1] = Step{Text: "Do not remove the bit: this program needs it, and without it you may lose your way to root. If it was changed, reinstall its package."}
	default:
		g.Contain[1].Text = "Packages give some programs this bit on purpose. Only if no package owns it, or its rights differ from the package's, remove the bit."
	}
	g.Verify = "Rescan the host. A program a package installed with this bit can be marked as expected."
	return g
}
