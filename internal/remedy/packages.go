package remedy

import (
	"regexp"
	"strings"
)

var packageLog = showAll("sudo tail -n 50 /var/log/dpkg.log || sudo dnf history || sudo tail -n 50 /var/log/apk.log")

// packageName leaves out what a package manager reads as an option, a file, or
// (with a - at the end) an order to remove the package.
var packageName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9+._:-]*[A-Za-z0-9+])?$`)

// changedProgramGuide is the response guide for S8, a program that differs
// from its package.
func changedProgramGuide(e map[string]string) *Guide {
	q := Quote
	path, pkg := e["path"], e["package"]
	if path == "" { // many at once
		return &Guide{
			Investigate: []Step{
				{Text: "List every file that differs. A 5 in the third place means the content did.", Command: showAll("sudo dpkg -V || sudo rpm -Va || sudo apk audit --system")},
				{Text: "Ask how the host was built: an image that strips its programs, or a tool that installs over packaged files."},
				{Text: "Look for disk errors.", Command: show("sudo dmesg | grep -iE 'i/o error|ext4|xfs|nvme'")},
			},
			Contain: []Step{{Text: "If nobody can explain it, treat the host as compromised and rebuild it from a clean image."}},
			Verify:  "Rescan the host: the finding should be gone, or list fewer files.",
		}
	}
	g := &Guide{
		Investigate: []Step{
			{Text: "See when it was written. The change time (Change) cannot be set back with touch.", Command: show("sudo stat " + file(path))},
			{Text: "See what the package manager did around that time.", Command: packageLog},
			{Text: "Ask whether someone built, patched or edited it by hand. If not, look its hash up in your threat intelligence before you share the file itself."},
		},
		Contain: []Step{
			keep(path),
			{Text: "If an intruder replaced it, they had root: cut the host off from the network (have console access first), change passwords and keys used on it, and rebuild it from a clean image."},
		},
		Verify: "Rescan the host: the finding should be gone.",
		Note:   "The host's own tools may lie if they were replaced too. Compare the file on another machine when you can.",
	}
	if e["kind"] == "odd" {
		// Reading a pipe or a device can hang or fill the disk.
		g.Contain = g.Contain[1:]
	}
	if packageName.MatchString(pkg) {
		g.Contain = append(g.Contain, Step{Text: "If the cause was harmless, put the packaged file back.",
			Command: "sudo apt-get install --reinstall " + q(pkg) + " || sudo dnf reinstall " + q(pkg) + " || sudo apk fix " + q(pkg)})
	}
	return g
}

// strayProgramGuide is the response guide for S9, a program that belongs to
// no package.
func strayProgramGuide(e map[string]string) *Guide {
	q := Quote
	path := e["path"]
	if path == "" { // many at once
		return &Guide{
			Investigate: []Step{
				{Text: "See which were added last. An intruder's is often newer than the rest.", Command: show("sudo ls -ltc /usr/bin /usr/sbin | head -n 40")},
				{Text: "Ask how the host was built, and which installers copy programs into /usr/bin."},
			},
			Contain: []Step{{Text: "Look closer at each one nobody can explain before you remove it."}},
			Verify:  "Rescan the host: the finding should be gone, or list fewer files.",
		}
	}
	real := path
	if e["real_path"] != "" {
		real = e["real_path"]
	}
	g := &Guide{
		Investigate: []Step{
			{Text: "Confirm that no package has it.", Command: owners(real)},
			{Text: "See when it was written. The change time (Change) cannot be set back with touch.", Command: show("sudo stat " + file(path) + " " + file(real))},
			{Text: "See whether it is running or something starts it.", Command: showAll("sudo lsof " + file(real) + "; sudo grep -rlF -- " + q(path) + " /etc/systemd /etc/cron* /var/spool/cron /etc/pam.d")},
			{Text: "Ask whether someone or an installer put it there. If not, look its hash up in your threat intelligence before you share the file itself."},
		},
		Contain: []Step{
			keep(real),
			{Text: "If it is an intruder's, they had root: cut the host off from the network (have console access first), change passwords and keys used on it, and rebuild it from a clean image."},
		},
		Verify: "Rescan the host: the finding should be gone.",
	}
	if e["kind"] == "odd" || e["kind"] == "folder" {
		// Reading a pipe or a device can hang or fill the disk.
		g.Contain = g.Contain[1:]
		g.Investigate = append([]Step{{Text: "See what it is.", Command: show("sudo ls -la " + file(real))}}, g.Investigate...)
	}
	if strings.Contains(path, "/security/") {
		g.Note = "Take a login module out of the files in /etc/pam.d before you remove it, and keep a second session open: a missing module can lock everyone out."
	}
	return g
}
