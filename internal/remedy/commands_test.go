package remedy

import (
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/checks"
)

func commands(t *testing.T, check string, e map[string]string) string {
	t.Helper()
	g := For(checks.Finding{CheckID: check, Evidence: e})
	if g == nil {
		t.Fatalf("%s: no guide", check)
	}
	out := ""
	for _, s := range append(append([]Step{}, g.Investigate...), g.Contain...) {
		if s.Command != "" {
			out += s.Command + "\n"
		}
	}
	return out
}

var everyCheck = []string{"P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8", "P9", "N1", "S1", "S2", "S3", "S4", "S5", "S6", "S7", "S8", "S9", "A1", "A2", "A3", "L1", "L2", "L3", "X1", "P10", "P11", "S10", "S11", "K1", "K2", "K3", "K4", "K5", "K6"}

// Root's own folder gets nothing but the one evidence folder.
func TestSavesOnlyInTheEvidenceFolder(t *testing.T) {
	for _, id := range everyCheck {
		for _, p := range []string{"/tmp/.bashrc", "/etc/systemd/system/x.service.d/.bashrc", "/etc/cron.d/.ssh"} {
			c := commands(t, id, map[string]string{"pid": "42", "ppid": "7", "tracer_pid": "8", "exe": p, "path": p, "file": p, "source": p, "library": p,
				"name": "x.service", "user": "bo", "address": "203.0.113.9", "port": "81"})
			rest := strings.ReplaceAll(c, saveDir, "")
			rest = strings.ReplaceAll(rest, "/root/.ssh 2>/dev/null | grep", "") // S10 looks there
			rest = strings.ReplaceAll(rest, "/proc/$1/root", "")
			if strings.Contains(rest, "/root/") || strings.Contains(rest, "chmod 000") {
				t.Errorf("%s: writes elsewhere in root's folder:\n%s", id, c)
			}
			if strings.Contains(c, saveDir+"/.") || regexp.MustCompile(`-[0-9a-f]{8}-\.`).MatchString(c) {
				t.Errorf("%s: a hidden name:\n%s", id, c)
			}
		}
	}
}

func TestSameNameIsKeptApart(t *testing.T) {
	a, b := saved("copy", "/etc/systemd/system/a.service.d/10-limits.conf"), saved("copy", "/etc/systemd/system/b.service.d/10-limits.conf")
	if a == b || !strings.HasSuffix(a, "-10-limits.conf") || a != saved("copy", "/etc/systemd/system/a.service.d/10-limits.conf") {
		t.Error(a, b)
	}
}

// Text from the host must not reach the terminal as it is.
func TestOutputIsMadeSafe(t *testing.T) {
	raw := regexp.MustCompile(`\bcat (/|--|')|systemctl (cat|status|show)|\bss -|journalctl|\bps -|/maps|stat |modinfo [^-]|getent|lsattr|dmesg|kubectl (get|logs) |nsenter`)
	for _, id := range everyCheck {
		for _, c := range strings.Split(commands(t, id, map[string]string{"pid": "42", "path": "/etc/x", "name": "x", "source": "/etc/crontab", "file": "/home/bo/.ssh/authorized_keys",
			"user": "bo", "address": "203.0.113.9", "port": "81", "exe": "/tmp/x", "script": "/tmp/x.sh", "namespace": "shop", "pod": "shop/web"}), "\n") {
			if raw.MatchString(c) && !strings.Contains(c, "cat -v") && !strings.Contains(c, "| sudo -u ") && !strings.HasPrefix(c, "journalctl --list-boots") &&
				!strings.HasPrefix(c, "(umask 077; mkdir -p ~/driftkey-evidence") && !strings.HasSuffix(c, saveDir+"/kernel.txt >/dev/null") && !strings.HasSuffix(c, "/packet-sockets.txt >/dev/null") && !strings.Contains(c, "/mem of="+saveDir) {
				t.Errorf("%s prints host text as it is: %s", id, c)
			}
		}
	}
}

func TestProcessNumbers(t *testing.T) {
	for _, pid := range []string{"0", "00", "-1", "", "1; reboot", "12345678901"} {
		if digits(pid) != "PID" {
			t.Errorf("digits(%q) = %q", pid, digits(pid))
		}
	}
	for _, id := range []string{"P2", "P3", "P4", "P5", "P7", "P8", "L3"} {
		if c := commands(t, id, map[string]string{"pid": "1", "exe": "/usr/lib/systemd/systemd", "user": "bo"}); strings.Contains(c, "sudo kill") {
			t.Errorf("%s stops process 1:\n%s", id, c)
		}
	}
	// A socket unit's port is held by process 1.
	if c := commands(t, "N1", map[string]string{"port": "81", "process": "systemd", "exe": "/usr/lib/systemd/systemd"}); strings.Contains(c, "sudo kill") {
		t.Error(c)
	}
}

// A second account with user id 0 is root to pkill, and "0" is too.
func TestAccountsThatAreRoot(t *testing.T) {
	c := commands(t, "A1", map[string]string{"name": "toor", "uid": "0"})
	if strings.Contains(c, "pkill") || !strings.Contains(c, "sudo userdel -f toor") {
		t.Error(c)
	}
	if c := commands(t, "L1", map[string]string{"user": "bo", "address": "203.0.113.9"}); !strings.Contains(c, `if [ "$(id -u bo)" -gt 0 ]; then sudo pkill`) {
		t.Error(c)
	}
	for _, name := range []string{"0", "bo,root", "-r", "a b", "#0"} {
		for id, key := range map[string]string{"L1": "user", "A1": "name"} {
			if c := commands(t, id, map[string]string{key: name, "address": "203.0.113.9"}); strings.Contains(c, "pkill") || strings.Contains(c, "userdel") || strings.Contains(c, "passwd -l") {
				t.Errorf("%s %q:\n%s", id, name, c)
			}
		}
	}
}

// In a folder an account can write to, root must not follow its links.
func TestFilesAnAccountCanSwap(t *testing.T) {
	c := commands(t, "S3", map[string]string{"file": "/home/bo/.ssh/authorized_keys", "user": "bo"})
	if strings.Contains(c, "sudoedit /home") || !strings.Contains(c, "| sudo -u bo tee /home/bo/.ssh/authorized_keys") {
		t.Error(c)
	}
	if c := commands(t, "S4", map[string]string{"path": "/home/bo/.bashrc"}); !strings.Contains(c, "| sudo -u bo tee /home/bo/.bashrc") {
		t.Error(c)
	}
	c = commands(t, "A3", map[string]string{"path": "/tmp/.x/sudo"})
	if strings.Contains(c, "chmod u-s,g-s /tmp") || !strings.Contains(c, `d=$(sudo readlink -f /tmp/.x); if [ "$d" = /tmp/.x ]; then`) || !strings.Contains(c, "-links 1 -exec chmod") {
		t.Error(c)
	}
}

func TestNamesThatToolsMisread(t *testing.T) {
	if c := owners(`/usr/bin/s?`); !strings.Contains(c, `dpkg -S '/usr/bin/s\?' || dpkg -S '/bin/s\?'`) {
		t.Error(c)
	}
	for _, pkg := range []string{"bash-", "-y", "./x.deb", "/tmp/x.deb", "a b"} {
		if c := commands(t, "S8", map[string]string{"path": "/usr/bin/x", "package": pkg}); strings.Contains(c, "--reinstall") {
			t.Errorf("%q: %s", pkg, c)
		}
	}
	if c := commands(t, "S8", map[string]string{"path": "/usr/bin/x", "package": "libstdc++"}); !strings.Contains(c, "--reinstall libstdc++") {
		t.Error(c)
	}
	if c := commands(t, "S6", map[string]string{"name": "x; reboot"}); strings.Contains(c, "reboot") {
		t.Error(c)
	}
	if c := commands(t, "P9", map[string]string{"pid": "42", "mount_point": "/home"}); strings.Contains(c, "umount") {
		t.Error(c)
	}
}

func TestProgramOf(t *testing.T) {
	for in, want := range map[string]string{
		"/opt/x/run --once":                   "/opt/x/run",
		"-/usr/bin/env FOO=1 /tmp/a.sh":       "/tmp/a.sh",
		`/bin/sh -c "/tmp/x >/dev/null 2>&1"`: "/tmp/x",
		"/bin/sh -c 'curl x | sh'":            "",
		"run-parts /etc/cron.hourly":          "",
		"/usr/bin/python3 /usr/lib/x.py":      "",
	} {
		if got := programOf(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestAFileThatWasPutBackIsListedOnceMore(t *testing.T) {
	e := map[string]string{"path": "/etc/sudoers.d/x"}
	if g := For(checks.Finding{CheckID: "A2", Evidence: e}); strings.Contains(g.Verify, "once more") {
		t.Error(g.Verify)
	}
	e["previous_sha256"] = "ab"
	if g := For(checks.Finding{CheckID: "A2", Evidence: e}); !strings.Contains(g.Verify, "once more") {
		t.Error(g.Verify)
	}
}

// A new file of its own can go as a whole; one that was there before cannot.
func TestAWholeNewFile(t *testing.T) {
	for p, want := range map[string]bool{"/etc/udev/rules.d/x.rules": true, "/etc/sudoers.d/x": true, "/etc/sudoers": false, "/etc/profile": false} {
		if c := commands(t, "S7", map[string]string{"path": p}); strings.Contains(c, "sudo mv") != want {
			t.Errorf("%s:\n%s", p, c)
		}
		if c := commands(t, "S7", map[string]string{"path": p, "previous_sha256": "ab"}); strings.Contains(c, "sudo mv") {
			t.Errorf("%s:\n%s", p, c)
		}
	}
}

// Without root's search path, Debian looks as if it had no usermod.
func TestToolsAreLookedUpAsRoot(t *testing.T) {
	if c := commands(t, "A1", map[string]string{"name": "bo", "uid": "1001"}); !strings.Contains(c, "if sudo sh -c 'command -v usermod' >/dev/null; then sudo usermod -L -e 1 bo;") {
		t.Error(c)
	}
}

// Every command must be one a plain shell can read, also with hostile values.
func TestCommandsAreShell(t *testing.T) {
	evil := "/tmp/a 'b\" $(reboot) `reboot`;\\"
	for _, id := range everyCheck {
		for _, box := range []string{"", "abc", "yes"} {
			for _, v := range []string{"/etc/x", "/home/bo/.kube/config", evil} {
				c := commands(t, id, map[string]string{"pid": "42", "exe": v, "script": v, "library": v, "path": v, "paths": v + ", /etc/y", "count": "2", "name": v, "source": v, "file": v,
					"user": v, "namespace": v, "pod": "shop/" + v, "workload": "shop/" + v, "container": box, "port": "81"})
				if out, err := exec.Command("sh", "-n", "-c", c).CombinedOutput(); err != nil {
					t.Errorf("%s: %s\n%s", id, out, c)
				}
			}
		}
	}
}

func TestServicesTheHostNeedsAreNotKilled(t *testing.T) {
	for _, id := range []string{"P10", "P11"} {
		for _, exe := range []string{"/usr/lib/systemd/systemd-networkd", "/usr/bin/dbus-daemon", "/usr/lib/systemd/systemd"} {
			if c := commands(t, id, map[string]string{"pid": "42", "exe": exe}); strings.Contains(c, "sudo kill") {
				t.Errorf("%s stops %s:\n%s", id, exe, c)
			}
		}
		c := commands(t, id, map[string]string{"pid": "42", "exe": "/usr/sbin/sshd"})
		if i := strings.Index(c, "systemctl restart ssh"); i < 0 || i > strings.Index(c, "sudo kill -9 42") {
			t.Errorf("%s:\n%s", id, c)
		}
		if c := commands(t, id, map[string]string{"pid": "42", "exe": "/tmp/systemd-networkd"}); !strings.Contains(c, "sudo kill -9 42") {
			t.Errorf("%s:\n%s", id, c)
		}
	}
}

// The name of a script ends at its first space in a finding, so the guide shows
// how to see the whole name.
func TestScriptNameWithASpace(t *testing.T) {
	c := commands(t, "P2", map[string]string{"pid": "42", "exe": "/usr/bin/dash", "script": "/tmp/dk"})
	if !strings.Contains(c, "/proc/42/cmdline | tr") {
		t.Errorf("does not show the arguments one by one:\n%s", c)
	}
}

func TestAChangeThatWasTakenBack(t *testing.T) {
	c := commands(t, "S7", map[string]string{"path": "/etc/pam.d/su", "put_back": "yes"})
	if strings.Contains(c, "/etc/pam.d/su") {
		t.Errorf("touches what was accepted:\n%s", c)
	}
}

// An interactive bash of an older version (seen in 3.2) replaces !! even between single quotes, when
// these stand in a "$(...)": the command before could then close the quotes.
func TestNoHostTextInDoubleQuotes(t *testing.T) {
	evil := "/home/u/;touch pwned;!!/.x"
	for _, id := range everyCheck {
		c := commands(t, id, map[string]string{"pid": "42", "ppid": "7", "exe": evil, "path": evil, "file": evil, "source": evil, "library": evil, "script": evil,
			"name": evil, "user": evil, "link": evil, "commands": "ExecStart=/home/u/!!/x", "unit": evil, "address": evil, "port": "81", "command": evil, "paths": evil, "count": "1"})
		single, double := false, false
		for i := 0; i < len(c); i++ {
			switch {
			case c[i] == '\\' && !single:
				i++
			case c[i] == '\'' && !double:
				single = !single
			case c[i] == '"' && !single:
				double = !double
			case c[i] == '!' && !single && !strings.HasPrefix(c[i:], "! "):
				t.Fatalf("%s: a ! of the host is open to the shell in\n%s", id, c)
			}
		}
	}
}
