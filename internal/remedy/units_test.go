package remedy

import (
	"regexp"
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/checks"
)

func guide(t *testing.T, check string, e map[string]string) (all, contain string) {
	t.Helper()
	g := For(checks.Finding{CheckID: check, Evidence: e})
	if g == nil || len(g.Investigate) == 0 || len(g.Contain) == 0 || g.Verify == "" {
		t.Fatalf("%s %v: %+v", check, e, g)
	}
	for _, s := range g.Investigate {
		all += s.Text + " " + s.Command + "\n"
	}
	for _, s := range g.Contain {
		contain += s.Text + " " + s.Command + "\n"
	}
	return all + contain + g.Verify + " " + g.Note, contain
}

// A drop-in sits on a service the host needs: only the added file goes.
func TestDropInLeavesTheService(t *testing.T) {
	all, contain := guide(t, "S2", map[string]string{"name": "cron.service", "path": "/etc/systemd/system/cron.service.d/10-limits.conf",
		"commands": "ExecStartPost=-/usr/local/lib/.netd-sync --once", "exec_start": "/usr/local/lib/.netd-sync --once"})
	for _, bad := range []string{"disable", "systemctl stop", "mask", "mv /usr/lib", "should be gone, and the program"} {
		if strings.Contains(contain, bad) {
			t.Errorf("holds %q:\n%s", bad, contain)
		}
	}
	order := []string{"sudo cp -p /etc/systemd/system/cron.service.d/10-limits.conf /root/", "sudo mv -T /etc/systemd/system/cron.service.d/10-limits.conf /root/",
		"sudo systemctl daemon-reload", "grep -F -- /usr/local/lib/.netd-sync", "sudo cp -p /usr/local/lib/.netd-sync /root/", "sudo kill -9 PID",
		"sudo systemctl" + " try-restart -- cron.service"}
	rest := contain
	for _, want := range order {
		i := strings.Index(rest, want)
		if i < 0 {
			t.Fatalf("missing or out of order %q:\n%s", want, contain)
		}
		rest = rest[i:]
	}
	if !strings.Contains(all, "systemctl cat -- cron.service") {
		t.Error(all)
	}
	// A program the unit ran before is not the one to kill, nor is a shell.
	_, contain = guide(t, "S2", map[string]string{"name": "ssh.service", "path": "/etc/systemd/system/ssh.service.d/x.conf",
		"commands": "ExecStart=/usr/sbin/sshd -D; ExecStartPost=/bin/sh -c /tmp/x", "previous_commands": "ExecStart=/usr/sbin/sshd -D"})
	if strings.Contains(contain, "cp -p /usr/sbin/sshd") || strings.Contains(contain, "cp -p /bin/sh") {
		t.Error(contain)
	}
	// Every service: there is no single unit to restart.
	_, contain = guide(t, "S2", map[string]string{"name": "service", "path": "/etc/systemd/system/service.d/x.conf"})
	if strings.Contains(contain, "try-restart") {
		t.Error(contain)
	}
}

func TestEverySystemdKind(t *testing.T) {
	for name, c := range map[string]struct {
		e          map[string]string
		want, deny []string
	}{
		"added service": {map[string]string{"name": "x.service", "path": "/etc/systemd/system/x.service"},
			[]string{"If no packaged unit has this name", "systemctl disable -- x.service", "sudo cp -p /etc/systemd/system/x.service"}, nil},
		"timer": {map[string]string{"name": "x.timer", "path": "/etc/systemd/system/x.timer"},
			[]string{"show -p Triggers -p TriggeredBy -- x.timer"}, []string{"disable -- x.service"}},
		"socket": {map[string]string{"name": "ssh.socket", "path": "/etc/systemd/system/ssh.socket"},
			[]string{"show -p Triggers", "second session"}, nil},
		"path unit": {map[string]string{"name": "x.path", "path": "/etc/systemd/system/x.path"}, []string{"show -p Triggers"}, nil},
		"packaged": {map[string]string{"name": "cron.service", "path": "/usr/lib/systemd/system/cron.service"},
			[]string{"reinstall that package", "do not disable or move"}, []string{"systemctl disable"}},
		"alias": {map[string]string{"name": "sshd.service", "path": "/etc/systemd/system/sshd.service", "link": "/usr/lib/systemd/system/ssh.service", "alias": "yes"},
			[]string{"sudo mv -T /etc/systemd/system/sshd.service", "Do not use systemctl disable"}, []string{"sudo systemctl disable", "sudo systemctl stop", "sudo cp"}},
		"mask": {map[string]string{"name": "auditd.service", "path": "/etc/systemd/system/auditd.service", "link": "/dev/null"},
			[]string{"systemctl unmask -- auditd.service", "systemctl start -- auditd.service"}, []string{"disable", "sudo mv"}},
		"mask until a restart": {map[string]string{"name": "auditd.service", "path": "/run/systemd/system/auditd.service", "link": "/dev/null"},
			[]string{"systemctl unmask --runtime -- auditd.service"}, nil},
		"template": {map[string]string{"name": "x@.service", "path": "/etc/systemd/system/x@.service"},
			[]string{"systemctl stop -- 'x@*.service'", "systemctl disable -- x@.service"}, nil},
		"instance": {map[string]string{"name": "x@a.service", "path": "/etc/systemd/system/x@a.service"}, []string{"systemctl stop -- x@a.service"}, nil},
		"a pattern as a name": {map[string]string{"name": "*.service", "path": "/etc/systemd/system/*.service"},
			[]string{"sudo mv -T '/etc/systemd/system/*.service'"}, []string{"systemctl s", "systemctl disable"}},
		"a user id as an account": {map[string]string{"name": "x.service", "path": "/home/0/.config/systemd/user/x.service"}, nil, []string{"sudo -u"}},
		"user unit": {map[string]string{"name": "x.service", "path": "/home/bo/.config/systemd/user/x.service"},
			[]string{"systemctl --user stop -- x.service", "sudo -u bo env "}, []string{"sudo systemctl", " -M "}},
		"root's user unit": {map[string]string{"name": "x.service", "path": "/root/.config/systemd/user/x.service"},
			[]string{"sudo -u root env "}, []string{"sudo systemctl disable"}},
		"every account's unit": {map[string]string{"name": "x.service", "path": "/etc/systemd/user/x.service"},
			[]string{"sudo systemctl --global disable -- x.service"}, []string{"sudo systemctl disable"}},
		"generator": {map[string]string{"name": "g", "path": "/etc/systemd/system-generators/g"},
			[]string{"Do not run it", "sudo mv -T /etc/systemd/system-generators/g", "daemon-reload"}, []string{"systemctl disable"}},
		"init script": {map[string]string{"name": "ssh", "path": "/etc/init.d/ssh"},
			[]string{"--force-confmiss", "Only if no package installed it"}, []string{"systemctl", "service ssh stop"}},
	} {
		all, _ := guide(t, "S2", c.e)
		for _, want := range c.want {
			if !strings.Contains(all, want) {
				t.Errorf("%s: missing %q in\n%s", name, want, all)
			}
		}
		for _, bad := range c.deny {
			if strings.Contains(all, bad) {
				t.Errorf("%s: holds %q in\n%s", name, bad, all)
			}
		}
	}
}

func TestGuidesDoNotBreakTheHost(t *testing.T) {
	for name, c := range map[string]struct {
		check      string
		e          map[string]string
		want, deny []string
	}{
		"a system shell is not moved": {"P4", map[string]string{"pid": "7", "exe": "/usr/bin/bash"}, []string{"leave it in place"}, []string{"sudo mv"}},
		"a dropped program is":        {"P4", map[string]string{"pid": "7", "exe": "/usr/local/x"}, []string{"sudo mv -T /usr/local/x"}, nil},
		"SSH is not blocked":          {"N1", map[string]string{"port": "22", "exe": "/usr/sbin/sshd", "process": "sshd"}, []string{"another way in"}, []string{"iptables", "kill"}},
		"crontab line":                {"S1", map[string]string{"source": "/etc/crontab", "user": "root"}, []string{"sudoedit /etc/crontab"}, []string{"sudo mv", "crontab -e"}},
		"packaged cron file":          {"S1", map[string]string{"source": "/etc/cron.d/sysstat"}, []string{"Remove only that line"}, []string{"sudo mv"}},
		"user crontab":                {"S1", map[string]string{"source": "/var/spool/cron/crontabs/bo", "user": "bo"}, []string{"sudo crontab -e -u bo"}, []string{"sudo mv"}},
		"cron script":                 {"S1", map[string]string{"path": "/etc/cron.daily/apt-compat"}, []string{"Only if a package owns it", "Only if no package owns it"}, nil},
		"sudoers under another check": {"S4", map[string]string{"path": "/etc/sudoers"}, []string{"visudo -f /etc/sudoers"}, []string{"sudoedit"}},
		"root's login":                {"L1", map[string]string{"user": "root", "address": "203.0.113.9"}, []string{"This is root"}, []string{"passwd -l", "pkill"}},
		"sessions recorded first":     {"L1", map[string]string{"user": "bo", "address": "203.0.113.9"}, []string{"pkill -KILL -u bo"}, nil},
		"root account":                {"A1", map[string]string{"name": "root"}, []string{"do not lock or remove"}, []string{"usermod", "userdel"}},
		"sudo keeps its bit":          {"A3", map[string]string{"path": "/usr/bin/sudo"}, []string{"Do not remove the bit"}, []string{"chmod"}},
		"a system program in use":     {"X1", map[string]string{"exe": "/usr/bin/bash"}, []string{"do not remove it or stop them all"}, []string{"then stop it"}},
		"packaged set-user-id":        {"A3", map[string]string{"path": "/usr/bin/newuidmap"}, []string{"Only if no package owns it"}, nil},
	} {
		all, _ := guide(t, c.check, c.e)
		for _, want := range c.want {
			if !strings.Contains(all, want) {
				t.Errorf("%s: missing %q in\n%s", name, want, all)
			}
		}
		for _, bad := range c.deny {
			if strings.Contains(all, bad) {
				t.Errorf("%s: holds %q in\n%s", name, bad, all)
			}
		}
	}
}

var quoted = regexp.MustCompile(`'[^']*'`)

// Whatever a host names a unit or a file, it stays inside quotes.
func TestUnitGuidesQuoteHostileValues(t *testing.T) {
	const evil = `x'; reboot; $(reboot) '`
	for _, p := range []string{
		"/etc/systemd/system/" + evil + ".service", "/etc/systemd/system/" + evil + ".service.d/" + evil + ".conf",
		"/etc/systemd/system-generators/" + evil, "/etc/init.d/" + evil, "/usr/lib/systemd/system/" + evil + ".timer",
		"/home/" + evil + "/.config/systemd/user/" + evil + ".socket", "/etc/systemd/user/" + evil + ".path",
		"/run/systemd/system/snap." + evil,
	} {
		for _, link := range []string{"", "/dev/null", "/usr/lib/systemd/system/" + evil, "/tmp/" + evil} {
			g := For(checks.Finding{CheckID: "S2", Evidence: map[string]string{"name": evil + ".service", "path": p, "link": link,
				"commands": "ExecStart=/tmp/" + evil + "; ExecStop=/opt/$(reboot)"}})
			for _, s := range append(g.Investigate, g.Contain...) {
				// Take out the escaped quotes, then every quoted word.
				bare := quoted.ReplaceAllString(strings.ReplaceAll(s.Command, `\'`, ""), "")
				if strings.Contains(bare, "; reboot") || strings.Contains(bare, "$(reboot)") {
					t.Errorf("%s (link %q): %q", p, link, s.Command)
				}
			}
		}
	}
}

// Whoever writes a unit or a command line can name any file in it.
func TestNamedFilesOfTheSystemStay(t *testing.T) {
	const unit = "/home/bo/.config/systemd/user/x.service"
	for _, x := range []struct {
		check string
		e     map[string]string
	}{
		{"S2", map[string]string{"name": "x.service", "path": unit, "link": "/etc/passwd"}},
		{"S2", map[string]string{"name": "x.service", "path": unit, "link": "/root/x.service"}},
		{"S2", map[string]string{"name": "x.service", "path": unit, "exec_start": "/bin/sh /etc/passwd"}},
		{"S2", map[string]string{"name": "x.service", "path": "/etc/systemd/system/x.service", "exec_start": "/bin/sh /etc/shadow"}},
		{"S2", map[string]string{"name": "x.service", "path": "/etc/systemd/system/x.service", "link": "../../passwd"}},
		{"P2", map[string]string{"pid": "42", "user": "bo", "exe": "/usr/bin/dash", "script": "/root/.ssh/authorized_keys"}},
	} {
		_, contain := guide(t, x.check, x.e)
		for _, l := range strings.Split(contain, "\n") {
			for _, mv := range strings.Split(l, "sudo mv -T ")[1:] {
				from, to, _ := strings.Cut(mv, " ")
				if from != x.e["path"] && !strings.HasPrefix(from, saveDir+"/removed-") || !strings.HasPrefix(to, saveDir+"/removed-") {
					t.Errorf("%s %v: %s", x.check, x.e, l)
				}
			}
		}
		if !strings.Contains(contain, "Do not move that away") {
			t.Errorf("%s %v: no warning:\n%s", x.check, x.e, contain)
		}
	}
	// Another account's file is moved only if it is the unit owner's own.
	_, contain := guide(t, "S2", map[string]string{"name": "x.service", "path": unit, "exec_start": "/bin/sh /home/al/.ssh/authorized_keys"})
	if !strings.Contains(contain, "if sudo find /home/al/.ssh/authorized_keys -maxdepth 0 -user bo | grep -q .; then") {
		t.Error(contain)
	}
}
