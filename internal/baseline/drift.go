package baseline

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/checks"
)

// Baseline-drift check IDs. They compare a host with its own baseline, so
// they are not part of checks.All.
const (
	CheckListener = "N1"
	CheckCron     = "S1"
	CheckUnit     = "S2"
	CheckSSHKey   = "S3"
	CheckAccount  = "A1"
	CheckProgram  = "X1"
)

// DriftCheckID returns the drift check that reports a new item of the kind,
// or "" when the kind has none (findings have no drift check).
func DriftCheckID(kind string) string {
	switch kind {
	case KindListener:
		return CheckListener
	case KindCron:
		return CheckCron
	case KindUnit:
		return CheckUnit
	case KindSSHKey:
		return CheckSSHKey
	case KindUser:
		return CheckAccount
	case KindProcessExe:
		return CheckProgram
	}
	return ""
}

var riskyDirs = []string{"/tmp/", "/dev/shm/", "/var/tmp/"}

// LowRisk reports whether a deep first scan may accept the item into the
// baseline without asking. A first scan may run on a host that is already
// compromised, so the places attackers use to stay on a machine are always
// asked about: admin-added cron jobs and system units, SSH keys, login
// accounts, ports open to the network, and anything running from a
// temporary or deleted file. Detections are never low risk.
func LowRisk(it Item) bool {
	d := it.Data
	switch it.Kind {
	case KindFinding, KindSSHKey:
		return false
	case KindProcessExe:
		return !riskyExe(d["exe"])
	case KindListener:
		return !riskyExe(d["exe"]) && (loopback(d["addr"]) || commonPorts[d["port"]])
	case KindCron:
		return stockCron(d["source"], d["command"])
	case KindUnit:
		p := d["path"]
		if isUserUnitPath(p) || riskyExe(strings.TrimLeft(firstWord(d["exec_start"]), "-@:+!")) {
			return false
		}
		if rest, ok := strings.CutPrefix(p, "/etc/systemd/system/"); ok {
			// An alias or mask made by systemctl points at a packaged unit
			// (or /dev/null) and adds no program of its own.
			if l := d["link"]; l == "/dev/null" || strings.HasPrefix(l, "/lib/systemd/system/") || strings.HasPrefix(l, "/usr/lib/systemd/system/") {
				return true
			}
			// Units placed directly in /etc/systemd/system are admin-made;
			// ones linked into a .wants folder normally point at a packaged
			// unit, so they pass when their program is a system one.
			return strings.Contains(rest, "/") && systemProgram(firstWord(d["exec_start"]))
		}
		return true
	case KindUser:
		uid, err := strconv.Atoi(d["uid"])
		if err != nil {
			return false
		}
		if d["name"] == "root" && uid == 0 {
			return true
		}
		return uid != 0 && (uid < 1000 || uid == 65534) && !loginShell(d["shell"])
	}
	return true
}

// stockCronJobs are cron lines that distribution packages install, by file
// and exact command, so an edited copy is still asked about.
var stockCronJobs = []struct {
	source  string
	command *regexp.Regexp
}{
	{"/etc/crontab", regexp.MustCompile(`^(cd / && run-parts( --report)? /etc/cron\.(hourly|daily|weekly|monthly)|test -x /usr/sbin/anacron \|\| \{ cd / && run-parts( --report)? /etc/cron\.(daily|weekly|monthly); \})$`)},
	{"/etc/cron.d/0hourly", regexp.MustCompile(`^run-parts /etc/cron\.hourly$`)},
	{"/etc/cron.d/e2scrub_all", regexp.MustCompile(`^test -e /run/systemd/system \|\| SERVICE_MODE=1 (/usr/lib/[a-z0-9_-]+/e2fsprogs/e2scrub_all_cron|/usr/libexec/e2fsprogs/e2scrub_all_cron|/sbin/e2scrub_all -A -r)$`)},
	{"/etc/cron.d/sysstat", regexp.MustCompile(`^command -v debian-sa1 > /dev/null && debian-sa1 (1 1|60 2)$`)},
	{"/etc/cron.d/popularity-contest", regexp.MustCompile(`^test -x /etc/cron\.daily/popularity-contest && /etc/cron\.daily/popularity-contest --crond$`)},
	{"/etc/cron.d/php", regexp.MustCompile(`^\[ -x /usr/lib/php/sessionclean \] && if \[ ! -d /run/systemd/system \]; then /usr/lib/php/sessionclean; fi$`)},
}

func stockCron(source, command string) bool {
	for _, j := range stockCronJobs {
		if j.source == source && j.command.MatchString(command) {
			return true
		}
	}
	return false
}

// commonPorts are system services that listen on the network on a stock
// Linux server: SSH, DNS, DHCP client, chrony and mDNS.
var commonPorts = map[string]bool{"22": true, "53": true, "68": true, "323": true, "546": true, "5353": true}

func loopback(addr string) bool {
	return strings.HasPrefix(addr, "127.") || addr == "::1" || addr == "[::1]" || addr == "localhost"
}

func loginShell(sh string) bool {
	if sh == "" {
		return false
	}
	for _, s := range []string{"nologin", "false", "/sync", "/halt", "/shutdown"} {
		if strings.HasSuffix(sh, s) {
			return false
		}
	}
	return true
}

func systemProgram(p string) bool {
	p = strings.TrimLeft(p, "-@:+!")
	for _, d := range []string{"/usr/", "/bin/", "/sbin/", "/lib/", "/snap/"} {
		if strings.HasPrefix(p, d) {
			return true
		}
	}
	return false
}

func firstWord(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, " \t"); i >= 0 {
		return s[:i]
	}
	return s
}

func riskyExe(exe string) bool {
	if strings.HasSuffix(exe, " (deleted)") {
		return true
	}
	for _, d := range riskyDirs {
		if strings.HasPrefix(exe, d) {
			return true
		}
	}
	return false
}

// DriftFinding builds the finding for an item that is new on the host, or,
// when old is not nil, a unit that changed. ok is false for kinds without a
// drift check. The finding's Key is "<check id>:<item key>".
func DriftFinding(it Item, old *Item) (f checks.Finding, ok bool) {
	id := DriftCheckID(it.Kind)
	if id == "" {
		return f, false
	}
	d := it.Data
	f = checks.Finding{CheckID: id, Key: id + ":" + it.Key, Evidence: map[string]string{}}
	for k, v := range d {
		if v != "" {
			f.Evidence[k] = v
		}
	}
	switch it.Kind {
	case KindListener:
		f.Technique, f.Severity = "T1571", checks.Medium
		f.Title = fmt.Sprintf("New listening port %s:%s (%s)", d["addr"], d["port"], orUnknown(d["process"]))
		f.Detail = "A program started accepting " + strings.ToUpper(d["proto"]) + " connections on this port, and it was not there when the baseline was taken. " +
			"Attackers open new ports for backdoors and remote access. If you installed or enabled this service, mark it as expected."
		if riskyExe(d["exe"]) {
			f.Severity = checks.High
			f.Detail += " The program runs from a temporary or deleted file, which is a strong warning sign."
		}
	case KindCron:
		f.Technique, f.Severity = "T1053.003", checks.High
		f.Title = fmt.Sprintf("New scheduled job in %s: %s", d["source"], d["command"])
		f.Detail = "A cron entry that was not in the baseline will run \"" + d["command"] + "\" as " + d["user"] + " on schedule \"" + d["schedule"] + "\". " +
			"Attackers add cron jobs so their access survives a reboot or cleanup. If you or your tools added it, mark it as expected."
	case KindUnit:
		f.Technique = "T1543.002"
		f.Severity = checks.Medium
		if strings.HasPrefix(d["path"], "/etc/systemd/system") || isUserUnitPath(d["path"]) {
			f.Severity = checks.High
		}
		what := "New systemd service"
		f.Detail = "A systemd unit that is not in the baseline can start a program at boot or on a timer. Attackers install units to stay on the machine. " +
			"If this came from software you installed, mark it as expected."
		if old != nil {
			what = "Changed systemd service"
			f.Detail = "This systemd unit exists in the baseline but its start command is different now (was: " + old.Data["exec_start"] +
				"). Attackers edit units so a trusted service starts their program. If you updated the software, mark it as expected."
			f.Evidence["previous_exec_start"] = old.Data["exec_start"]
		}
		f.Title = fmt.Sprintf("%s %s (%s)", what, d["name"], d["path"])
	case KindSSHKey:
		f.Technique, f.Severity = "T1098.004", checks.High
		f.Title = fmt.Sprintf("New SSH key can log in as %s", d["user"])
		f.Detail = "A public key was added to " + d["file"] + ". Whoever holds the matching private key can log in as " + d["user"] + " without a password. " +
			"If you did not add this key, treat it as a backdoor."
	case KindUser:
		f.Technique, f.Severity = "T1136.001", checks.High
		f.Title = fmt.Sprintf("New local account %s (uid %s)", d["name"], d["uid"])
		f.Detail = "A user account that was not in the baseline now exists on this machine. Attackers create accounts to get back in later."
		if d["uid"] == "0" {
			f.Severity = checks.Critical
			f.Detail += " This account has user id 0, which means it has full administrator (root) powers."
		}
	case KindProcessExe:
		f.Technique, f.Severity = "T1036", checks.Low
		f.Title = fmt.Sprintf("Program running for the first time: %s", d["exe"])
		f.Detail = "This program was not running when the baseline was taken. Many are harmless (a new tool, an update), but malware also shows up this way. " +
			"Check that you recognize it."
	}
	return f, true
}

func isUserUnitPath(p string) bool {
	return strings.Contains(p, "/.config/systemd/user/") || strings.HasPrefix(p, "/etc/systemd/user")
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown program"
	}
	return s
}

// Question phrases an item as a plain-English triage question.
func Question(it Item) string {
	d := it.Data
	switch it.Kind {
	case KindListener:
		return fmt.Sprintf("New listening port %s:%s (%s). Is this expected on this host?", d["addr"], d["port"], orUnknown(d["process"]))
	case KindUser:
		return fmt.Sprintf("Account %s (uid %s, shell %s). Should this account exist on this host?", d["name"], d["uid"], d["shell"])
	case KindCron:
		return fmt.Sprintf("Scheduled job in %s as %s (%s): %s. Is this expected?", d["source"], d["user"], d["schedule"], d["command"])
	case KindUnit:
		return fmt.Sprintf("Systemd unit %s (%s) runs %q. Is this expected?", d["name"], d["path"], d["exec_start"])
	case KindSSHKey:
		return fmt.Sprintf("SSH key %s may log in as %s (from %s). Do you recognize it?", d["fingerprint"], d["user"], d["file"])
	case KindProcessExe:
		return fmt.Sprintf("Program %s was running. Is it expected on this host?", d["exe"])
	case KindFinding:
		return fmt.Sprintf("Detection %s: %s. Is this known and harmless?", d["check_id"], it.Label)
	}
	return it.Label + ". Is this expected?"
}
