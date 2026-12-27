package baseline

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/checks"
	"github.com/BenedettoLabs/driftkey/internal/collect"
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
	CheckProfile  = "S4"
	CheckModule   = "S6"
	CheckSudoers  = "A2"
	CheckSUID     = "A3"
)

// IsDrift reports a finding that only says something is new or changed, not that
// it does what attackers do. One with a line Driftkey itself takes for an
// attacker's is a detection.
func IsDrift(f checks.Finding) bool {
	ev := f.Evidence
	if ev["os"] != windowsOS && (ev["risky"] != "" || RiskyFileContent(ev["content"]) ||
		// A finding shows the content of these files as its lines.
		(f.CheckID == CheckProfile || f.CheckID == CheckSudoers) && RiskyFileContent(ev["lines"]) || f.CheckID == CheckCron && riskyCommand(ev["command"]) ||
		f.CheckID == CheckUnit && RiskyUnit(Item{Kind: KindUnit, Data: ev}, nil)) {
		return false
	}
	switch f.CheckID {
	case CheckListener, CheckCron, CheckUnit, CheckSSHKey, CheckAccount, CheckProgram, CheckProfile, CheckModule, CheckSudoers, CheckAutorun, CheckContainer, CheckManifest, CheckPlugins:
		return true
	case CheckSUID:
		// The same check also finds such programs in odd places.
		return !checks.RiskySUIDDir(f.Evidence["path"])
	}
	return false
}

// Basis says in words, for an AI, what a finding rests on.
func Basis(f checks.Finding) string {
	if IsDrift(f) {
		return "change: only new or different since the last review, which is not by itself a sign of attack"
	}
	return "detection: this is something attackers do"
}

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
	case KindFile:
		return CheckProfile
	case KindModule:
		return CheckModule
	case KindSUID:
		return CheckSUID
	case KindContainer:
		return CheckContainer
	}
	return ""
}

// driftID is the drift check for an item, "" when it has none. Items that
// a direct check already reports (the preload list, set-user-id files in
// odd places) get no second finding.
func driftID(it Item) string {
	if OnWindows(it) {
		return DriftCheckID(it.Kind)
	}
	switch it.Kind {
	case KindFile:
		p := it.Data["path"]
		if p == checks.PreloadPath {
			return ""
		}
		if g := AutorunGroup(p); g != "" {
			return autorunCheck(g)
		}
		if isSudoers(p) {
			return CheckSudoers
		}
	case KindSUID:
		if checks.RiskySUIDDir(it.Data["path"]) {
			return ""
		}
	}
	return DriftCheckID(it.Kind)
}

func isSudoers(p string) bool { return p == "/etc/sudoers" || strings.HasPrefix(p, "/etc/sudoers.d/") }

var riskyContent = collect.RiskyShell

// RiskyFileContent reports a watched file whose lines look like an attacker's.
func RiskyFileContent(content string) bool { return riskyContent.MatchString(content) }

var riskyDirs = []string{"/tmp/", "/dev/shm/", "/var/tmp/"}

// LowRisk reports whether a deep first scan may accept the item into the
// baseline without asking. A first scan may run on a host that is already
// compromised, so the places attackers use to stay on a machine are always
// asked about: admin-added cron jobs and system units, SSH keys, login
// accounts, ports open to the network, and anything running from a
// temporary or deleted file. Detections are never low risk.
func LowRisk(it Item) bool {
	if OnWindows(it) {
		return winLowRisk(it)
	}
	d := it.Data
	switch it.Kind {
	case KindFinding, KindSSHKey, KindContainer:
		return false
	case KindProcessExe:
		return !riskyExe(d["exe"])
	case KindListener:
		return !riskyExe(d["exe"]) && (loopback(d["addr"]) || commonPorts[d["port"]])
	case KindCron:
		return stockCron(d["source"], d["command"])
	case KindUnit:
		p := d["path"]
		if UnitGroup(p) == GroupGenerator {
			return d["link"] == "/dev/null"
		}
		if RiskyUnit(it, nil) || riskyExe(strings.TrimLeft(firstWord(d["exec_start"]), "-@:+!")) {
			return false
		}
		if UnitGroup(p) == GroupDropIn && !packaged(p) && !strings.HasPrefix(p, "/run/") {
			// An admin's or user's drop-in passes only when it runs nothing.
			return d["commands"] == "" && !isUserUnitPath(p)
		}
		if rest, ok := strings.CutPrefix(p, "/etc/systemd/user/"); ok {
			// Top-level aliases and masks of packaged units add nothing.
			return !strings.Contains(rest, "/") && (d["link"] == "/dev/null" || packaged(d["link"]))
		}
		if isUserUnitPath(p) {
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
	case KindFile:
		if d["path"] == checks.PreloadPath {
			return d["size"] == "0" || d["content"] == ""
		}
		if g := AutorunGroup(d["path"]); g != "" {
			// An at job is someone's own, like a crontab line, and few hosts
			// have a script that the SSH server runs.
			// A line of note in the login or SSH settings waits for a person too.
			return g != GroupAtJob && g != GroupSSHRC && d["risky"] == "" && d["runs"] == ""
		}
		if RiskyFileContent(d["content"]) {
			return false
		}
		// A sudo rule that needs no password is worth a look on a first scan.
		return !(isSudoers(d["path"]) && strings.Contains(strings.ToUpper(d["content"]), "NOPASSWD"))
	case KindModule:
		// Out-of-tree or unsigned modules are rare on a plain server.
		return !strings.ContainsAny(d["taint"], "OE")
	case KindSUID:
		p := d["path"]
		return !checks.RiskySUIDDir(p) && (strings.HasPrefix(p, "/usr/") || strings.HasPrefix(p, "/bin/") || strings.HasPrefix(p, "/sbin/") || strings.HasPrefix(p, "/snap/"))
	case KindUser:
		uid, err := strconv.Atoi(d["uid"])
		if err != nil || uid < 0 {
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
	{"/etc/cron.d/certbot", regexp.MustCompile(`^test -x /usr/bin/certbot -a \\! -d /run/systemd/system && perl -e 'sleep int\(rand\(43200\)\)' && certbot -q renew( --no-random-sleep-on-renew)?$`)},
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
		return true // the system then starts /bin/sh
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
	id := driftID(it)
	// A changed set-user-id file is reported even where a new one is left to
	// the direct check, which does not say what changed.
	if it.Kind == KindSUID && old != nil {
		id = CheckSUID
	}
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
	if OnWindows(it) {
		winFinding(it, old, &f)
		return f, true
	}
	if oddFinding(it, &f) || autorunFinding(it, old, &f) {
		return f, true
	}
	switch it.Kind {
	case KindListener:
		f.Technique, f.Severity = "T1571", checks.Medium
		f.Title = fmt.Sprintf("New listening port %s:%s (%s)", d["addr"], d["port"], orUnknown(d["process"]))
		f.Detail = "A program started accepting " + strings.ToUpper(d["proto"]) + " connections on this port, and it was not there when the baseline was taken. " +
			"Attackers open new ports for backdoors and remote access. If you installed or enabled this service, mark it as expected."
		if d["workload"] != "" {
			f.Detail += " It runs in a pod of " + d["workload"] + " that uses the host's network."
		}
		if riskyExe(d["exe"]) {
			f.Severity = checks.High
			f.Detail += " The program runs from a temporary or deleted file, which is a strong warning sign."
		}
	case KindCron:
		f.Technique, f.Severity = "T1053.003", checks.High
		f.Title = fmt.Sprintf("New scheduled job in %s: %s", d["source"], d["command"])
		f.Detail = "A cron entry that was not in the baseline will run \"" + d["command"] + "\" as " + d["user"] + " on schedule \"" + d["schedule"] + "\". " +
			"Attackers add cron jobs so their access survives a reboot or cleanup. If you or your tools added it, mark it as expected."
		if d["user"] == "root" && stockCron(d["source"], d["command"]) {
			f.Severity = checks.Low
			f.Detail += " The line is word for word the one the distribution's own package installs."
		}
	case KindUnit:
		unitFinding(&f, it, old)
	case KindSSHKey:
		if old != nil {
			keyFinding(&f, it, *old)
			break
		}
		delete(f.Evidence, "options_hash")
		delete(f.Evidence, "other_hash")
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
		} else if serviceAccount(d) {
			f.Severity = checks.Low
			f.Detail += " This one has no login shell and a system user id, as accounts have that software makes for its own service."
		}
	case KindFile:
		delete(f.Evidence, "content")
		if d["content"] != "" {
			f.Evidence["lines"] = d["content"]
		}
		verb := "New"
		if old != nil {
			verb = "Changed"
			f.Evidence["previous_sha256"] = old.Data["sha256"]
		}
		if id == CheckSudoers {
			f.Technique, f.Severity = "T1548.003", checks.High
			f.Title = fmt.Sprintf("%s sudo rules: %s", verb, d["path"])
			f.Detail = "The rules that decide who may run commands as root are different from the baseline. Attackers add rules (often with NOPASSWD) so an account they control can become root at any time. " +
				"If you or your configuration tools changed this file, mark it as expected."
		} else {
			f.Technique, f.Severity = "T1546.004", checks.Medium
			f.Title = fmt.Sprintf("%s shell startup file: %s", verb, d["path"])
			f.Detail = "This file runs every time someone logs in or opens a shell, and it is different from the baseline. Attackers hide commands here so they run again and again. " +
				"Editing your own .bashrc is common and harmless; check that the lines are yours."
		}
		if RiskyFileContent(d["content"]) {
			f.Severity = checks.High
			f.Detail += " Its lines include a pattern attackers use (a download piped to a shell, a network redirection, a decoder, a temporary folder or a command hook)."
		}
	case KindModule:
		f.Technique, f.Severity = "T1547.006", checks.Low
		f.Title = "New kernel module loaded: " + d["name"]
		f.Detail = "A kernel module that was not loaded in the baseline is running inside the kernel, with full control of the machine. " +
			"New hardware, drivers, firewalls and containers load modules too; rootkits do the same to hide."
		if strings.ContainsAny(d["taint"], "OE") {
			f.Severity = checks.High
			f.Detail += " The kernel marks this one as built outside the kernel tree or unsigned (" + d["taint"] + "), which ordinary distribution modules are not."
		}
	case KindSUID:
		if old != nil {
			suidChangeFinding(&f, it, *old)
			break
		}
		f.Technique, f.Severity = "T1548.001", checks.High
		f.Title = "New program that runs with " + orUnknown(d["owner"]) + " rights: " + d["path"]
		f.Detail = "This file has the set-user-id or set-group-id bit, so anyone who runs it gets its owner's rights, and it was not in the baseline. " +
			"Package updates sometimes add one; attackers add them to get root back. Check that a package owns it (dpkg -S or rpm -qf)."
	case KindProcessExe:
		f.Technique, f.Severity = "T1036", checks.Low
		f.Title = fmt.Sprintf("Program running for the first time: %s", d["exe"])
		f.Detail = "This program was not running when the baseline was taken. Many are harmless (a new tool, an update), but malware also shows up this way. " +
			"Check that you recognize it."
		if d["image"] != "" {
			f.Title = fmt.Sprintf("Program running for the first time in %s: %s", programPlace(d), d["exe"])
			f.Detail = "This program was not seen before in " + programPlace(d) + ". A new version, a health check or someone looking into a problem " +
				"starts one now and then, and so does an intruder who got into the container. Check that you recognize it."
		}
	case KindContainer:
		containerFinding(&f, it, old)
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
	if OnWindows(it) {
		return winQuestion(it)
	}
	if q := oddQuestion(it); q != "" {
		return q
	}
	switch it.Kind {
	case KindListener:
		return fmt.Sprintf("New listening port %s:%s (%s). Is this expected on this host?", d["addr"], d["port"], orUnknown(d["process"]))
	case KindUser:
		return fmt.Sprintf("Account %s (uid %s, shell %s). Should this account exist on this host?", d["name"], d["uid"], d["shell"])
	case KindCron:
		return fmt.Sprintf("Scheduled job in %s as %s (%s): %s. Is this expected?", d["source"], d["user"], d["schedule"], d["command"])
	case KindUnit:
		return unitQuestion(d)
	case KindSSHKey:
		q := fmt.Sprintf("SSH key %s may log in as %s (from %s). Do you recognize it?", d["fingerprint"], d["user"], d["file"])
		if d["other_hash"] != "" {
			q += " It is listed more than once with different limits, so check every line."
		}
		return q
	case KindContainer:
		return fmt.Sprintf("Container %s of %s (image %s) %s. Should it have this power over the host?", d["name"], d["workload"], d["image"], strings.ReplaceAll(d["power"], "\n", ", "))
	case KindProcessExe:
		if d["image"] != "" {
			return fmt.Sprintf("Program %s was running in %s. Is it expected?", d["exe"], programPlace(d))
		}
		return fmt.Sprintf("Program %s was running. Is it expected on this host?", d["exe"])
	case KindFile:
		if q := autorunQuestion(d); q != "" {
			return q
		}
		if isSudoers(d["path"]) {
			return fmt.Sprintf("Sudo rules in %s (owner %s). Are these rules expected?", d["path"], d["owner"])
		}
		return fmt.Sprintf("Startup file %s (owner %s). Are its commands yours?", d["path"], d["owner"])
	case KindModule:
		return fmt.Sprintf("Kernel module %s is loaded. Is it expected on this host?", d["name"])
	case KindSUID:
		return fmt.Sprintf("%s runs with %s rights for anyone (mode %s). Is it expected?", d["path"], orUnknown(d["owner"]), d["mode"])
	case KindFinding:
		return fmt.Sprintf("Detection %s: %s. Is this known and harmless?", d["check_id"], it.Label)
	}
	return it.Label + ". Is this expected?"
}
