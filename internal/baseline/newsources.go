package baseline

// Sources that were added later under kinds that already existed. A host
// scanned before has never been looked at for them, so they are covered
// apart from the rest of their kind.

import (
	"github.com/BenedettoLabs/driftkey/internal/checks"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

// Groups of such sources.
const (
	GroupCronVariable = "environment" // crontab settings
	GroupUnreadable   = "unreadable"  // lines of cron, keys or passwd
	GroupCronie       = "cronie"      // jobs starting "-" or "~"
	GroupSystemDir    = "systemdir"   // set-user-id files newly searched for
	GroupShellMore    = "shellmore"   // .bash_aliases and .bash_logout
	GroupSkelMore     = "skelmore"    // the same in /etc/skel
)

var newSUIDDirs = []string{"/etc/", "/run/", "/boot/", "/mnt/", "/media/"}

// SourceGroup names the later source an item comes from, "" for what was
// always collected.
func SourceGroup(it Item) string {
	d := it.Data
	if OnWindows(it) {
		return d["from"]
	}
	switch it.Kind {
	case KindFile:
		g := AutorunGroup(d["path"])
		if b := path.Base(d["path"]); b == ".bash_aliases" || b == ".bash_logout" {
			if g == GroupSkel {
				return GroupSkelMore
			}
			return GroupShellMore
		}
		return g
	case KindUnit:
		return UnitGroup(d["path"])
	case KindCron:
		switch s := d["schedule"]; {
		case s == collect.CronEnvironment:
			return GroupCronVariable
		case s == collect.CronUnreadable:
			return GroupUnreadable
		case strings.HasPrefix(s, "-") || strings.HasPrefix(s, "~"):
			return GroupCronie
		}
	case KindSSHKey:
		if d["type"] == collect.KeyUnreadable {
			return GroupUnreadable
		}
	case KindUser:
		if d["uid"] == strconv.Itoa(collect.UIDUnreadable) {
			return GroupUnreadable
		}
	case KindProcessExe:
		if d["image"] != "" {
			return GroupContainer
		}
	case KindSUID:
		if slices.ContainsFunc(newSUIDDirs, func(dir string) bool { return strings.HasPrefix(d["path"], dir) }) {
			return GroupSystemDir
		}
	}
	return ""
}

// RiskyFirstLook reports an item that is raised even the first time
// Driftkey looks where it is, on a host it already knows.
func RiskyFirstLook(it Item) bool {
	d := it.Data
	if OnWindows(it) {
		return false // what is dangerous there is a finding of its own
	}
	switch it.Kind {
	case KindFile:
		if SourceGroup(it) == GroupShellMore {
			return riskyShellFile(d["content"])
		}
		return SourceGroup(it) != "" && d["risky"] != ""
	case KindUnit:
		return RiskyUnit(it, nil)
	case KindCron:
		switch SourceGroup(it) {
		case GroupCronVariable: // ordinary values never become items
			return true
		case GroupCronie, GroupUnreadable:
			return riskyCommand(d["command"])
		}
	case KindSSHKey:
		return SourceGroup(it) == GroupUnreadable
	case KindUser:
		return d["uid"] == "0" && d["name"] != "root"
	case KindSUID:
		return d["owner"] == "root" && SourceGroup(it) == GroupSystemDir
	}
	return false
}

// RiskyFirstScan reports an item that is raised on the very first scan of a
// host, which may have been broken into long before. Everything there is new to
// Driftkey, so only what runs something from a bad place, or does what
// attackers' lines do, counts; the rest waits for review without an alert.
func RiskyFirstScan(it Item) bool {
	if OnWindows(it) {
		return false
	}
	if LowRisk(it) {
		return false
	}
	d := it.Data
	switch it.Kind {
	case KindCron:
		return riskyCommand(d["command"]) || RiskyFirstLook(it)
	case KindFile:
		if d["path"] == checks.PreloadPath || isSudoers(d["path"]) {
			return false // S5 has the first; a rule for sudo is no command
		}
		return RiskyFirstLook(it) || SourceGroup(it) == "" && AutorunGroup(d["path"]) == "" && attackerLine(d["content"])
	case KindUnit, KindUser:
		return RiskyFirstLook(it)
	}
	return false
}

// attackerLine is riskyShellFile for files that nobody has looked at yet.
// Version managers run from hidden folders in a home, and systemd and shell
// themes set PROMPT_COMMAND, so neither says anything by itself.
func attackerLine(content string) bool {
	for _, l := range joinContinued(strings.Split(content, "\n")) {
		l = strings.ReplaceAll(strings.ReplaceAll(l, "PROMPT_COMMAND=", ""), "PROMPT_COMMAND", "PROMPT")
		if plainAlias.MatchString(l) {
			continue
		}
		if RiskyFileContent(tmpDir.ReplaceAllString(l, "/x/")) || tmpDir.MatchString(l) && riskyRun(l) {
			return true
		}
	}
	return false
}

// plainAlias matches an alias that only lets aliases follow the command, or
// adds options or the kind of terminal: people write these, and they hide nothing.
var plainAlias = regexp.MustCompile(`^alias\s+(sudo|su|ssh|passwd)=["']?(?:TERM=[a-z0-9-]+\s+)?(sudo|su|ssh|passwd)(\s+-[A-Za-z]+)*\s*["']?$`)

// riskyShellFile is RiskyFileContent for files that people have had for years
// when Driftkey first looks at them: a line must run something from a bad
// place or do what attackers' lines do, not only name a temporary folder.
func riskyShellFile(content string) bool {
	for _, l := range joinContinued(strings.Split(content, "\n")) {
		if !plainAlias.MatchString(l) && riskyRun(l) {
			return true
		}
	}
	return false
}
