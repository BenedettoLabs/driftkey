package baseline

// Sources that were added later under kinds that already existed. A host
// scanned before has never been looked at for them, so they are covered
// apart from the rest of their kind.

import (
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
)

var newSUIDDirs = []string{"/etc/", "/run/", "/boot/", "/mnt/", "/media/"}

// SourceGroup names the later source an item comes from, "" for what was
// always collected.
func SourceGroup(it Item) string {
	d := it.Data
	switch it.Kind {
	case KindFile:
		return AutorunGroup(d["path"])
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
	switch it.Kind {
	case KindFile:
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
