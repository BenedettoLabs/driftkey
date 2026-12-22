package baseline

import (
	"fmt"
	"strconv"

	"github.com/BenedettoLabs/driftkey/internal/checks"
	"github.com/BenedettoLabs/driftkey/internal/collect"
)

// Lines of a crontab, authorized_keys or passwd file that Driftkey cannot
// read, and crontab variables that change what the jobs run, are items of the
// file's own kind. They need their own wording: they are not a job, a key or
// an account.

type oddKind int

const (
	notOdd oddKind = iota
	oddCronVariable
	oddCronLine
	oddKeyLine
	oddPasswdLine
)

func oddKindOf(it Item) oddKind {
	d := it.Data
	switch {
	case it.Kind == KindCron && d["schedule"] == collect.CronEnvironment:
		return oddCronVariable
	case it.Kind == KindCron && d["schedule"] == collect.CronUnreadable:
		return oddCronLine
	case it.Kind == KindSSHKey && d["type"] == collect.KeyUnreadable:
		return oddKeyLine
	case it.Kind == KindUser && d["uid"] == strconv.Itoa(collect.UIDUnreadable):
		return oddPasswdLine
	}
	return notOdd
}

// oddLabel is the item's label, reworded when it is one of these lines.
func oddLabel(it Item) string {
	d := it.Data
	switch oddKindOf(it) {
	case oddCronVariable:
		return fmt.Sprintf("Crontab setting %s (in %s)", d["command"], d["source"])
	case oddCronLine:
		return fmt.Sprintf("Unreadable crontab line: %s (in %s)", d["command"], d["source"])
	case oddKeyLine:
		return fmt.Sprintf("Unreadable SSH key line %s for %s (%s)", d["fingerprint"], d["user"], d["file"])
	case oddPasswdLine:
		return "/etc/passwd: " + d["name"]
	}
	return it.Label
}

// oddFinding words the finding for a new line of this sort. f already has its
// check, key and evidence.
func oddFinding(it Item, f *checks.Finding) bool {
	d := it.Data
	switch oddKindOf(it) {
	case oddCronVariable:
		f.Technique, f.Severity = "T1053.003", checks.High
		f.Title = fmt.Sprintf("New crontab setting in %s: %s", d["source"], d["command"])
		f.Detail = "This setting changes which program the jobs in this file run, or what those programs load, and it was not in the baseline. " +
			"Attackers use it to take over a job without touching the job's own line. If you or your tools added it, mark it as expected."
	case oddCronLine:
		f.Technique, f.Severity = "T1053.003", checks.Medium
		f.Title = "New crontab line that Driftkey cannot read in " + d["source"]
		f.Detail = "This line is not a job, a setting or a comment that Driftkey understands, and it was not in the baseline. Most cron programs refuse such a line, but some may run it. " +
			"Read the file and check that the line belongs there."
	case oddKeyLine:
		f.Technique, f.Severity = "T1098.004", checks.High
		f.Title = "New line that Driftkey cannot read in the SSH keys of " + d["user"]
		f.Detail = "A line was added to " + d["file"] + " that Driftkey cannot read as a key. The SSH server may still accept it, and then whoever holds the matching private key can log in as " + d["user"] + ". " +
			"List the file with ssh-keygen -lf, and remove the line if you do not know it."
	case oddPasswdLine:
		f.Technique, f.Severity = "T1136.001", checks.Medium
		f.Title = "New line that Driftkey cannot read in /etc/passwd: " + d["name"]
		f.Detail = "This line does not have the form of an account, and it was not in the baseline. Most systems ignore such a line, but some may read it as an account, even one with administrator (root) powers. " +
			"Read the file and correct or remove the line."
	default:
		return false
	}
	return true
}

// oddQuestion is the triage question for a line of this sort, "" for others.
func oddQuestion(it Item) string {
	d := it.Data
	switch oddKindOf(it) {
	case oddCronVariable:
		return fmt.Sprintf("Setting %s in %s changes what its jobs run. Is this expected?", d["command"], d["source"])
	case oddCronLine:
		return fmt.Sprintf("Driftkey cannot read this line in %s: %s. Does it belong there?", d["source"], d["command"])
	case oddKeyLine:
		return fmt.Sprintf("Driftkey cannot read a line in %s, which decides who may log in as %s. Do you know it? %s", d["file"], d["user"], d["comment"])
	case oddPasswdLine:
		return fmt.Sprintf("Driftkey cannot read a line in /etc/passwd: %s. Do you know it?", d["name"])
	}
	return ""
}
