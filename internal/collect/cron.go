package collect

import (
	"context"
	"path"
	"regexp"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// CronEntry is one scheduled job.
type CronEntry struct {
	Source   string `json:"source"` // file it came from
	User     string `json:"user"`
	Schedule string `json:"schedule"` // "*/5 * * * *" or "@reboot"
	Command  string `json:"command"`
}

// userCronDirs hold one crontab per user, named after the user.
var userCronDirs = map[string]bool{
	"/var/spool/cron": true, "/var/spool/cron/crontabs": true,
	"/var/spool/cron/tabs": true, "/etc/crontabs": true,
}

// Cron reads system and per-user crontabs.
func Cron(ctx context.Context, t transport.Transport) ([]CronEntry, error) {
	out, err := runOK(ctx, t, transport.CronTabs())
	if out == nil {
		return nil, err
	}
	return ParseCron(out), err
}

var cronSpecials = map[string]bool{
	"@reboot": true, "@yearly": true, "@annually": true, "@monthly": true,
	"@weekly": true, "@daily": true, "@midnight": true, "@hourly": true,
}

var cronEnvRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*\s*=`)

// ParseCron parses the output of the cron script. Comments, blank lines,
// environment assignments and malformed lines are skipped. In user crontabs
// (a file in one of userCronDirs) the owner is the file name; elsewhere it
// is the field after the schedule.
func ParseCron(out []byte) []CronEntry {
	var entries []CronEntry
	for _, sec := range parseSections(out) {
		userFile := ""
		if userCronDirs[path.Dir(sec.Name)] {
			userFile = clean(path.Base(sec.Name))
		}
		for _, line := range sec.Lines {
			if len(entries) >= maxRecords {
				return entries
			}
			line = strings.TrimSpace(line)
			if line == "" || line[0] == '#' || cronEnvRe.MatchString(line) {
				continue
			}
			f := strings.Fields(line)
			n := 5 // schedule fields
			if f[0][0] == '@' {
				n = 1
				if !cronSpecials[f[0]] {
					continue
				}
			} else if c := f[0][0]; c != '*' && (c < '0' || c > '9') {
				continue // the minute field starts with a digit or *
			}
			need := n + 1 // at least one command word
			if userFile == "" {
				need++ // user field
			}
			if len(f) < need {
				continue
			}
			e := CronEntry{Source: clean(sec.Name), Schedule: clean(strings.Join(f[:n], " "))}
			rest := f[n:]
			if userFile != "" {
				e.User = userFile
			} else {
				e.User, rest = clean(rest[0]), rest[1:]
			}
			e.Command = clean(strings.Join(rest, " "))
			entries = append(entries, e)
		}
	}
	return entries
}
