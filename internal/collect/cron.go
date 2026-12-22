package collect

import (
	"context"
	"errors"
	"path"
	"regexp"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// CronEntry is one scheduled job.
type CronEntry struct {
	Source   string `json:"source"` // file it came from
	User     string `json:"user"`
	Schedule string `json:"schedule"` // "*/5 * * * *", "@reboot", CronEnvironment or CronUnreadable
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
	entries, perr := parseCron(out)
	return entries, errors.Join(err, perr)
}

var cronSpecials = map[string]bool{
	"@reboot": true, "@yearly": true, "@annually": true, "@monthly": true,
	"@weekly": true, "@daily": true, "@midnight": true, "@hourly": true,
}

// cronEnvRe matches a variable: cron allows quotes around the name and value.
var cronEnvRe = regexp.MustCompile(`^(?:"([^"=]+)"|'([^'=]+)'|([^\s"'=]+))\s*=\s*(.*)$`)

// cronVariables change which program a job runs or what it loads.
var cronVariables = map[string]bool{
	"SHELL": true, "PATH": true, "BASH_ENV": true, "ENV": true, "PYTHONPATH": true, "PYTHONSTARTUP": true,
	"PYTHONHOME": true, "PERL5LIB": true, "PERL5OPT": true, "RUBYOPT": true, "RUBYLIB": true, "NODE_OPTIONS": true,
}

// cronEnv reads a variable line. relevant is false for ones that do not
// change what runs, such as MAILTO.
func cronEnv(line string) (name, value string, relevant, ok bool) {
	m := cronEnvRe.FindStringSubmatch(line)
	if m == nil {
		return "", "", false, false
	}
	name, value = m[1]+m[2]+m[3], strings.TrimSpace(m[4])
	if n := len(value); n >= 2 && (value[0] == '"' || value[0] == '\'') && value[n-1] == value[0] {
		value = value[1 : n-1]
	}
	relevant = cronVariables[name] || strings.HasPrefix(name, "LD_") || strings.HasPrefix(name, "BASH_FUNC_")
	return name, value, relevant, true
}

var (
	stockShells = map[string]bool{"/bin/sh": true, "/bin/bash": true, "/usr/bin/sh": true, "/usr/bin/bash": true}
	stockPath   = map[string]bool{"/usr/local/sbin": true, "/usr/local/bin": true, "/usr/sbin": true, "/usr/bin": true, "/sbin": true, "/bin": true, "/snap/bin": true,
		"/usr/games": true, "/usr/local/games": true}
)

// StockEnvironment reports a variable that ordinary crontabs set to an
// ordinary value: a system shell, or a search path of system folders only.
func (e CronEntry) StockEnvironment() bool {
	if e.Schedule != CronEnvironment {
		return false
	}
	name, value, _ := strings.Cut(e.Command, "=")
	switch name {
	case "SHELL":
		return stockShells[value]
	case "PATH":
		for _, d := range strings.Split(value, ":") {
			if !stockPath[d] {
				return false
			}
		}
		return true
	}
	return false
}

// ParseCron parses the output of the cron script. Comments, blank lines and
// variables that do not change what runs are skipped. The other variables
// become entries with the schedule CronEnvironment, and lines that are not a
// job become entries with the schedule CronUnreadable. In user crontabs (a
// file in one of userCronDirs) the owner is the file name; elsewhere it is the
// field after the schedule.
func ParseCron(out []byte) []CronEntry {
	entries, _ := parseCron(out)
	return entries
}

func parseCron(out []byte) ([]CronEntry, error) {
	var (
		entries []CronEntry
		cut     []string
	)
	for _, sec := range parseSections(out) {
		source, userFile := clean(sec.Name), ""
		if userCronDirs[path.Dir(sec.Name)] {
			userFile = clean(path.Base(sec.Name))
		}
		if sec.Cut {
			cut = append(cut, source)
		}
		var odd oddLines
		for _, line := range sec.Lines {
			if len(entries) >= maxRecords {
				return entries, errTooMany
			}
			// Only what cron skips: other white space is part of the line.
			line = strings.Trim(line, " \t\r")
			if line == "" || line[0] == '#' {
				continue
			}
			if e, ok := cronJob(line, userFile); ok {
				e.Source = source
				entries = append(entries, e)
				continue
			}
			if name, value, relevant, ok := cronEnv(line); ok {
				if relevant {
					entries = append(entries, CronEntry{Source: source, User: userFile, Schedule: CronEnvironment, Command: clean(name + "=" + value)})
				}
				continue
			}
			if odd.keep(line) {
				entries = append(entries, CronEntry{Source: source, User: userFile, Schedule: CronUnreadable, Command: clean(line)})
			}
		}
		if text, hash, ok := odd.restOf(); ok {
			entries = append(entries, CronEntry{Source: source, User: userFile, Schedule: CronUnreadable, Command: text + " (" + hash + ")"})
		}
	}
	return entries, cutFiles(cut)
}

// cronJob reads a job line. A "-" before the schedule (do not log the job)
// and "~" (a random time in a range) are cronie's.
func cronJob(line, userFile string) (e CronEntry, ok bool) {
	f := strings.Fields(line)
	if len(f) == 0 {
		return e, false
	}
	n := 5 // schedule fields
	first := strings.TrimPrefix(f[0], "-")
	switch {
	case first == "":
		return e, false
	case first[0] == '@':
		n = 1
		if !cronSpecials[first] {
			return e, false
		}
	case !strings.ContainsRune("*~0123456789", rune(first[0])):
		return e, false // the minute field starts with a digit, * or ~
	}
	need := n + 1 // at least one command word
	if userFile == "" {
		need++ // user field
	}
	if len(f) < need {
		return e, false
	}
	e = CronEntry{User: userFile, Schedule: clean(strings.Join(f[:n], " "))}
	rest := f[n:]
	if userFile == "" {
		e.User, rest = clean(rest[0]), rest[1:]
	}
	e.Command = clean(strings.Join(rest, " "))
	return e, true
}
