package checks

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

// lockedFiles is S10: files that not even root can change or delete until a
// setting is taken off (chattr +i or +a), where an intruder would keep a way
// back in. Malware does this so that a cleanup fails; administrators do it to
// a few well-known files on purpose.
type lockedFiles struct{}

func (lockedFiles) ID() string        { return "S10" }
func (lockedFiles) Technique() string { return "T1222.002" }

// lockedArea is a group of files that are one finding.
type lockedArea struct {
	name     string // part of the key
	what     string
	severity Severity
	places   []string // a path, or the start of one when it ends in "/"
}

// The first area with a matching place counts. Home folders and temporary
// folders are told by the path in areaOf.
var lockedAreas = []lockedArea{
	{"preload", "the list of libraries forced into programs", Medium, []string{"/etc/ld.so.preload", "/etc/ld.so.conf", "/etc/ld.so.conf.d/"}},
	// Hardening guides tell people to lock these.
	{"accounts", "the files with accounts and passwords", Low, []string{"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow"}},
	{"ssh", "the SSH server's settings", Low, []string{"/etc/ssh/"}},
	{"sudo", "the sudo rules", Medium, []string{"/etc/sudoers", "/etc/sudoers.d/"}},
	{"pam", "login rules and modules (PAM)", Medium, []string{"/etc/pam.d/", "/etc/pam.conf", "/etc/security/"}},
	{"cron", "scheduled jobs", Medium, []string{"/etc/crontab", "/etc/anacrontab", "/etc/cron.d/", "/etc/cron.hourly/", "/etc/cron.daily/", "/etc/cron.weekly/", "/etc/cron.monthly/", "/etc/crontabs/", "/etc/periodic/", "/var/spool/"}},
	{"services", "services and init scripts", Medium, []string{"/etc/systemd/", "/usr/lib/systemd/", "/lib/systemd/", "/run/systemd/", "/etc/init.d/", "/etc/rc.d/", "/etc/rc.local", "/etc/inittab", "/etc/local.d/"}},
}

var (
	lockedKeys    = lockedArea{name: "keys", what: "SSH keys", severity: Medium}
	lockedTemp    = lockedArea{name: "temp", what: "a temporary folder", severity: Medium}
	lockedStartup = lockedArea{name: "startup", what: "files that run at login or at startup", severity: Medium}
)

func areaOf(p string) lockedArea {
	switch {
	case underAny(p, tempPlaces...):
		return lockedTemp
	case strings.HasSuffix(p, "/.ssh") || strings.Contains(p, "/.ssh/"):
		return lockedKeys
	case strings.Contains(p, "/security/") && strings.Contains(p, "/lib"):
		return lockedAreas[slices.IndexFunc(lockedAreas, func(a lockedArea) bool { return a.name == "pam" })]
	case strings.Contains(p, "/.config/systemd/"):
		return lockedAreas[slices.IndexFunc(lockedAreas, func(a lockedArea) bool { return a.name == "services" })]
	}
	for _, a := range lockedAreas {
		for _, d := range a.places {
			if p == d || p+"/" == d || strings.HasSuffix(d, "/") && strings.HasPrefix(p, d) {
				return a
			}
		}
	}
	return lockedStartup
}

// lockedSigns finds, for a locked file, another sign that an intruder and not
// an administrator locked it; "" when there is none.
type lockedSigns struct {
	bad       map[string]string // by path
	extraRoot string            // an account with root's rights that is not root
}

func newLockedSigns(f collect.Facts) lockedSigns {
	s := lockedSigns{bad: map[string]string{}}
	note := func(p, text, why string) {
		if s.bad[p] == "" && hiddenCommand(text) {
			s.bad[p] = why
		}
	}
	for _, e := range f.Cron {
		note(e.Source, e.Command, "the job in it runs something from an unusual place or opens a network connection")
	}
	for _, u := range f.Units {
		for _, cmd := range append([]string{u.ExecStart}, u.Commands...) {
			note(u.Path, cmd, "the service in it runs something from an unusual place or opens a network connection")
		}
	}
	for _, w := range f.Files {
		if w.Path == PreloadPath && len(w.Lines) > 0 {
			s.bad[w.Path] = "it forces a library into every program"
		}
		for _, l := range w.Lines {
			note(w.Path, l, "a line in it runs something from an unusual place or opens a network connection")
		}
	}
	for _, p := range f.Changed {
		s.bad[p.Path] = "its content is not what its package installed"
	}
	for _, p := range f.Stray {
		s.bad[p.Path] = "no package installed it"
	}
	for _, u := range f.Users {
		if u.UID == 0 && u.Name != "root" && s.extraRoot == "" {
			s.extraRoot = u.Name
		}
	}
	return s
}

// hiddenCommand reports a command that names a file in a temporary folder or
// opens a connection from the shell.
func hiddenCommand(s string) bool {
	for _, p := range []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/dev/tcp/", "/dev/udp/"} {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

func (s lockedSigns) of(area string, l collect.ImmutableFile) string {
	if why := s.bad[l.Path]; why != "" {
		return why
	}
	name := l.Path[strings.LastIndex(l.Path, "/")+1:]
	switch {
	case area == "accounts" && s.extraRoot != "":
		return "the account " + s.extraRoot + " has the same rights as root"
	case area == "temp" && strings.Trim(l.Mode, "0246") != "":
		return "it is a program or folder in a place that is emptied from time to time"
	case strings.HasPrefix(name, ".") && name != ".placeholder" && (area == "temp" || area == "cron" || area == "services" || area == "sudo" || area == "pam"):
		return "its name is hidden"
	}
	return ""
}

// Run reports one finding per area, so that a whole folder that was locked is
// one thing to decide on.
func (c lockedFiles) Run(f collect.Facts) []Finding {
	if len(f.Immutable) == 0 {
		return nil
	}
	signs := newLockedSigns(f)
	type file struct {
		collect.ImmutableFile
		why string
	}
	groups := map[string][]file{}
	areas := map[string]lockedArea{}
	var order []string
	for _, l := range f.Immutable {
		a := areaOf(l.Path)
		if _, ok := areas[a.name]; !ok {
			areas[a.name] = a
			order = append(order, a.name)
		}
		groups[a.name] = append(groups[a.name], file{l, signs.of(a.name, l)})
	}
	slices.Sort(order)

	var out []Finding
	for _, name := range order {
		a, files := areas[name], groups[name]
		slices.SortFunc(files, func(x, y file) int {
			if (x.why != "") != (y.why != "") {
				if x.why != "" {
					return -1
				}
				return 1
			}
			return strings.Compare(x.Path, y.Path)
		})
		h := sha256.New()
		var paths []string
		all := slices.Clone(files)
		slices.SortFunc(all, func(x, y file) int { return strings.Compare(x.Path, y.Path) })
		for _, l := range all {
			h.Write([]byte(l.Path + "\x00"))
		}
		for _, l := range files[:min(len(files), maxListed)] {
			paths = append(paths, l.Path)
		}
		first := files[0]
		fd := Finding{
			CheckID: c.ID(), Technique: c.Technique(), Severity: a.severity,
			Title: "Locked so that nobody can change or remove it: " + first.Path,
			Detail: "Someone used chattr on " + a.what + ". Not even root can edit or delete a file locked like this before the lock is taken off. " +
				"Malware does it so that a cleanup fails without a clear reason.",
			Evidence: map[string]string{"path": first.Path, "paths": strings.Join(paths, ", "), "count": strconv.Itoa(len(files)),
				"lock": "chattr +i", "owner": first.Owner, "mode": first.Mode},
			Key: "S10:" + name + ":" + hex.EncodeToString(h.Sum(nil)[:8]),
		}
		if first.AppendOnly {
			fd.Title = "Locked so that it can only grow: " + first.Path
			fd.Evidence["lock"] = "chattr +a"
		}
		if n := len(files) - 1; n > 0 {
			fd.Title += " (and " + strconv.Itoa(n) + " more)"
		}
		if !first.Changed.IsZero() {
			fd.Evidence["changed"] = first.Changed.Format(time.RFC3339)
		}
		switch {
		case first.why != "":
			fd.Severity = High
			fd.Evidence["reason"] = first.why
			fd.Detail += " This one stands out: " + first.why + "."
		case a.severity == Low:
			fd.Detail += " Administrators and hardening guides lock these files on purpose, so this alone is a weak sign."
		default:
			fd.Detail += " Some administrators lock files on purpose, so ask who did this."
		}
		out = append(out, fd)
	}
	return out
}
