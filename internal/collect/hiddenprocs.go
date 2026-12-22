package collect

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// HiddenProc is one sign that a process is kept out of the process list.
type HiddenProc struct {
	PID int `json:"pid"`
	// Kind is "mount" (something is mounted over its /proc entry) or
	// "unlisted" (it is missing from the /proc listing but opens by number).
	Kind string `json:"kind"`

	// Set for "mount", as in /proc/self/mountinfo.
	MountPoint string `json:"mount_point,omitempty"`
	Root       string `json:"root,omitempty"`
	FSType     string `json:"fstype,omitempty"`
	Source     string `json:"source,omitempty"`

	// Set for "unlisted". UID is -1 when unknown. Cgroup is the
	// cgroup.procs file that lists the process.
	UID    int    `json:"uid,omitempty"`
	Name   string `json:"name,omitempty"`
	Cgroup string `json:"cgroup,omitempty"`
}

const maxHiddenProcs = 256

// HiddenProcesses collects mounts over /proc entries and processes missing
// from the /proc listing.
func HiddenProcesses(ctx context.Context, t transport.Transport) ([]HiddenProc, error) {
	out, err := runOK(ctx, t, transport.HiddenProcesses())
	if out == nil {
		return nil, err
	}
	list, perr := ParseHiddenProcesses(out)
	return list, errors.Join(err, perr)
}

// hiddenSkips are the reasons that make a scan incomplete. The script also
// skips the cgroup comparison without root ("root") and inside a container
// ("pidns"). Those are not errors: they hold for every scan of such a host, so
// they would keep it from ever showing that something is gone. Losing root
// between scans is handled by the scan itself.
var hiddenSkips = map[string]string{
	"tools":     "processes were not compared with cgroups: awk, find or grep is missing on the host",
	"nocgroup":  "processes were not compared with cgroups: no cgroup process lists found",
	"mountinfo": "mounts over /proc were not checked: /proc/self/mountinfo cannot be read",
}

var hiddenCaps = map[string]string{
	"mounts":     "too many mounts over /proc entries; only the first were read",
	"cgroup":     "too many cgroup entries; only the first were compared",
	"candidates": "too many processes to look at twice; only some were checked",
	"hidden":     "too many hidden processes; only the first are listed",
}

// ParseHiddenProcesses parses the output of the hidden process script. Lines
// that do not fit are skipped. The result is returned with an error when a
// part was not checked, a limit was hit or the end marker is missing.
func ParseHiddenProcesses(out []byte) ([]HiddenProc, error) {
	var (
		list  []HiddenProc
		errs  []error
		seen  = map[string]bool{}
		ended bool
	)
	// note records one of the script's fixed reasons once.
	note := func(line, prefix string, known map[string]string) {
		if msg := known[strings.TrimPrefix(line, prefix)]; msg != "" && !seen[msg] {
			seen[msg] = true
			errs = append(errs, errors.New(msg))
		}
	}
	eachLine(out, func(line string) bool {
		f := strings.Split(line, "\t")
		var p HiddenProc
		var ok bool
		switch {
		case line == "#END":
			ended = true
			return false
		case strings.HasPrefix(line, "#SKIP "):
			note(line, "#SKIP ", hiddenSkips)
		case strings.HasPrefix(line, "#CAP "):
			note(line, "#CAP ", hiddenCaps)
		case f[0] == "mount" && len(f) == 5:
			p, ok = parseProcMount(f[1], f[2], f[3], f[4])
		case f[0] == "hidden" && len(f) == 5:
			pid, err := strconv.Atoi(f[1])
			uid, uerr := strconv.Atoi(f[2])
			if uerr != nil || uid < 0 {
				uid = -1
			}
			p, ok = HiddenProc{PID: pid, Kind: "unlisted", UID: uid, Cgroup: clean(f[3]), Name: clean(f[4])}, err == nil && pid > 0
		}
		if ok {
			if len(list) >= maxHiddenProcs {
				note("hidden", "", hiddenCaps)
				return true
			}
			list = append(list, p)
		}
		return true
	})
	if !ended {
		errs = append(errs, errors.New("hidden process check incomplete: end marker missing"))
	}
	return list, errors.Join(errs...)
}

// parseProcMount accepts a mount on /proc/<number> or below it.
func parseProcMount(point, root, fstype, source string) (HiddenProc, bool) {
	point = unescapeMount(point)
	rest, ok := strings.CutPrefix(point, "/proc/")
	num, _, _ := strings.Cut(rest, "/")
	pid, err := strconv.Atoi(num)
	if !ok || err != nil || pid <= 0 || strconv.Itoa(pid) != num {
		return HiddenProc{}, false
	}
	return HiddenProc{
		PID: pid, Kind: "mount", MountPoint: clean(point), Root: clean(unescapeMount(root)),
		FSType: clean(unescapeMount(fstype)), Source: clean(unescapeMount(source)),
	}, true
}

// unescapeMount decodes the \ooo octal escapes mountinfo uses for spaces,
// tabs, newlines and backslashes. Anything else is left as it is.
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
