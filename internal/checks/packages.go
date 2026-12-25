package checks

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// ---- S8: an installed program is not the one its package holds ----

type changedProgram struct{}

func (changedProgram) ID() string        { return "S8" }
func (changedProgram) Technique() string { return "T1554" }

var (
	guardPrograms  = strings.Split(transport.GuardPrograms, "|")
	guardLibraries = strings.Split(transport.GuardLibraries, "|")
)

func guards(p collect.ChangedProgram) bool {
	for _, f := range []string{p.Path, p.Real} {
		base := path.Base(f)
		if slices.Contains(guardPrograms, base) || strings.HasPrefix(base, "pam_") && strings.Contains(f, "/security/") ||
			slices.ContainsFunc(guardLibraries, func(l string) bool { return strings.HasPrefix(base, l) }) {
			return true
		}
	}
	return false
}

// manyChanged is how many differing files point at how the host was built
// rather than at one replaced program. Those that guard the host are always
// reported on their own.
const manyChanged = 10

// maxAlone and maxListed bound what a finding on many files leads to: those
// also reported on their own, of each sort, and those it names.
const maxAlone, maxListed = 20, 20

// lastChanged says when a file or its owner, mode or name last changed, which
// unlike the modification time cannot simply be set.
type lastChanged struct {
	path string
	at   time.Time
}

// newestFirst sorts files, and names the first ones in a sentence for the
// finding's detail. more says the host had more than it could list.
func newestFirst(files []lastChanged, more bool) (paths, note string) {
	slices.SortFunc(files, func(a, b lastChanged) int {
		if c := b.at.Compare(a.at); c != 0 {
			return c
		}
		return strings.Compare(a.path, b.path)
	})
	var names []string
	for _, f := range files[:min(len(files), maxListed)] {
		names = append(names, f.path)
	}
	least := ""
	if more {
		least = "at least "
	}
	if left := len(files) - len(names); left > 0 || more {
		note = fmt.Sprintf(" The %d that changed last are listed; %s%d more are not shown.", len(names), least, max(left, 1))
	}
	return strings.Join(names, ", "), note
}

// servicePrograms are the programs of running services. Others come and go, so
// a finding must not depend on whether one ran during the scan.
func servicePrograms(f collect.Facts) map[string]bool {
	out := map[string]bool{}
	for _, p := range f.Processes {
		if p.PPID == 1 && p.Exe != "" {
			out[strings.TrimSuffix(p.Exe, " (deleted)")] = true
		}
	}
	return out
}

func (c changedProgram) Run(f collect.Facts) []Finding {
	var out []Finding
	var rest []collect.ChangedProgram
	set := ""
	for _, p := range f.Changed {
		set += p.Set
		if guards(p) {
			out = append(out, c.one(p, true))
		} else {
			rest = append(rest, p)
		}
	}
	if len(rest) <= manyChanged {
		for _, p := range rest {
			out = append(out, c.one(p, false))
		}
		return out
	}
	// What runs now, and scripts, stay alerts of their own: other files changed
	// along with them must not make them look harmless.
	byAge := func(a, b collect.ChangedProgram) int {
		if c := b.Changed.Compare(a.Changed); c != 0 {
			return c
		}
		return strings.Compare(a.Path, b.Path)
	}
	slices.SortFunc(rest, byAge)
	services := servicePrograms(f)
	running, scripts := 0, 0
	var files []lastChanged
	for _, p := range rest {
		switch {
		case (services[p.Path] || services[p.Real]) && running < maxAlone:
			running++
		case p.Kind == "script" && scripts < maxAlone:
			scripts++
		default:
			files = append(files, lastChanged{p.Path, p.Changed})
			continue
		}
		out = append(out, c.one(p, false))
	}
	h := sha256.New()
	h.Write([]byte(set))
	// The key covers all of them, in an order that does not change.
	slices.SortFunc(rest, func(a, b collect.ChangedProgram) int { return strings.Compare(a.Path, b.Path) })
	for _, p := range rest {
		h.Write([]byte(p.Path + "\x00" + p.SHA256 + "\x00"))
	}
	if len(files) == 0 {
		return out
	}
	paths, note := newestFirst(files, set != "")
	if running+scripts > 0 {
		note += fmt.Sprintf(" The scripts and the programs of running services among them are reported on their own, up to %d of each.", maxAlone)
	}
	return append(out, Finding{
		CheckID: c.ID(), Technique: c.Technique(), Severity: Medium,
		Title: strconv.Itoa(len(rest)) + " installed programs or libraries differ from their packages",
		Detail: "So many at once usually comes from how the host was built, such as an image that strips its programs, a tool that installs over " +
			"packaged files, or a failing disk. It can also be an intruder's doing, so find out which it is before you accept it." + note,
		Evidence: map[string]string{"count": strconv.Itoa(len(rest)), "paths": paths},
		Key:      "S8:many:" + hex.EncodeToString(h.Sum(nil)[:8]),
	})
}

func (c changedProgram) one(p collect.ChangedProgram, guard bool) Finding {
	ev := map[string]string{"path": p.Path, "kind": p.Kind, "size": strconv.FormatInt(p.Size, 10)}
	put := func(k, v string) {
		if v != "" {
			ev[k] = v
		}
	}
	put("package", p.Package)
	put("sha256", p.SHA256)
	put("mode", p.Mode)
	put("real_path", p.Real)
	put("moved_to", p.MovedTo)
	if p.UID >= 0 {
		ev["uid"] = strconv.Itoa(p.UID)
	}
	if !p.Modified.IsZero() {
		ev["modified"] = p.Modified.Format(time.RFC3339)
	}
	if !p.Changed.IsZero() {
		ev["changed"] = p.Changed.Format(time.RFC3339)
	}
	fd := Finding{CheckID: c.ID(), Technique: c.Technique(), Severity: High, Evidence: ev,
		Title:  p.Path + " is not the file its package installed",
		Detail: "The host's package records hold a different hash for this file. Updates change both together, so something else wrote it: an administrator, another installer, a failing disk or an intruder.",
		Key:    "S8:" + p.Path + ":" + p.SHA256[:min(len(p.SHA256), 16)],
	}
	if p.SHA256 == "" {
		// Not read. A later change must still raise it again.
		fd.Key += p.Kind + ":" + strconv.FormatInt(p.Size, 10) + ":" + strconv.FormatInt(p.Changed.Unix(), 10)
	}
	if p.MovedTo != "" {
		fd.Title = p.Path + " was put in place of the packaged file by hand"
		fd.Detail = "dpkg was told to keep the package's own file at " + p.MovedTo + ", and this file is used instead. Administrators do this now and then; it is also a way to replace a program for good."
	}
	if p.Kind == "odd" {
		fd.Title = p.Path + " is not an ordinary program file"
		fd.Detail = "A package installed a program here, but now there is something that cannot be one: a pipe, a device or a folder. Driftkey did not read it. It can be there to stall tools that check programs."
	}
	if p.Kind == "big" {
		fd.Title = p.Path + " is too large to compare with its package"
		fd.Detail = "Few programs or libraries are over 2 GB; some for graphics cards are. Compare the size with what the package holds. Driftkey did not read it."
	}
	switch {
	case guard:
		fd.Severity = Critical
		fd.Detail += " This one decides who gets in, or is what you would use to look for an intruder, so do not trust what it shows until you know."
	case p.MovedTo != "" || p.Kind == "big":
		fd.Severity = Medium
	case p.Kind == "script":
		fd.Detail += " It is a script now. People do edit those by hand, but a small script in front of the real program is also a common trick."
	}
	return fd
}
