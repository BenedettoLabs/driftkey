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

// strayProgram is S9: a program or PAM module in one of the system's own
// folders that no package installed, or a packaged command that now leads to
// one. Things built by hand belong in /usr/local, so a stray one hides well.
type strayProgram struct{}

func (strayProgram) ID() string        { return "S9" }
func (strayProgram) Technique() string { return "T1036.005" }

func (c strayProgram) Run(f collect.Facts) []Finding {
	var out []Finding
	var rest []collect.StrayProgram
	set := ""
	for _, p := range f.Stray {
		set += p.Set
		if fd := c.one(p); fd.Severity.Rank() > Medium.Rank() {
			out = append(out, fd)
		} else {
			rest = append(rest, p)
		}
	}
	if len(rest) <= manyChanged {
		for _, p := range rest {
			out = append(out, c.one(p))
		}
		return out
	}
	h := sha256.New()
	h.Write([]byte(set))
	var files []lastChanged
	slices.SortFunc(rest, func(a, b collect.StrayProgram) int { return strings.Compare(a.Path, b.Path) })
	for _, p := range rest {
		h.Write([]byte(p.Path + "\x00" + p.SHA256 + "\x00"))
		files = append(files, lastChanged{p.Path, p.Changed})
	}
	paths, note := newestFirst(files, set != "")
	return append(out, Finding{
		CheckID: c.ID(), Technique: c.Technique(), Severity: Medium,
		Title: strconv.Itoa(len(rest)) + " programs in system folders belong to no package",
		Detail: "So many at once usually comes from how the host was built, such as an installer that copies its programs into /usr/bin. " +
			"An intruder's program would hide well among them, so look through the list before you accept it." + note,
		Evidence: map[string]string{"count": strconv.Itoa(len(rest)), "paths": paths},
		Key:      "S9:many:" + hex.EncodeToString(h.Sum(nil)[:8]),
	})
}

func (c strayProgram) one(p collect.StrayProgram) Finding {
	ev := map[string]string{"path": p.Path, "kind": p.Kind, "size": strconv.FormatInt(p.Size, 10)}
	put := func(k, v string) {
		if v != "" {
			ev[k] = v
		}
	}
	put("sha256", p.SHA256)
	put("mode", p.Mode)
	put("real_path", p.Real)
	if p.UID >= 0 {
		ev["uid"] = strconv.Itoa(p.UID)
	}
	if !p.Modified.IsZero() {
		ev["modified"] = p.Modified.Format(time.RFC3339)
	}
	if !p.Changed.IsZero() {
		ev["changed"] = p.Changed.Format(time.RFC3339)
	}
	fd := Finding{CheckID: c.ID(), Technique: c.Technique(), Severity: Medium, Evidence: ev,
		Title:  p.Path + " belongs to no package",
		Detail: "This folder is for programs that packages install; things added by hand normally go to /usr/local. An administrator or an installer script may have put it here, or an intruder who wants it to pass for part of the system.",
		Key:    "S9:" + p.Path + ":" + p.Real + ":" + p.SHA256[:min(len(p.SHA256), 16)],
	}
	if p.SHA256 == "" {
		// Not read. A later change must still raise it again.
		fd.Key += strconv.FormatInt(p.Size, 10) + ":" + strconv.FormatInt(p.Changed.Unix(), 10)
	}
	switch guard := guards(collect.ChangedProgram{Path: p.Path}); {
	case p.Taken:
		fd.Severity = High
		if guard {
			fd.Severity = Critical
		}
		if p.Real == "" {
			fd.Title = p.Path + " is a file now, where its package installed a link"
			fd.Detail = "Whoever runs the command now runs this file, which is not from the package. An administrator may have done this by hand, or an intruder who wants to be run in its place."
			break
		}
		fd.Title = p.Path + " now leads to a file no package installed"
		fd.Detail = "A package installed this command as a link. The link now ends at " + p.Real + ", which belongs to no package, so whoever runs the command runs that file instead."
	case strings.Contains(p.Path, "/security/"):
		fd.Severity = High
		fd.Title = p.Path + " is a login module no package installed"
		fd.Detail = "Modules like this decide who may log in and see the passwords people type. A security product installed by hand may have put it here; it is also a well-known way to keep a way in."
	case p.Kind == "folder":
		fd.Title = p.Path + " is a folder no package installed"
		fd.Detail = "System folders for programs rarely have folders in them. It may hold programs that this check does not list one by one."
		if hidden(p.Path) {
			fd.Severity = High
		}
	case p.Kind == "odd":
		fd.Severity = High
		fd.Detail = "It is a pipe, a socket or a device, not a program. Nothing normal puts one here. Do not open or copy it: that can hang or fill the disk."
	case guard, hidden(p.Path), temporary(p.Real), hidden(p.Real):
		fd.Severity = High
		fd.Detail += " Its name or where it leads makes that more likely."
	}
	return fd
}

// hidden reports a path with a hidden part.
func hidden(p string) bool { return strings.Contains(p, "/.") }

// temporary reports a path in a folder that any user can write to.
func temporary(p string) bool {
	return strings.HasPrefix(p, "/tmp/") || strings.HasPrefix(p, "/var/tmp/") || strings.HasPrefix(p, "/dev/shm/")
}
