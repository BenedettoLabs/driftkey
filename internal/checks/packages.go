package checks

import (
	"crypto/sha256"
	"encoding/hex"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

// ---- S8: an installed program is not the one its package holds ----

type changedProgram struct{}

func (changedProgram) ID() string        { return "S8" }
func (changedProgram) Technique() string { return "T1554" }

// guardPrograms check who may log in, or are what people use to look for an
// intruder. Replacing them gives a way in or hides one.
var guardPrograms = map[string]bool{}

func init() {
	for _, n := range strings.Fields(`sshd sshd-session sshd-auth ssh scp sftp-server su sudo doas login passwd chpasswd unix_chkpwd sulogin agetty
		cron crond atd init systemd systemd-logind sh bash dash ash busybox coreutils
		ls ps top htop ss netstat lsof ip ifconfig find grep cat stat md5sum sha1sum sha256sum dpkg rpm apk
		w who last lastlog journalctl systemctl auditd auditctl rsyslogd lsmod kmod`) {
		guardPrograms[n] = true
	}
}

// guardLibraries are loaded by most programs, or by those that log people in.
var guardLibraries = []string{"libc.so", "libc-", "ld-linux", "ld-musl", "libpam.so", "libpam_", "libkeyutils.so", "libselinux.so", "libcrypto.so", "libaudit.so", "liblzma.so", "libsystemd.so", "libnss_"}

func guards(p collect.ChangedProgram) bool {
	for _, f := range []string{p.Path, p.Real} {
		base := path.Base(f)
		if guardPrograms[base] || strings.HasPrefix(base, "pam_") && strings.Contains(f, "/security/") ||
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

func (c changedProgram) Run(f collect.Facts) []Finding {
	var out []Finding
	var rest []collect.ChangedProgram
	for _, p := range f.Changed {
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
	var paths []string
	h := sha256.New()
	slices.SortFunc(rest, func(a, b collect.ChangedProgram) int { return strings.Compare(a.Path, b.Path) })
	for _, p := range rest {
		h.Write([]byte(p.Path + "\x00" + p.SHA256 + "\x00"))
		if len(paths) < 20 {
			paths = append(paths, p.Path)
		}
	}
	return append(out, Finding{
		CheckID: c.ID(), Technique: c.Technique(), Severity: Medium,
		Title: strconv.Itoa(len(rest)) + " installed programs or libraries differ from their packages",
		Detail: "So many at once usually comes from how the host was built, such as an image that strips its programs, a tool that installs over " +
			"packaged files, or a failing disk. It can also be an intruder's doing, so find out which it is before you accept it.",
		Evidence: map[string]string{"count": strconv.Itoa(len(rest)), "paths": strings.Join(paths, ", ")},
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
	if p.MovedTo != "" {
		fd.Title = p.Path + " was put in place of the packaged file by hand"
		fd.Detail = "dpkg was told to keep the package's own file at " + p.MovedTo + ", and this file is used instead. Administrators do this now and then; it is also a way to replace a program for good."
	}
	switch {
	case guard:
		fd.Severity = Critical
		fd.Detail += " This one decides who gets in, or is what you would use to look for an intruder, so do not trust what it shows until you know."
	case p.Kind == "script":
		fd.Severity = Medium
		fd.Detail += " It is a script, which people do edit by hand."
	case p.MovedTo != "":
		fd.Severity = Medium
	}
	return fd
}
