package checks

import (
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

// PreloadPath is the dynamic loader's list of libraries loaded into every
// program.
const PreloadPath = "/etc/ld.so.preload"

// preload (S5) flags any entry in /etc/ld.so.preload. Ordinary systems leave
// it empty or absent; rootkits use it to hide files and processes.
type preload struct{}

func (preload) ID() string        { return "S5" }
func (preload) Technique() string { return "T1574.006" }

func (c preload) Run(f collect.Facts) []Finding {
	var out []Finding
	for _, wf := range f.Files {
		if wf.Path != PreloadPath || len(wf.Lines) == 0 {
			continue
		}
		out = append(out, Finding{
			CheckID: c.ID(), Technique: c.Technique(), Severity: Critical,
			Title: "Library forced into every program: " + strings.Join(wf.Lines, ", "),
			Detail: PreloadPath + " makes the system load these libraries into every program it starts. Normal systems leave it empty. " +
				"Rootkits use it to hide their files and processes and to steal passwords, so treat this host as compromised until you know who added it.",
			Evidence: map[string]string{"file": wf.Path, "entries": strings.Join(wf.Lines, " | "), "sha256": wf.SHA256, "owner": wf.Owner, "mode": wf.Mode},
			Key:      c.ID() + ":" + wf.SHA256,
		})
	}
	return out
}

// RiskySUIDDir reports a path where a set-user-id program has no business:
// temporary and home directories, or a hidden directory or file.
func RiskySUIDDir(p string) bool {
	for _, d := range []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/root/", "/var/www/"} {
		if strings.HasPrefix(p, d) {
			return true
		}
	}
	for _, part := range strings.Split(p, "/") {
		if strings.HasPrefix(part, ".") && part != "." && part != ".." {
			return true
		}
	}
	return false
}

// riskySUID (A3) flags set-user-id or set-group-id files in places where
// only an attacker would put one: a copy of a shell there gives root to
// anyone who runs it.
type riskySUID struct{}

func (riskySUID) ID() string        { return "A3" }
func (riskySUID) Technique() string { return "T1548.001" }

func (c riskySUID) Run(f collect.Facts) []Finding {
	var out []Finding
	for _, s := range f.SUID {
		if !RiskySUIDDir(s.Path) {
			continue
		}
		out = append(out, Finding{
			CheckID: c.ID(), Technique: c.Technique(), Severity: High,
			Title: "Program that runs with " + orOwner(s.Owner) + " rights in an unusual place: " + s.Path,
			Detail: "This file has the set-user-id or set-group-id bit, so anyone who runs it gets its owner's rights. Such programs belong in system folders. " +
				"One in a temporary, home or hidden folder is a classic way to keep root access.",
			Evidence: map[string]string{"path": s.Path, "owner": s.Owner, "mode": s.Mode},
			Key:      c.ID() + ":" + s.Path,
		})
	}
	return out
}

func orOwner(o string) string {
	if o == "" {
		return "its owner's"
	}
	return o
}
