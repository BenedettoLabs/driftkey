package checks

import (
	"strconv"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

// hiddenModule is S11: a kernel module that takes itself off the kernel's
// lists, as rootkits do, or left only its mark on the kernel.
type hiddenModule struct{}

func (hiddenModule) ID() string        { return "S11" }
func (hiddenModule) Technique() string { return "T1014" }

// maxHiddenAlone is how many hidden modules are reported one by one. No real
// rootkit has more; a host that shows them is broken or made up.
const maxHiddenAlone = 10

// moduleTaints are the taint flags that only loading a module sets.
var moduleTaints = []struct {
	bit    uint
	letter string
	what   string
}{
	{0, "P", "a module with a closed license"},
	{1, "F", "a module that was forced in"},
	{12, "O", "a module from outside the kernel"},
	{13, "E", "a module without a valid signature"},
}

func (c hiddenModule) Run(f collect.Facts) []Finding {
	v := f.ModuleView
	if v == nil {
		return nil
	}
	var out []Finding
	for i, m := range v.Hidden {
		fd := Finding{CheckID: c.ID(), Technique: c.Technique(), Severity: Critical,
			Title: "Kernel module hides itself: " + m.Name,
			Detail: "The kernel has this module loaded, but the list that lsmod and other tools read leaves it out. " +
				"Ordinary modules never do this. Rootkits do, to stay unseen while they hide files, processes and connections.",
			Evidence: map[string]string{"name": m.Name, "missing_from": "/proc/modules"},
			Key:      "S11:" + m.Where + ":" + m.Name,
		}
		switch m.Where {
		case "sys":
			fd.Evidence["seen_in"] = "/sys/module"
		case "sym":
			fd.Evidence["seen_in"], fd.Evidence["missing_from"] = "/proc/kallsyms", "/proc/modules, /sys/module"
		case "proc":
			fd.Severity = High
			fd.Evidence["seen_in"], fd.Evidence["missing_from"] = "/proc/modules", "/sys/module"
			fd.Title = "Kernel module is missing from /sys: " + m.Name
			fd.Detail = "The kernel lists this module as loaded, but it has no entry in /sys/module, where every loaded module has one. A rootkit that hides only half of its traces looks like this."
		default:
			continue
		}
		if i == maxHiddenAlone {
			fd.Title = strconv.Itoa(len(v.Hidden)-i) + " more kernel modules hide themselves"
			fd.Evidence = map[string]string{"count": strconv.Itoa(len(v.Hidden))}
			fd.Severity, fd.Key = Critical, "S11:many"
			return append(out, fd)
		}
		out = append(out, fd)
	}

	var letters string
	var marks []string
	for _, t := range moduleTaints {
		if v.Taint>>t.bit&1 == 1 && !strings.Contains(v.Letters, t.letter) {
			letters += t.letter
			marks = append(marks, t.what)
		}
	}
	if letters == "" {
		return out
	}
	fd := Finding{CheckID: c.ID(), Technique: c.Technique(), Severity: Medium,
		Title: "The kernel is marked for a module that is not listed now (" + letters + ")",
		Detail: "Since the last restart the kernel has loaded " + strings.Join(marks, " and ") + ", and no module in the list has that mark. " +
			"It may have been unloaded again, as when a driver was installed or tried out, or it may be a rootkit that hides itself. The mark stays until the next restart.",
		Evidence: map[string]string{"taint": strconv.FormatUint(v.Taint, 10), "marks": letters},
		Key:      "S11:taint:" + letters,
	}
	for _, h := range f.HiddenProcs {
		if h.Kind == "unlisted" {
			fd.Severity = High
			fd.Detail += " A process on this host is hidden too, which makes a rootkit likely."
			break
		}
	}
	return append(out, fd)
}
