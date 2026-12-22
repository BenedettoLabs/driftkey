package baseline

import (
	"fmt"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/checks"
)

// runs is what a unit's data says it starts: exec_start, or all its Exec
// lines when there is more than that to say.
func runs(d map[string]string) string {
	var other []string
	for _, c := range splitCommands(d["commands"]) {
		if d["exec_start"] == "" || !strings.HasPrefix(c, "ExecStart=") {
			other = append(other, c)
		}
	}
	if d["exec_start"] != "" {
		other = append([]string{d["exec_start"]}, other...)
	}
	return strings.Join(other, "; ")
}

// changes names the unit or units a drop-in applies to.
func changes(name string) string {
	switch {
	case !strings.Contains(name, "."):
		return "every " + name + " unit"
	case strings.Contains(name, "-."):
		prefix, kind, _ := strings.Cut(name, "-.")
		return "every " + kind + " unit starting with " + prefix + "-"
	}
	return name
}

func unitLabel(d map[string]string) string {
	l := d["name"]
	if UnitGroup(d["path"]) == GroupDropIn {
		l = "drop-in for " + changes(d["name"])
	}
	if r := runs(d); r != "" {
		l += " runs " + r
	}
	return l
}

func unitQuestion(d map[string]string) string {
	switch UnitGroup(d["path"]) {
	case GroupDropIn:
		return fmt.Sprintf("Drop-in %s changes %s and runs %q. Is this expected?", d["path"], changes(d["name"]), runs(d))
	case GroupGenerator:
		return fmt.Sprintf("Systemd runs the generator %s at boot and on every reload. Is this expected?", d["path"])
	}
	return fmt.Sprintf("Systemd unit %s (%s) runs %q. Is this expected?", d["name"], d["path"], runs(d))
}

// unitSeverity rates a new (old nil) or changed unit file.
func unitSeverity(it Item, old *Item) checks.Severity {
	d := it.Data
	p := d["path"]
	group := UnitGroup(p)
	switch {
	case group == GroupGenerator:
		if d["link"] == "/dev/null" {
			return checks.Low
		}
		return checks.High
	case RiskyUnit(it, old):
		return checks.High
	case packaged(p) && old == nil:
		return checks.Medium
	case packaged(p):
		// Package updates edit these files all the time.
		if l := d["link"]; l != old.Data["link"] && l != "" && l != "/dev/null" && !systemProgram(l) {
			return checks.Medium
		}
		for _, c := range unitCommands(d, old.Data) {
			if unusualProgram(c) {
				return checks.Medium
			}
		}
		return checks.Low
	case group == GroupDropIn && old == nil && d["commands"] == "":
		return checks.Low
	case strings.HasPrefix(p, "/etc/systemd/system") || isUserUnitPath(p):
		return checks.High
	}
	return checks.Medium
}

// unitFinding fills the drift finding for a new or changed systemd file.
func unitFinding(f *checks.Finding, it Item, old *Item) {
	d := it.Data
	p := d["path"]
	f.Technique = "T1543.002"
	f.Severity = unitSeverity(it, old)
	verb := "New"
	if old != nil {
		verb = "Changed"
	}
	now := runs(d)
	// Evidence that other features read the command from.
	if d["exec_start"] == "" && d["commands"] != "" {
		var cmds []string
		for _, c := range splitCommands(d["commands"]) {
			cmds = append(cmds, program(c))
		}
		f.Evidence["exec_start"] = strings.Join(cmds, "; ")
	}
	delete(f.Evidence, "commands_hash")
	switch UnitGroup(p) {
	case GroupGenerator:
		f.Title = fmt.Sprintf("%s systemd generator: %s", verb, p)
		f.Detail = "Systemd runs every program in this folder as root (or as the user, for user generators) at boot and on each reload, before any service starts. " +
			"The folder is normally empty. Attackers put programs here to stay on the machine."
		return
	case GroupDropIn:
		f.Title = fmt.Sprintf("%s drop-in changes %s, which now runs %s (%s)", verb, changes(d["name"]), label(now), p)
		if now == "" {
			f.Title = fmt.Sprintf("%s drop-in changes settings of %s (%s)", verb, changes(d["name"]), p)
		}
		f.Detail = "A drop-in file adds to or replaces what a unit does without touching the unit file itself. " +
			"Attackers use one so a trusted service starts their program. If you or your software added it, mark it as expected."
		if now != "" {
			f.Detail = "Unit changed: " + changes(d["name"]) + ". Now runs: " + now + ". " + f.Detail
		}
	default:
		f.Title = fmt.Sprintf("%s systemd service %s (%s)", verb, d["name"], p)
		f.Detail = "A systemd unit that is not in the baseline can start a program at boot or on a timer. Attackers install units to stay on the machine. " +
			"If this came from software you installed, mark it as expected."
		if old != nil {
			f.Detail = "This systemd unit exists in the baseline but what it runs is different now (was: " + runs(old.Data) + "; now: " + now +
				"). Attackers edit units so a trusted service starts their program. If you updated the software, mark it as expected."
		}
	}
	if old == nil {
		return
	}
	_, had := old.Data["commands"]
	if _, has := d["commands"]; has && !had && old.Data["exec_start"] == d["exec_start"] && old.Data["link"] == d["link"] {
		f.Title = fmt.Sprintf("Risky command in systemd unit %s (%s)", d["name"], p)
		f.Detail = "Driftkey now reads every command of a unit, and this one runs a command of a kind attackers use: " + now +
			". It may have been there before. If it came with your software, mark it as expected."
		return
	}
	f.Evidence["previous_exec_start"] = old.Data["exec_start"]
	if c := old.Data["commands"]; c != "" {
		f.Evidence["previous_commands"] = c
	}
}
