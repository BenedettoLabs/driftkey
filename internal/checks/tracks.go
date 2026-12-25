package checks

import (
	"github.com/BenedettoLabs/driftkey/internal/collect"
)

// loggingOff is L2: shell history or a log that leads nowhere, or a logging
// service that is switched off. Intruders do this so that what they did is not
// written down.
type loggingOff struct{}

func (loggingOff) ID() string        { return "L2" }
func (loggingOff) Technique() string { return "T1070" }

func (c loggingOff) Run(f collect.Facts) []Finding {
	var out []Finding
	for _, t := range f.Tracks {
		fd := Finding{CheckID: c.ID(), Severity: Medium}
		switch t.Kind {
		case "history":
			fd.Technique = "T1070.003"
			fd.Title = "Shell history of " + t.User + " is thrown away"
			fd.Detail = t.Path + " is a link to " + t.Target + ", so no command this account types is kept. Some administrators set this up on purpose; intruders do it to hide what they typed."
			fd.Evidence = map[string]string{"user": t.User, "path": t.Path, "target": t.Target}
			fd.Key = "L2:" + t.Path
		case "log":
			fd.Technique, fd.Severity = "T1070.002", High
			fd.Title = "The log " + t.Path + " is thrown away"
			fd.Detail = "It is a link to " + t.Target + ", so what belongs in it is lost. Hardly any normal setup does this."
			fd.Evidence = map[string]string{"path": t.Path, "target": t.Target}
			fd.Key = "L2:" + t.Path
		case "unit":
			masked := t.Load == "masked"
			stopped := t.Enabled == "enabled" || t.Ran || t.Unit == "systemd-journald.service"
			if !masked && (!stopped || t.Active != "inactive" && t.Active != "failed") {
				continue
			}
			fd.Technique = "T1562.001"
			if t.Unit == "systemd-journald.service" {
				fd.Severity = High
			}
			fd.Title = "The logging service " + t.Unit + " is not running"
			why := "It is set to start with the system"
			if t.Ran {
				why = "It ran since the last start of the system"
			}
			fd.Detail = why + ", but it is stopped (" + t.Active + "). It may have failed, someone may have stopped it for maintenance, or an intruder may have stopped it to hide what they do."
			if masked {
				fd.Title = "The logging service " + t.Unit + " is blocked from starting"
				fd.Detail = "It is masked, which keeps anything from starting it. An administrator who uses another log service may have done this, or an intruder who wants to hide what they do."
			}
			fd.Evidence = map[string]string{"unit": t.Unit, "load": t.Load, "active": t.Active, "enabled": t.Enabled}
			fd.Key = "L2:" + t.Unit
		default:
			continue
		}
		out = append(out, fd)
	}
	return out
}
