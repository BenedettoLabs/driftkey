package collect

import (
	"context"
	"path"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// Unit is a systemd service or timer unit file.
type Unit struct {
	Name string `json:"name"`
	Path string `json:"path"`
	// ExecStart holds the unit's ExecStart= commands joined with "; ". It is
	// only collected for units in /etc/systemd/system and user directories.
	ExecStart string `json:"exec_start,omitempty"`
	// Commands holds every Exec line as "ExecStop=...". It is nil when they
	// were not collected, as in facts saved by earlier versions.
	Commands []string `json:"commands"`
	// Link is where the unit file points when it is a symlink, resolved.
	Link string `json:"link,omitempty"`
}

// Units lists systemd service and timer unit files.
func Units(ctx context.Context, t transport.Transport) ([]Unit, error) {
	out, err := runOK(ctx, t, transport.SystemdUnits())
	if out == nil {
		return nil, err
	}
	return ParseUnits(out), err
}

// ParseUnits parses the output of the systemd script.
func ParseUnits(out []byte) []Unit {
	var units []Unit
	for _, sec := range parseSections(out) {
		if len(units) >= maxRecords {
			break
		}
		name := clean(sec.Name)
		if name == "" {
			continue
		}
		var execs []string
		var link string
		for _, line := range sec.Lines {
			if v, ok := strings.CutPrefix(line, "Link="); ok && link == "" {
				link = clean(v)
				continue
			}
			// Only lines the script printed for this file: ExecStart=...
			if v, ok := strings.CutPrefix(line, "ExecStart="); ok {
				if v = strings.TrimSpace(clean(v)); v != "" {
					execs = append(execs, v)
				}
			}
		}
		units = append(units, Unit{Name: path.Base(name), Path: name, ExecStart: strings.Join(execs, "; "), Link: link})
	}
	return units
}
