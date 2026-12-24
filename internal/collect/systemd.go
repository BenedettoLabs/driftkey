package collect

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// Caps on the Exec lines kept from one unit file.
const (
	maxExecLines = 32
	maxExecLine  = 2048
)

// Unit is a systemd unit file, drop-in or generator, or an init script.
type Unit struct {
	// Name is the file name; for a drop-in, the unit it changes ("ssh.service",
	// or "service" for every service).
	Name string `json:"name"`
	Path string `json:"path"`
	// ExecStart holds the ExecStart= lines as written, joined with "; ", for
	// units in /etc/systemd/system and user home folders. For init scripts and
	// generators it holds a hash of the file.
	ExecStart string `json:"exec_start,omitempty"`
	// Commands holds every Exec line as "ExecStop=...". It is nil when they
	// were not collected, as in facts saved by earlier versions.
	Commands []string `json:"commands"`
	// Link is where the unit file points when it is a symlink, resolved.
	Link string `json:"link,omitempty"`
	// Alias says that the unit it points to asks for this name in its Alias=
	// lines, and that no installed unit has the name.
	Alias bool `json:"alias,omitempty"`
}

// Units lists systemd unit files, drop-ins and generators.
func Units(ctx context.Context, t transport.Transport) ([]Unit, error) {
	out, err := runOK(ctx, t, transport.SystemdUnits())
	if out == nil {
		return nil, err
	}
	units, cut := parseUnits(out)
	return units, errors.Join(err, cut)
}

// ParseUnits parses the output of the systemd script.
func ParseUnits(out []byte) []Unit {
	units, _ := parseUnits(out)
	return units
}

// parseUnits also reports what was left out because of a limit.
func parseUnits(out []byte) ([]Unit, error) {
	var units []Unit
	var cut error
	noAwk := false
	for _, sec := range parseSections(out) {
		if len(units) >= maxRecords {
			cut = fmt.Errorf("more than %d unit files; the rest were left out", maxRecords)
			break
		}
		name := clean(sec.Name)
		if name == "" {
			continue
		}
		if name == "#NOAWK" {
			noAwk = true
			cut = errors.New("awk is missing, so only ExecStart lines were read")
			continue
		}
		if dir, ok := strings.CutPrefix(name, "#CUT "); ok {
			cut = fmt.Errorf("too many files in %s; the rest were left out", dir)
			continue
		}
		var execs []string
		var link string
		alias := false
		commands := []string{}
		for _, line := range sec.Lines {
			if v, ok := strings.CutPrefix(line, "Link="); ok && link == "" {
				link = clean(v)
				continue
			}
			if line == "Alias=yes" {
				alias = true
				continue
			}
			if v, ok := strings.CutPrefix(line, "Cmd="); ok {
				if len(v) > maxExecLine {
					v = v[:maxExecLine]
					cut = fmt.Errorf("a command in %s is too long and was shortened", name)
				}
				if v = strings.TrimSpace(clean(v)); v == "" {
					continue
				}
				if len(commands) >= maxExecLines {
					cut = fmt.Errorf("%s has more than %d Exec lines; the rest were left out", name, maxExecLines)
					continue
				}
				commands = append(commands, v)
				continue
			}
			// The other lines the script prints for a file: ExecStart=...
			if v, ok := strings.CutPrefix(line, "ExecStart="); ok {
				if v = strings.TrimSpace(clean(v)); v != "" {
					execs = append(execs, v)
				}
			}
		}
		if noAwk {
			commands = nil
		}
		unit := path.Base(name)
		if dir := path.Base(path.Dir(name)); strings.HasSuffix(name, ".conf") && strings.HasSuffix(dir, ".d") {
			unit = strings.TrimSuffix(dir, ".d")
		}
		units = append(units, Unit{Name: unit, Path: name, ExecStart: strings.Join(execs, "; "), Commands: commands, Link: link, Alias: alias && link != ""})
	}
	return units, cut
}
