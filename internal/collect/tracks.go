package collect

import (
	"context"
	"errors"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// Track is a place where logging was turned off, or the state of a logging
// service.
type Track struct {
	Kind string `json:"kind"` // "history", "log" or "unit"
	User string `json:"user,omitempty"`
	// Path is a history or log file that is a link to Target.
	Path   string `json:"path,omitempty"`
	Target string `json:"target,omitempty"`
	// Unit is a service, with its states as systemd names them.
	Unit    string `json:"unit,omitempty"`
	Load    string `json:"load,omitempty"`
	Active  string `json:"active,omitempty"`
	Enabled string `json:"enabled,omitempty"`
	// Ran says the service has stopped since the last boot.
	Ran bool `json:"ran,omitempty"`
}

// Tracks lists places where logging was turned off.
func Tracks(ctx context.Context, t transport.Transport) ([]Track, error) {
	short, cancel := context.WithTimeout(ctx, loginTime)
	defer cancel()
	out, err := runOK(short, t, transport.Tracks())
	if out == nil {
		return nil, err
	}
	list, perr := ParseTracks(out)
	return list, errors.Join(err, perr)
}

// ParseTracks parses the output of the script. Lines that do not fit are
// skipped.
func ParseTracks(out []byte) ([]Track, error) {
	var list []Track
	ended := false
	eachLine(out, func(line string) bool {
		if line == "#END" {
			ended = true
			return false
		}
		f := strings.Split(line, "\t")
		switch {
		case len(list) >= 2000:
		case len(f) == 4 && (f[0] == "history" || f[0] == "log") && strings.HasPrefix(f[2], "/"):
			list = append(list, Track{Kind: f[0], User: strings.TrimPrefix(clean(f[1]), "-"), Path: clean(f[2]), Target: clean(f[3])})
		case len(f) == 6 && f[0] == "unit" && f[1] != "":
			list = append(list, Track{Kind: "unit", Unit: clean(f[1]), Load: clean(f[2]), Active: clean(f[3]), Enabled: clean(f[4]), Ran: f[5] == "ran"})
		}
		return true
	})
	if !ended {
		return list, errors.New("looking for logging that was turned off did not finish")
	}
	return list, nil
}
