package collect

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// Track is a place where logging was turned off, or the state of a logging
// service.
type Track struct {
	Kind string `json:"kind"` // "history", "log", "unit", "session" or "blank"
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
	// From and Since are of a live SSH session of User that the login records
	// know nothing of.
	From  string    `json:"from,omitempty"`
	Since time.Time `json:"since,omitzero"`
	PID   int       `json:"pid,omitempty"`
	// Gone says that no records from that time are left at all.
	Gone bool `json:"gone,omitempty"`
	// Records counts the login records in Path overwritten with zeros,
	// and After is the time of the record before the last of them.
	Records int   `json:"records,omitempty"`
	After   int64 `json:"after,omitempty"`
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
		case len(f) == 6 && f[0] == "session" && f[1] != "" && f[2] != "":
			at, err := strconv.ParseInt(f[3], 10, 64)
			pid, perr := strconv.Atoi(f[4])
			if err == nil && perr == nil && at > 0 && at < 1<<32 && pid > 1 {
				list = append(list, Track{Kind: "session", User: clean(f[1]), From: clean(f[2]), Since: time.Unix(at, 0).UTC(), PID: pid, Gone: f[5] == "gone"})
			}
		case len(f) == 4 && f[0] == "blank" && strings.HasPrefix(f[1], "/"):
			n, err := strconv.Atoi(f[2])
			after, aerr := strconv.ParseInt(f[3], 10, 64)
			if err == nil && aerr == nil && n > 0 && after >= 0 {
				list = append(list, Track{Kind: "blank", Path: clean(f[1]), Records: n, After: after})
			}
		}
		return true
	})
	if !ended {
		return list, errors.New("looking for logging that was turned off did not finish")
	}
	return list, nil
}
