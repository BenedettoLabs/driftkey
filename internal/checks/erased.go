package checks

import (
	"fmt"
	"strconv"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

// erasedLogins is L3: the host's login records were edited. Someone is logged
// in over SSH and the records know nothing of it, or some were overwritten
// with zeros, which is how old tools for hiding a login work.
type erasedLogins struct{}

func (erasedLogins) ID() string        { return "L3" }
func (erasedLogins) Technique() string { return "T1070.002" }

func (c erasedLogins) Run(f collect.Facts) []Finding {
	var out []Finding
	seen := map[string]bool{}
	for _, t := range f.Tracks {
		fd := Finding{CheckID: c.ID(), Technique: c.Technique()}
		switch t.Kind {
		case "session":
			fd.Severity = High
			fd.Title = "The login of " + t.User + " from " + t.From + " was erased"
			fd.Detail = "This SSH session was open during the scan, but the host's login records (/var/log/wtmp) have no trace of it. " +
				"Intruders empty or edit these records to hide that they logged in. So does an administrator who cleans up by hand."
			if t.Gone {
				fd.Severity = Medium
				fd.Title = "The login records from when " + t.User + " logged in from " + t.From + " are gone"
				fd.Detail = "This SSH session was open during the scan, but the host's login records (/var/log/wtmp) start later than it did, and no older file is next to them. " +
					"Intruders empty these records to hide that they logged in. A log rotation that moves old records to another folder or deletes them looks the same."
			}
			fd.Evidence = map[string]string{"user": t.User, "address": t.From, "since": t.Since.Format(time.RFC3339), "pid": strconv.Itoa(t.PID), "path": "/var/log/wtmp"}
			// A later session of the same person is a new erasure.
			fd.Key = "L3:" + t.User + "@" + t.From + ":" + strconv.FormatInt(t.Since.Unix(), 10)
		case "blank":
			n := strconv.Itoa(t.Records)
			fd.Severity = Medium
			fd.Title = "Login records were overwritten in " + t.Path
			fd.Detail = fmt.Sprintf("Records that hold nothing but zeros: %d. Tools that hide a login leave this trace. A disk that lost power while writing can leave it too.", t.Records)
			fd.Evidence = map[string]string{"path": t.Path, "records": n}
			// The count drops as old records leave the part that is read.
			fd.Key = "L3:" + t.Path + ":" + strconv.FormatInt(t.After, 10)
		default:
			continue
		}
		if !seen[fd.Key] {
			seen[fd.Key] = true
			out = append(out, fd)
		}
	}
	return out
}
