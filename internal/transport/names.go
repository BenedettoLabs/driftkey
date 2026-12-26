package transport

import "strings"

// Two kinds of names never lead to an SSH connection. scan.Open is the one
// place that acts on them.
const (
	// LocalName is the computer Driftkey runs on.
	LocalName = "this-computer"
	// ImportPrefix starts the name of a host known only from a collected file.
	ImportPrefix = "file:"
)

// IsImported reports whether a host is known only from a collected file.
func IsImported(name string) bool { return strings.HasPrefix(name, ImportPrefix) }

// SourceNote says how a host's facts were gathered when that was not over
// SSH, for whoever reads them. It is empty for a host scanned over SSH.
func SourceNote(name string) string {
	switch {
	case IsImported(name):
		return "imported from a file that Driftkey's collection script wrote on the host; it shows the host as it was then, and no follow-up checks can run on it"
	case name == LocalName:
		return "scanned by Driftkey running on this same computer, not from outside; an attacker who controls it can mislead such a scan more easily"
	}
	return ""
}
