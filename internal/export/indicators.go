package export

import (
	"cmp"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/incident"
	"github.com/BenedettoLabs/driftkey/internal/sweep"
)

// SeenLabel is all an export says about an indicator.
const SeenLabel = "seen in this case"

// Indicator is one value seen on one host in one event of a case.
type Indicator struct {
	Value     string
	Type      string
	Host      string
	Where     string
	FirstSeen time.Time
	LastSeen  time.Time
}

// Evidence fields that hold one value, and what each value is.
var evidenceTypes = map[string]string{
	"exe": sweep.TypePath, "parent_exe": sweep.TypePath, "file": sweep.TypePath, "path": sweep.TypePath, "script": sweep.TypePath,
	"cwd": sweep.TypePath, "source": sweep.TypePath, "sha256": sweep.TypeSHA256,
	"fingerprint": sweep.TypeSSHKey, "user": sweep.TypeName, "name": sweep.TypeName,
	"process": sweep.TypeName, "comm": sweep.TypeName,
}

var commandFields = []string{"command", "cmdline", "parent_cmdline", "entries", "exec_start"}

var clueTypes = map[string]string{
	incident.ClueSSHKey: sweep.TypeSSHKey, incident.ClueSHA256: sweep.TypeSHA256, incident.ClueAddress: sweep.TypeIP,
	incident.ClueProgram: sweep.TypePath, incident.ClueFile: sweep.TypePath, incident.ClueAccount: sweep.TypeName,
}

// Indicators lists what was seen in every event of a case, in a fixed order.
// Only values that `driftkey sweep` can search for are listed. latest is when
// each host was last scanned. With redact, a value that holds a secret is
// left out and counted: masked, it could not be searched for.
func Indicators(inc incident.Incident, latest map[string]time.Time, redact bool) ([]Indicator, int) {
	at := map[[4]string]int{}
	var out []Indicator
	hidden := map[string]bool{}
	for _, e := range inc.Members() {
		where := e.Title
		last := latest[e.Target]
		if e.Gone {
			last = time.Time{}
		}
		add := func(typ, v string) {
			v, ok := searchable(typ, v)
			if !ok {
				return
			}
			if redact && ai.Redact(v) != v {
				hidden[typ+"\x00"+v] = true
				return
			}
			k := [4]string{typ, v, e.Target, where}
			i, ok := at[k]
			if !ok {
				at[k] = len(out)
				out = append(out, Indicator{Value: v, Type: typ, Host: e.Target, Where: where, FirstSeen: e.Seen, LastSeen: last})
				return
			}
			if e.Seen.Before(out[i].FirstSeen) {
				out[i].FirstSeen = e.Seen
			}
			if last.After(out[i].LastSeen) {
				out[i].LastSeen = last
			}
		}
		for _, c := range incident.Clues(e.Signal) {
			add(clueTypes[c.Type], c.Value)
		}
		// Addresses and temporary paths named in commands, whichever kind of
		// event holds them.
		for _, k := range commandFields {
			if v := e.Evidence[k]; v != "" {
				for _, c := range incident.Clues(incident.Signal{Source: "change", Kind: "cron", Evidence: map[string]string{"command": v}}) {
					add(clueTypes[c.Type], c.Value)
				}
			}
		}
		for k, v := range e.Evidence {
			if typ := evidenceTypes[k]; typ != "" {
				add(typ, v)
			}
		}
	}
	slices.SortFunc(out, func(a, b Indicator) int {
		return cmp.Or(cmp.Compare(a.Type, b.Type), cmp.Compare(a.Value, b.Value), cmp.Compare(a.Host, b.Host), cmp.Compare(a.Where, b.Where))
	})
	return out, len(hidden)
}

// blockDevice matches disks, such as the one a mount came from. They are on
// every host and say nothing.
var blockDevice = regexp.MustCompile(`^/dev/((s|h|v|xv)d[a-z]+|nvme[0-9]|mmcblk[0-9]|dm-[0-9]|md[0-9]|loop[0-9]|sr[0-9]|mapper/|disk/|root$)`)

// searchable returns v as sweep writes it, if sweep reads it as that type.
func searchable(typ, v string) (string, bool) {
	v = strings.TrimSuffix(strings.TrimSpace(v), " (deleted)")
	switch {
	case v == "" || v == "/" || typ == sweep.TypeName && v == "root":
		return "", false
	case typ == sweep.TypePath && (!strings.HasPrefix(v, "/") && !strings.Contains(v, `\`) || blockDevice.MatchString(v)):
		return "", false
	case typ == sweep.TypeName && strings.ContainsAny(v, "/\\ \t,"):
		return "", false
	}
	// A path with a space or comma is one value here: it is written to a
	// table, and sweep reads a table cell whole.
	ind, ok := sweep.One(v)
	if !ok || ind.Type != typ {
		return "", false
	}
	if typ == sweep.TypeIP {
		if a, err := netip.ParseAddr(ind.Value); err != nil || a.IsUnspecified() || a.IsLoopback() {
			return "", false
		}
	}
	return ind.Value, true
}
