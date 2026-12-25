package scan

import (
	"context"
	"slices"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/incident"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// maxLoginHosts bounds the hosts of an incident whose logins are looked up:
// each means reading a whole scan.
const maxLoginHosts = 20

// IncidentLogins lists the SSH logins that may explain an incident, per host:
// those between the last scan that did not see it and the first that did, and
// any others that share a key or an address with it. Hosts whose scans have
// no login data are left out.
func IncidentLogins(ctx context.Context, st *store.Store, inc incident.Incident) ([]incident.HostLogins, error) {
	out := []incident.HostLogins{}
	for _, target := range inc.Hosts {
		if len(out) >= maxLoginHosts {
			break
		}
		h, err := st.HostByTarget(ctx, target)
		if err != nil {
			continue
		}
		scans, err := st.HostScans(ctx, h.ID, 1000)
		if err != nil {
			return nil, err
		}
		seen := firstSeen(inc, target)
		slices.Reverse(scans) // oldest first
		var after time.Time
		// The first scan that saw it has the best view of that time. Its
		// facts may be gone, or it may be older than login data.
		for _, s := range scans {
			if s.Status != store.ScanOK {
				continue
			}
			if s.StartedAt.Before(seen) {
				after = s.StartedAt
				continue
			}
			_, _, facts, err := load(ctx, st, s.ID)
			if err != nil || facts.Logins == nil {
				continue
			}
			out = append(out, incident.LoginsAround(inc, target, after, seen, *facts.Logins))
			break
		}
	}
	return out, nil
}

// firstSeen is when a scan first saw any of the incident on a host. What was
// there before Driftkey counts from the first scan.
func firstSeen(inc incident.Incident, target string) time.Time {
	var first time.Time
	for _, e := range inc.Members() {
		if e.Target == target && (first.IsZero() || e.Seen.Before(first)) {
			first = e.Seen
		}
	}
	return first
}
