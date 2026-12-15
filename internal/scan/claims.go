package scan

// Each thing on a host is decided in one place: on its incident if it is in
// one, else on Alerts if a detection is about it, else on Baseline.

import (
	"context"

	"github.com/BenedettoLabs/driftkey/internal/incident"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// Claims says which items are handled somewhere other than Baseline.
type Claims struct {
	incidents map[string]string // thing -> incident ID
	alerts    map[string]bool
}

func thing(target, kind, key string) string {
	return incident.Signal{Target: target, ItemKind: kind, ItemKey: key}.Thing()
}

// Incident returns the ID of the incident an item is part of, or "".
func (c Claims) Incident(target, kind, key string) string {
	if kind == "" || key == "" {
		return ""
	}
	return c.incidents[thing(target, kind, key)]
}

// Taken reports that an item is handled on Incidents or Alerts.
func (c Claims) Taken(target, kind, key string) bool {
	t := thing(target, kind, key)
	return c.incidents[t] != "" || c.alerts[t]
}

// FleetClaims reads what Incidents and Alerts are handling.
func FleetClaims(ctx context.Context, st *store.Store) (Claims, error) {
	c := Claims{incidents: map[string]string{}, alerts: map[string]bool{}}
	incs, _, err := Incidents(ctx, st)
	if err != nil {
		return c, err
	}
	for _, inc := range incs {
		for _, e := range inc.Events {
			c.incidents[e.Thing()] = inc.ID
		}
	}
	alerts, err := st.Alerts(ctx)
	if err != nil {
		return c, err
	}
	for _, a := range alerts {
		if a.ItemKind != "" && a.ItemKey != "" {
			c.alerts[thing(a.Target, a.ItemKind, a.ItemKey)] = true
		}
	}
	return c, nil
}
