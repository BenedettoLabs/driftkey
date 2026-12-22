package scan

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/incident"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// ErrNoHostCase means there is nothing to export for the named host.
var ErrNoHostCase = errors.New("nothing to export")

// HostCase gathers one host's current alerts and unreviewed changes.
func HostCase(ctx context.Context, st *store.Store, target string) (incident.Incident, error) {
	target = strings.TrimSpace(target)
	if _, err := st.HostByTarget(ctx, target); errors.Is(err, store.ErrNotFound) {
		return incident.Incident{}, fmt.Errorf("%w: no scanned host is named %q", ErrNoHostCase, target)
	} else if err != nil {
		return incident.Incident{}, err
	}
	sigs, _, err := Signals(ctx, st)
	if err != nil {
		return incident.Incident{}, err
	}
	inc := incident.HostCase(target, sigs)
	if len(inc.Events) == 0 {
		return incident.Incident{}, fmt.Errorf("%w: %q has no current alerts or unreviewed changes", ErrNoHostCase, target)
	}
	return inc, nil
}

// HostReportAt is the draft report of a host case, with the follow-up
// checks run on the host.
func HostReportAt(ctx context.Context, st *store.Store, inc incident.Incident, version string, redact bool, at time.Time) (string, error) {
	return caseReport(ctx, st, inc, HostScope(inc.Hosts[0]), version, redact, "", "", at, true)
}
