package store

import (
	"context"
	"errors"
	"time"
)

// Alert is an active finding from a host's latest successful scan.
type Alert struct {
	Target    string    `json:"target"`
	Hostname  string    `json:"hostname"`
	ScanID    int64     `json:"scan_id"`
	ScannedAt time.Time `json:"scanned_at"`
	// FirstSeen is the start of the earliest stored scan of the host that
	// reported the same finding key.
	FirstSeen time.Time `json:"first_seen"`
	// ItemKind and ItemKey name the baseline item a decision applies to.
	ItemKind string `json:"item_kind"`
	ItemKey  string `json:"item_key"`
	Finding
}

// Alerts returns every finding that is not baselined in each host's latest
// successful scan.
func (s *Store) Alerts(ctx context.Context) ([]Alert, error) {
	hs, err := s.queryHosts(ctx, ``)
	if err != nil {
		return nil, err
	}
	out := []Alert{}
	for _, h := range hs {
		id, err := latestScanID(ctx, s.db, h.ID)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var started int64
		if err := s.db.QueryRowContext(ctx, `SELECT started_at FROM scans WHERE id=?`, id).Scan(&started); err != nil {
			return nil, err
		}
		fs, err := s.Findings(ctx, id)
		if err != nil {
			return nil, err
		}
		first := map[string]int64{}
		rows, err := s.db.QueryContext(ctx,
			`SELECT f.key, MIN(s.started_at) FROM findings f JOIN scans s ON s.id = f.scan_id WHERE s.host_id = ? AND f.key <> '' GROUP BY f.key`, h.ID)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var k string
			var t int64
			if err := rows.Scan(&k, &t); err != nil {
				rows.Close()
				return nil, err
			}
			first[k] = t
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		for _, f := range fs {
			if f.BaselineStatus == FindingBaselined {
				continue
			}
			a := Alert{Target: h.Target, Hostname: h.Hostname, ScanID: id, ScannedAt: fromMS(started), ItemKind: f.ItemKind, ItemKey: f.ItemKey, Finding: f}
			a.FirstSeen = a.ScannedAt
			if t, ok := first[f.Key]; ok {
				a.FirstSeen = fromMS(t)
			}
			out = append(out, a)
		}
	}
	return out, nil
}
