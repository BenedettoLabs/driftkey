package store

import (
	"context"
	"time"
)

// FirstReport is the earliest stored scan of a host that reported a finding.
type FirstReport struct {
	ScanID int64
	At     time.Time
}

// FirstReported maps each finding key of a scan's host to the first scan, up
// to scanID, that reported it.
func (s *Store) FirstReported(ctx context.Context, scanID int64) (map[string]FirstReport, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT f.key, MIN(s.id), MIN(s.started_at) FROM findings f JOIN scans s ON s.id = f.scan_id
		 WHERE s.host_id = (SELECT host_id FROM scans WHERE id = ?) AND s.id <= ? AND f.key <> '' GROUP BY f.key`, scanID, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]FirstReport{}
	for rows.Next() {
		var key string
		var id, at int64
		if err := rows.Scan(&key, &id, &at); err != nil {
			return nil, err
		}
		out[key] = FirstReport{ScanID: id, At: fromMS(at)}
	}
	return out, rows.Err()
}
