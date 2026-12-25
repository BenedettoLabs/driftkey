package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

// Reads for the indicator sweep, which walks every stored scan.

// AllHosts lists every known host, by target, without the numbers Hosts adds.
func (s *Store) AllHosts(ctx context.Context) ([]Host, error) {
	return s.queryHosts(ctx, ``)
}

// ScanIndex is what a sweep needs to know about a successful scan before
// reading its facts.
type ScanIndex struct {
	ID        int64
	StartedAt time.Time
	// Partial means some part of the host could not be collected.
	Partial bool
	// HasFacts is false once retention removed the scan's details.
	HasFacts bool
}

// ScanIndexes lists all of a host's successful scans, newest first.
func (s *Store) ScanIndexes(ctx context.Context, hostID int64) ([]ScanIndex, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT s.id, s.started_at, s.errors_json, f.scan_id IS NOT NULL
		 FROM scans s LEFT JOIN facts f ON f.scan_id = s.id
		 WHERE s.host_id = ? AND s.status = 'ok' ORDER BY s.started_at DESC, s.id DESC`, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ScanIndex
	for rows.Next() {
		var x ScanIndex
		var started int64
		var errs string
		if err := rows.Scan(&x.ID, &started, &errs, &x.HasFacts); err != nil {
			return nil, err
		}
		x.StartedAt = fromMS(started)
		var list []json.RawMessage
		x.Partial = json.Unmarshal([]byte(errs), &list) != nil || len(list) > 0
		out = append(out, x)
	}
	return out, rows.Err()
}

// ScanFacts returns one scan's facts JSON, or nil if it has none (any more).
func (s *Store) ScanFacts(ctx context.Context, scanID int64) (json.RawMessage, error) {
	var data []byte
	var gz bool
	err := s.db.QueryRowContext(ctx, `SELECT data_json, compressed FROM facts WHERE scan_id = ?`, scanID).Scan(&data, &gz)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, nil
	case err != nil:
		return nil, err
	}
	raw, err := unpackFacts(data, gz)
	if err != nil {
		return nil, fmt.Errorf("%w: scan %d: %v", ErrBadFacts, scanID, err)
	}
	return collect.MaskStored(raw), nil
}

// ErrBadFacts reports stored facts that cannot be unpacked.
var ErrBadFacts = errors.New("store: unreadable facts")
