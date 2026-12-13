package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// maxReport caps a stored AI report.
const maxReport = 1 << 20

// SaveAIReport stores the AI report of a scan, replacing an older one.
func (s *Store) SaveAIReport(ctx context.Context, scanID int64, model string, report json.RawMessage) error {
	if len(report) > maxReport {
		return errors.New("store: AI report too large")
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO ai_reports(scan_id, model, created_at, report_json) VALUES (?,?,?,?)
		 ON CONFLICT(scan_id) DO UPDATE SET model=excluded.model, created_at=excluded.created_at, report_json=excluded.report_json`,
		scanID, model, ms(time.Now()), string(report))
	return err
}

// AIReport returns the stored AI report of a scan, or ErrNotFound.
func (s *Store) AIReport(ctx context.Context, scanID int64) (json.RawMessage, error) {
	var data string
	err := s.db.QueryRowContext(ctx, `SELECT report_json FROM ai_reports WHERE scan_id = ?`, scanID).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return json.RawMessage(data), nil
}
