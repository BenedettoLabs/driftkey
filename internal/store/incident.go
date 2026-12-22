package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// maxStories bounds the saved incident stories; the oldest go first.
const maxStories = 500

// IncidentStory returns the saved story of an incident, or nil.
func (s *Store) IncidentStory(ctx context.Context, id string) (json.RawMessage, error) {
	var data string
	err := s.db.QueryRowContext(ctx, `SELECT report_json FROM incident_stories WHERE id = ?`, id).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return json.RawMessage(data), nil
}

// SaveIncidentStory stores the story of an incident.
func (s *Store) SaveIncidentStory(ctx context.Context, id string, report json.RawMessage) error {
	if len(report) > maxReport || id == "" || len(id) > 64 {
		return errors.New("store: incident story too large")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO incident_stories(id, report_json, created_at) VALUES (?,?,?)
		 ON CONFLICT(id) DO UPDATE SET report_json=excluded.report_json, created_at=excluded.created_at`,
		id, string(report), ms(time.Now())); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM incident_stories WHERE id NOT IN (SELECT id FROM incident_stories ORDER BY created_at DESC LIMIT ?)`, maxStories); err != nil {
		return err
	}
	return tx.Commit()
}

// ScanTimes returns when each of a host's stored scans started.
func (s *Store) ScanTimes(ctx context.Context, hostID int64) (map[int64]time.Time, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, started_at FROM scans WHERE host_id = ?`, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]time.Time{}
	for rows.Next() {
		var id, t int64
		if err := rows.Scan(&id, &t); err != nil {
			return nil, err
		}
		out[id] = fromMS(t)
	}
	return out, rows.Err()
}

// maxInvestigations bounds the saved investigations; the oldest go first.
const maxInvestigations = 500

// SaveInvestigation stores an investigation.
func (s *Store) SaveInvestigation(ctx context.Context, id, scope string, report json.RawMessage) error {
	if len(report) > 4*maxReport || id == "" || len(id) > 64 || len(scope) > 600 {
		return errors.New("store: investigation too large")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO investigations(id, scope, report_json, updated_at) VALUES (?,?,?,?)
		 ON CONFLICT(id) DO UPDATE SET report_json=excluded.report_json, updated_at=excluded.updated_at`,
		id, scope, string(report), ms(time.Now())); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM investigations WHERE id NOT IN (SELECT id FROM investigations ORDER BY updated_at DESC LIMIT ?)`, maxInvestigations); err != nil {
		return err
	}
	return tx.Commit()
}

// Investigation returns a saved investigation, or nil.
func (s *Store) Investigation(ctx context.Context, id string) (json.RawMessage, error) {
	return s.oneReport(ctx, `SELECT report_json FROM investigations WHERE id = ?`, id)
}

// Investigations returns every saved investigation of a scope, oldest first.
func (s *Store) Investigations(ctx context.Context, scope string) ([]json.RawMessage, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT report_json FROM investigations WHERE scope = ? ORDER BY updated_at, id`, scope)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []json.RawMessage
	for rows.Next() {
		var data string
		if err := rows.Scan(&data); err != nil {
			return nil, err
		}
		out = append(out, json.RawMessage(data))
	}
	return out, rows.Err()
}

// LatestInvestigation returns the newest investigation of a scope, or nil.
func (s *Store) LatestInvestigation(ctx context.Context, scope string) (json.RawMessage, error) {
	return s.oneReport(ctx, `SELECT report_json FROM investigations WHERE scope = ? ORDER BY updated_at DESC LIMIT 1`, scope)
}

func (s *Store) oneReport(ctx context.Context, q string, arg string) (json.RawMessage, error) {
	var data string
	err := s.db.QueryRowContext(ctx, q, arg).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return json.RawMessage(data), nil
}
