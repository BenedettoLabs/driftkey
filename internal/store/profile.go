package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

// HostProfile returns the saved description of a host and the user's own
// words for its role. Either may be empty.
func (s *Store) HostProfile(ctx context.Context, hostID int64) (report json.RawMessage, role string, err error) {
	var data string
	err = s.db.QueryRowContext(ctx, `SELECT report_json, role FROM host_profiles WHERE host_id = ?`, hostID).Scan(&data, &role)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", nil
	}
	if err != nil || data == "" {
		return nil, role, err
	}
	return json.RawMessage(data), role, nil
}

// SaveHostProfile replaces the AI's description, keeping the user's role.
func (s *Store) SaveHostProfile(ctx context.Context, hostID int64, report json.RawMessage) error {
	if len(report) > maxReport {
		return errors.New("store: host profile too large")
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO host_profiles(host_id, report_json) VALUES (?,?)
		 ON CONFLICT(host_id) DO UPDATE SET report_json=excluded.report_json`, hostID, string(report))
	return err
}

// SetHostRole records the user's words for what a host is; empty clears it.
func (s *Store) SetHostRole(ctx context.Context, hostID int64, role string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO host_profiles(host_id, role) VALUES (?,?)
		 ON CONFLICT(host_id) DO UPDATE SET role=excluded.role`, hostID, role)
	return err
}

// AddToGroup adds a host to the named group, creating it if needed.
func (s *Store) AddToGroup(ctx context.Context, name, target string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO host_groups (name) VALUES (?)`, name); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT OR IGNORE INTO host_group_members (group_id, target) SELECT id, ? FROM host_groups WHERE name = ?`, target, name); err != nil {
		return err
	}
	return tx.Commit()
}
