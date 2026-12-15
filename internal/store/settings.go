package store

import (
	"context"
	"database/sql"
	"errors"
)

// Setting returns a saved setting, or "" when it was never set.
func (s *Store) Setting(ctx context.Context, name string) (string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE name = ?`, name).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// SetSetting saves a setting.
func (s *Store) SetSetting(ctx context.Context, name, value string) error {
	if name == "" || len(name) > 64 || len(value) > 8192 {
		return errors.New("store: bad setting")
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO settings(name, value) VALUES (?,?) ON CONFLICT(name) DO UPDATE SET value = excluded.value`, name, value)
	return err
}
