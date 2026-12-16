package store

// The host limit. A host is managed once it was added, or scanned
// successfully; a mistyped name that never connected does not count. Triggers
// in the database repeat the check, so it holds for any path that writes.

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/BenedettoLabs/driftkey/internal/license"
)

// HostLimitError means there is no room for another host, or, with Adding
// zero, that a managed host is past the number that may be scanned.
type HostLimitError struct {
	Used, Adding int
}

func (e *HostLimitError) Error() string {
	if e.Adding == 0 {
		return fmt.Sprintf("Driftkey Community scans up to %d hosts, the ones added first, and %d are saved. Remove one you no longer need to scan this one.",
			license.MaxHosts, e.Used)
	}
	more := ""
	if e.Adding > 1 {
		more = fmt.Sprintf(" This would add %d.", e.Adding)
	}
	return fmt.Sprintf("Driftkey Community manages up to %d hosts and %d are in use.%s Remove one you no longer need to make room.",
		license.MaxHosts, e.Used, more)
}

// ManagedHosts returns how many hosts count toward the limit.
func (s *Store) ManagedHosts(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM managed_hosts`).Scan(&n)
	return n, err
}

// RoomFor fails with a *HostLimitError when name may not be scanned: it would
// be one host too many, or it is past the limit already. A caller can then say
// so before connecting to it.
func (s *Store) RoomFor(ctx context.Context, name string) error {
	return scannable(ctx, s.db, name)
}

// scannable is roomFor for a scan: of the managed hosts, only the first
// MaxHosts to be added are scanned.
func scannable(ctx context.Context, q queryer, name string) error {
	if err := roomFor(ctx, q, name); err != nil {
		return err
	}
	var used, earlier int
	err := q.QueryRowContext(ctx, `
		WITH added(name, at) AS (
			SELECT name, MIN(at) FROM (
				SELECT name, added_at AS at FROM inventory
				UNION ALL
				SELECT h.target, h.first_seen FROM hosts h
				WHERE EXISTS (SELECT 1 FROM scans s WHERE s.host_id = h.id AND s.status = 'ok')
			) GROUP BY name
		)
		SELECT (SELECT COUNT(*) FROM added),
			(SELECT COUNT(*) FROM added o WHERE o.at < a.at OR (o.at = a.at AND o.name < a.name))
		FROM added a WHERE a.name = ?`, name).Scan(&used, &earlier)
	switch {
	case err == sql.ErrNoRows: // not managed yet; roomFor found it a place
		return nil
	case err != nil:
		return err
	case earlier >= license.MaxHosts:
		return &HostLimitError{Used: used}
	}
	return nil
}

// roomFor checks that the names not yet managed all fit.
func roomFor(ctx context.Context, q queryer, names ...string) error {
	var used int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM managed_hosts`).Scan(&used); err != nil {
		return err
	}
	adding := map[string]bool{}
	for _, name := range names {
		var one int
		err := q.QueryRowContext(ctx, `SELECT 1 FROM managed_hosts WHERE name = ?`, name).Scan(&one)
		switch {
		case err == sql.ErrNoRows:
			adding[name] = true
		case err != nil:
			return err
		}
	}
	if len(adding) > 0 && used+len(adding) > license.MaxHosts {
		return &HostLimitError{Used: used, Adding: len(adding)}
	}
	return nil
}

// RemoveHost forgets a host: its entry, scans, baseline, groups and
// schedules. It frees the host's place under the limit.
func (s *Store) RemoveHost(ctx context.Context, name string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var removed int64
		for _, q := range []string{
			`DELETE FROM inventory WHERE name = ?`,
			`DELETE FROM hosts WHERE target = ?`,
		} {
			res, err := tx.ExecContext(ctx, q, name)
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			removed += n
		}
		if removed == 0 {
			return ErrNotFound
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM host_group_members WHERE target = ?`, name); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM schedules WHERE scope = 'host' AND target = ?`, name)
		return err
	})
}
