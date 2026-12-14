package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Group is a named set of hosts.
type Group struct {
	ID      int64    `json:"id"`
	Name    string   `json:"name"`
	Members []string `json:"members"`
}

// Schedule scopes.
const (
	ScopeAll   = "all"
	ScopeGroup = "group"
	ScopeHost  = "host"
)

// Schedule repeats a scan.
type Schedule struct {
	ID           int64     `json:"id"`
	Scope        string    `json:"scope"`
	GroupID      int64     `json:"group_id,omitempty"`
	Target       string    `json:"target,omitempty"`
	EveryMinutes int       `json:"every_minutes"`
	Explain      bool      `json:"explain"`
	NextRun      time.Time `json:"next_run"`
	LastRun      time.Time `json:"last_run,omitzero"`
	LastNote     string    `json:"last_note,omitempty"`
}

// ErrGroupExists means the group name is taken.
var ErrGroupExists = errors.New("store: a group with that name already exists")

// Groups lists the groups by name.
func (s *Store) Groups(ctx context.Context) ([]Group, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT g.id, g.name, m.target FROM host_groups g LEFT JOIN host_group_members m ON m.group_id = g.id ORDER BY g.name, g.id, m.target`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Group{}
	for rows.Next() {
		var id int64
		var name string
		var target sql.NullString
		if err := rows.Scan(&id, &name, &target); err != nil {
			return nil, err
		}
		if len(out) == 0 || out[len(out)-1].ID != id {
			out = append(out, Group{ID: id, Name: name, Members: []string{}})
		}
		if target.Valid {
			g := &out[len(out)-1]
			g.Members = append(g.Members, target.String)
		}
	}
	return out, rows.Err()
}

// Group returns one group.
func (s *Store) Group(ctx context.Context, id int64) (Group, error) {
	gs, err := s.Groups(ctx)
	if err != nil {
		return Group{}, err
	}
	for _, g := range gs {
		if g.ID == id {
			return g, nil
		}
	}
	return Group{}, ErrNotFound
}

// CreateGroup adds an empty group.
func (s *Store) CreateGroup(ctx context.Context, name string) (int64, error) {
	var id int64
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM host_groups WHERE name = ?`, name).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return ErrGroupExists
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO host_groups(name) VALUES (?)`, name)
		if err != nil {
			return err
		}
		id, err = res.LastInsertId()
		return err
	})
	return id, err
}

// SetGroupMembers replaces a group's members.
func (s *Store) SetGroupMembers(ctx context.Context, id int64, targets []string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM host_groups WHERE id = ?`, id).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM host_group_members WHERE group_id = ?`, id); err != nil {
			return err
		}
		for _, t := range targets {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO host_group_members(group_id, target) VALUES (?, ?)`, id, t); err != nil {
				return err
			}
		}
		return nil
	})
}

// DeleteGroup removes a group and its schedules. Hosts are not touched.
func (s *Store) DeleteGroup(ctx context.Context, id int64) error {
	return s.deleteRow(ctx, `DELETE FROM host_groups WHERE id = ?`, id)
}

// Schedules lists all schedules, oldest first.
func (s *Store) Schedules(ctx context.Context) ([]Schedule, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, scope, group_id, target, every_minutes, explain, next_run, last_run, last_note FROM schedules ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Schedule{}
	for rows.Next() {
		var sc Schedule
		var group, last sql.NullInt64
		var next int64
		if err := rows.Scan(&sc.ID, &sc.Scope, &group, &sc.Target, &sc.EveryMinutes, &sc.Explain, &next, &last, &sc.LastNote); err != nil {
			return nil, err
		}
		sc.GroupID, sc.NextRun = group.Int64, fromMS(next)
		if last.Valid {
			sc.LastRun = fromMS(last.Int64)
		}
		out = append(out, sc)
	}
	return out, rows.Err()
}

// CreateSchedule adds a schedule.
func (s *Store) CreateSchedule(ctx context.Context, sc Schedule) (int64, error) {
	var group any
	if sc.GroupID != 0 {
		group = sc.GroupID
	}
	var id int64
	err := s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`INSERT INTO schedules(scope, group_id, target, every_minutes, explain, next_run) VALUES (?,?,?,?,?,?)`,
			sc.Scope, group, sc.Target, sc.EveryMinutes, sc.Explain, ms(sc.NextRun))
		if err != nil {
			return err
		}
		id, err = res.LastInsertId()
		return err
	})
	return id, err
}

// DeleteSchedule removes a schedule.
func (s *Store) DeleteSchedule(ctx context.Context, id int64) error {
	return s.deleteRow(ctx, `DELETE FROM schedules WHERE id = ?`, id)
}

// ClaimSchedule moves a schedule's next run from was to next. It reports
// false if someone else already did, so two processes do not both run it.
func (s *Store) ClaimSchedule(ctx context.Context, id int64, was, now, next time.Time) (bool, error) {
	var claimed bool
	err := s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE schedules SET next_run = ?, last_run = ? WHERE id = ? AND next_run = ?`,
			ms(next), ms(now), id, ms(was))
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		claimed = n == 1
		return err
	})
	return claimed, err
}

// NoteSchedule records how a schedule's last run went.
func (s *Store) NoteSchedule(ctx context.Context, id int64, note string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE schedules SET last_note = ? WHERE id = ?`, note, id)
		return err
	})
}

func (s *Store) deleteRow(ctx context.Context, query string, id int64) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, query, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}
