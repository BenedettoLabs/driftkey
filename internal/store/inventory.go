package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// InventoryHost is a host the user added in Driftkey.
type InventoryHost struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	User    string `json:"user"`
	Port    int    `json:"port"`
	// IdentityFile is the private key, or the password file of a WinRM host.
	IdentityFile string `json:"identity_file"`
	// Jump lists the hosts to go through, comma separated, nearest first.
	Jump string `json:"jump"`
	// Connect is empty for SSH, or one of the transport.WinRM names.
	Connect string `json:"connect,omitempty"`
}

// Inventory lists the added hosts by name.
func (s *Store) Inventory(ctx context.Context) ([]InventoryHost, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT name, address, user, port, identity_file, jump, connect FROM inventory ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []InventoryHost{}
	for rows.Next() {
		var h InventoryHost
		if err := rows.Scan(&h.Name, &h.Address, &h.User, &h.Port, &h.IdentityFile, &h.Jump, &h.Connect); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// InventoryHost returns one added host; ok is false when there is none.
func (s *Store) InventoryHost(ctx context.Context, name string) (h InventoryHost, ok bool, err error) {
	err = s.db.QueryRowContext(ctx,
		`SELECT name, address, user, port, identity_file, jump, connect FROM inventory WHERE name = ?`, name).
		Scan(&h.Name, &h.Address, &h.User, &h.Port, &h.IdentityFile, &h.Jump, &h.Connect)
	if errors.Is(err, sql.ErrNoRows) {
		return h, false, nil
	}
	return h, err == nil, err
}

// SaveInventory adds or replaces hosts, and adds each to the groups named for
// it, creating groups as needed. All of it happens or none.
func (s *Store) SaveInventory(ctx context.Context, hosts []InventoryHost, groups map[string][]string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	names := make([]string, len(hosts))
	for i, h := range hosts {
		names[i] = h.Name
	}
	if err := roomFor(ctx, tx, names...); err != nil {
		return err
	}
	now := time.Now().Unix()
	for _, h := range hosts {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO inventory (name, address, user, port, identity_file, jump, connect, added_at) VALUES (?,?,?,?,?,?,?,?)
			 ON CONFLICT(name) DO UPDATE SET address=excluded.address, user=excluded.user, port=excluded.port,
			   identity_file=excluded.identity_file, jump=excluded.jump, connect=excluded.connect`,
			h.Name, h.Address, h.User, h.Port, h.IdentityFile, h.Jump, h.Connect, now); err != nil {
			return err
		}
		for _, g := range groups[h.Name] {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO host_groups (name) VALUES (?)`, g); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT OR IGNORE INTO host_group_members (group_id, target)
				 SELECT id, ? FROM host_groups WHERE name = ?`, h.Name, g); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// DeleteInventory removes an added host, its group memberships and its
// schedules. Scan history and baseline stay.
func (s *Store) DeleteInventory(ctx context.Context, name string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `DELETE FROM inventory WHERE name = ?`, name)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM host_group_members WHERE target = ?`, name); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM schedules WHERE scope = 'host' AND target = ?`, name); err != nil {
		return err
	}
	return tx.Commit()
}
