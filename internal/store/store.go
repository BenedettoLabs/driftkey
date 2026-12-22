// Package store is Driftkey's persistent SQLite database: hosts, scans,
// facts, findings and per-host baselines.
//
// It uses the pure-Go modernc.org/sqlite driver (no cgo). The database runs
// in WAL mode with a busy timeout, so the CLI and the web UI server can use
// the same file at the same time. Every multi-statement change is one
// transaction, taken with BEGIN IMMEDIATE so writers queue instead of
// failing halfway.
package store

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"modernc.org/sqlite" // also registers the "sqlite" driver
)

// Item and finding statuses.
const (
	StatusPending    = "pending"
	StatusAccepted   = "accepted"
	StatusSuspicious = "suspicious"

	FindingNew       = "new"
	FindingBaselined = "baselined"
	FindingSuspect   = "suspicious"

	ModeDeep   = "deep"
	ModeNormal = "normal"

	ScanOK    = "ok"
	ScanError = "error"
)

// compressAbove is the facts size above which they are stored gzipped.
const compressAbove = 64 << 10

// Store is an open database. It is safe for concurrent use.
type Store struct {
	db *sql.DB
	// reads serves a reader that runs while this process holds the write
	// lock, see ReplaceRemembered.
	reads *sql.DB
	path  string
}

// DefaultRetention is used when the configured retention is empty.
const DefaultRetention = "90d"

// afterMigrate, when set by the build, adjusts the database after an upgrade.
var afterMigrate func(context.Context, *sql.DB) error

// Open opens (creating if needed) the database at path, migrates it and
// deletes the facts of scans older than retention (such as "90d"; "" or "0"
// keeps everything). The directory is created 0700 and the file 0600.
func Open(ctx context.Context, path, retention string) (*Store, error) {
	if path == "" {
		return nil, errors.New("store: no database path")
	}
	// Always a file: SQLite would read a name such as ":memory:" as a
	// database that is gone when the program ends.
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("store: create directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("store: create %s: %w", path, err)
	}
	f.Close()
	_ = os.Chmod(path, 0o600)

	q := url.Values{}
	for _, p := range []string{"busy_timeout(10000)", "journal_mode(WAL)", "foreign_keys(1)", "synchronous(NORMAL)"} {
		q.Add("_pragma", p)
	}
	q.Set("_txlock", "immediate")
	dsn := (&url.URL{Scheme: "file", Opaque: pathEscape(path), RawQuery: q.Encode()}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: open: %w", err)
	}
	db.SetMaxOpenConns(8)
	reads, err := sql.Open("sqlite", dsn) // connects on first use
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("store: open: %w", err)
	}
	s := &Store{db: db, reads: reads, path: path}
	if err := retryBusy(ctx, openWait, func() error { return s.migrate(ctx) }); err != nil {
		s.Close()
		return nil, err
	}
	if afterMigrate != nil {
		if err := afterMigrate(ctx, db); err != nil {
			s.Close()
			return nil, err
		}
	}
	if retention != "" {
		d, err := ParseRetention(retention)
		if err != nil {
			s.Close()
			return nil, err
		}
		if d > 0 {
			if _, err := s.PruneFacts(ctx, time.Now().Add(-d)); err != nil {
				s.Close()
				return nil, err
			}
		}
	}
	return s, nil
}

// openWait is how long opening waits for others creating the same database.
const openWait = 10 * time.Second

// retryBusy runs fn again while the database is busy, for at most wait.
// Setting up a new file can report busy without waiting busy_timeout.
func retryBusy(ctx context.Context, wait time.Duration, fn func() error) error {
	deadline := time.Now().Add(wait)
	for pause := 5 * time.Millisecond; ; pause = min(2*pause, 200*time.Millisecond) {
		err := fn()
		var se *sqlite.Error
		// 5 is SQLITE_BUSY; the low byte drops the extended code.
		if !errors.As(err, &se) || se.Code()&0xff != 5 || time.Now().After(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(pause):
		}
	}
}

// pathEscape escapes a file path for use as the opaque part of a file: URI.
func pathEscape(p string) string {
	return (&url.URL{Path: p}).EscapedPath()
}

// Close closes the database.
func (s *Store) Close() error { return errors.Join(s.reads.Close(), s.db.Close()) }

// Path is the database file.
func (s *Store) Path() string { return s.path }

// ParseRetention parses "90d", "12h" or "4w". "" and "0" mean keep forever
// (returned as 0).
func ParseRetention(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "0" {
		return 0, nil
	}
	unit := map[byte]time.Duration{'h': time.Hour, 'd': 24 * time.Hour, 'w': 7 * 24 * time.Hour}
	u, ok := unit[s[len(s)-1]]
	n, err := strconv.Atoi(s[:len(s)-1])
	if !ok || err != nil || n < 0 || n > 36500 {
		return 0, fmt.Errorf("store.retention %q: use a number and a unit, like 90d, 12h or 4w", s)
	}
	return time.Duration(n) * u, nil
}

func (s *Store) migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)`); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		var cur int
		err := tx.QueryRowContext(ctx, `SELECT version FROM schema_version`).Scan(&cur)
		if errors.Is(err, sql.ErrNoRows) {
			if _, err := tx.ExecContext(ctx, `INSERT INTO schema_version(version) VALUES (0)`); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
		if cur > len(migrations) {
			return fmt.Errorf("store: database schema version %d is newer than this Driftkey (%d); upgrade Driftkey", cur, len(migrations))
		}
		for i := cur; i < len(migrations); i++ {
			if _, err := tx.ExecContext(ctx, migrations[i]); err != nil {
				return fmt.Errorf("store: migration %d: %w", i+1, err)
			}
			if _, err := tx.ExecContext(ctx, `UPDATE schema_version SET version = ?`, i+1); err != nil {
				return err
			}
		}
		return nil
	})
}

// SchemaVersion returns the applied schema version.
func (s *Store) SchemaVersion(ctx context.Context) (int, error) {
	var v int
	err := s.db.QueryRowContext(ctx, `SELECT version FROM schema_version`).Scan(&v)
	return v, err
}

// tx runs fn in an immediate transaction, committing when it returns nil.
func (s *Store) tx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// PruneFacts deletes the facts of scans that started before cutoff. Scan
// rows and findings are kept. It returns how many fact rows were removed.
func (s *Store) PruneFacts(ctx context.Context, cutoff time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM facts WHERE scan_id IN (SELECT id FROM scans WHERE started_at < ?)`, ms(cutoff))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func ms(t time.Time) int64 { return t.UnixMilli() }

func fromMS(v int64) time.Time {
	if v == 0 {
		return time.Time{}
	}
	return time.UnixMilli(v).UTC()
}

func nullMS(v sql.NullInt64) time.Time {
	if !v.Valid {
		return time.Time{}
	}
	return fromMS(v.Int64)
}

func packFacts(data []byte) ([]byte, bool, error) {
	if len(data) <= compressAbove {
		return data, false, nil
	}
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	if _, err := zw.Write(data); err != nil {
		return nil, false, err
	}
	if err := zw.Close(); err != nil {
		return nil, false, err
	}
	return b.Bytes(), true, nil
}

// maxFactsBytes bounds how much a stored facts blob may expand to.
const maxFactsBytes = 512 << 20

func unpackFacts(data []byte, compressed bool) ([]byte, error) {
	if !compressed {
		return data, nil
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	out, err := io.ReadAll(io.LimitReader(zr, maxFactsBytes))
	return out, err
}
