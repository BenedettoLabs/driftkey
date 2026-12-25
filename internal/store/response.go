package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

// DoneSteps returns the response steps the person has ticked off.
func (s *Store) DoneSteps(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT step, by_who FROM response_done`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, by string
		if err := rows.Scan(&k, &by); err != nil {
			return nil, err
		}
		out[k] = by
	}
	return out, rows.Err()
}

// SetStepDone ticks a response step off, or back on.
func (s *Store) SetStepDone(ctx context.Context, step string, done bool) error {
	if step == "" || len(step) > 64 {
		return errors.New("store: bad response step")
	}
	q, args := `DELETE FROM response_done WHERE step = ?`, []any{step}
	if done {
		q, args = `INSERT OR IGNORE INTO response_done(step, at, by_who) VALUES (?,?,?)`, []any{step, ms(time.Now()), Actor(ctx)}
	}
	_, err := s.db.ExecContext(ctx, q, args...)
	return err
}

// Case statuses.
const (
	CaseOpen       = "open"
	CaseResolved   = "resolved"
	CaseFalseAlarm = "false_alarm"
)

// MaxNote is the longest note on an incident, in characters.
const MaxNote = 2000

const maxClosed = 200

// Case is a person's record about an incident.
type Case struct {
	ID         int64
	IncidentID string
	Status     string
	Note       string
	Data       json.RawMessage
	At         time.Time
	By         string // who wrote the note or closed it
}

func checkCase(incidentID, note string) error {
	if incidentID == "" || len(incidentID) > 64 {
		return errors.New("store: bad incident ID")
	}
	return CheckNote(note)
}

// SetCaseNote keeps the person's note on an open incident.
func (s *Store) SetCaseNote(ctx context.Context, incidentID, note string) error {
	if err := checkCase(incidentID, note); err != nil {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM incident_cases WHERE incident_id=? AND status='open'`, incidentID); err != nil {
			return err
		}
		if note == "" {
			return nil
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO incident_cases(incident_id, status, note, updated_at, by_who) VALUES (?,'open',?,?,?)`,
			incidentID, note, ms(time.Now()), Actor(ctx))
		return err
	})
}

// CaseNotes returns the notes on open incidents, by incident ID.
func (s *Store) CaseNotes(ctx context.Context) (map[string]string, error) {
	cases, err := s.cases(ctx, `status = 'open'`)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, c := range cases {
		out[c.IncidentID] = c.Note
	}
	return out, nil
}

// CheckNote says whether a note on an incident can be saved. The limit is
// in characters, as the dashboard's note box counts them.
func CheckNote(note string) error {
	if utf8.RuneCountInString(note) > MaxNote {
		return fmt.Errorf("the note is too long: %d characters at most", MaxNote)
	}
	return nil
}

// ItemRef names a baseline item of a host.
type ItemRef struct {
	HostID    int64
	Kind, Key string
	Seen      string // as in Decision, for an item to accept
}

// SignalRef names a kept signal.
type SignalRef struct {
	Target, Source, Kind, Key string
}

// Closing is everything that closing an incident writes.
type Closing struct {
	IncidentID, Status, Note string
	Data                     json.RawMessage
	Steps                    []string    // ticks to clear
	Accept                   []ItemRef   // accepted into the baseline, if still there
	Drop                     []ItemRef   // removed from the baseline, unless accepted
	Forget                   []SignalRef // signals no longer kept
	// Scans is the latest scan of each host that was looked at to decide
	// the incident can be closed. If a host has a newer one, nothing is
	// written and ErrNewScan is returned.
	Scans map[int64]int64
}

// ErrNewScan means a scan was saved while an incident was being closed.
var ErrNewScan = errors.New("store: a scan finished while the incident was being closed")

// CloseCase closes an incident: it makes every change and records the
// closed incident in one transaction, so either all of it happens or none.
func (s *Store) CloseCase(ctx context.Context, c Closing) error {
	if err := checkCase(c.IncidentID, c.Note); err != nil {
		return err
	}
	if len(c.Data) > 4*maxReport {
		return errors.New("store: closed incident too large")
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		for host, scan := range c.Scans {
			id, err := latestScanID(ctx, tx, host)
			if err != nil && !errors.Is(err, ErrNotFound) {
				return err
			}
			if id != scan {
				return ErrNewScan
			}
		}
		if err := acceptAndForget(ctx, tx, c.Accept, c.Forget); err != nil {
			return err
		}
		for _, it := range c.Drop {
			if _, err := tx.ExecContext(ctx, forgetItem, it.HostID, it.Kind, it.Key); err != nil {
				return err
			}
		}
		for _, k := range c.Steps {
			if _, err := tx.ExecContext(ctx, `DELETE FROM response_done WHERE step=?`, k); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM incident_cases WHERE incident_id=? AND status='open'`, c.IncidentID); err != nil {
			return err
		}
		// The report keeps the story and checks; the same things coming back
		// start a clean incident.
		if _, err := tx.ExecContext(ctx, `DELETE FROM incident_stories WHERE id=?`, c.IncidentID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM investigations WHERE scope=?`, "incident:"+c.IncidentID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO incident_cases(incident_id, status, note, data_json, updated_at, by_who) VALUES (?,?,?,?,?,?)`,
			c.IncidentID, c.Status, c.Note, string(c.Data), ms(time.Now()), Actor(ctx)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM incident_cases WHERE status<>'open' AND id NOT IN
			(SELECT id FROM incident_cases WHERE status<>'open' ORDER BY id DESC LIMIT ?)`, maxClosed)
		return err
	})
}

// AcceptSignals accepts items into the baselines of their hosts and stops
// keeping their signals, all of it or nothing.
func (s *Store) AcceptSignals(ctx context.Context, accept []ItemRef, forget []SignalRef) error {
	return s.tx(ctx, func(tx *sql.Tx) error { return acceptAndForget(ctx, tx, accept, forget) })
}

func acceptAndForget(ctx context.Context, tx *sql.Tx, accept []ItemRef, forget []SignalRef) error {
	latest := map[int64]int64{}
	done := map[ItemRef]bool{} // a detection and a change can be about one item
	for _, it := range accept {
		if done[it] {
			continue
		}
		done[it] = true
		scan, ok := latest[it.HostID]
		if !ok {
			var err error
			if scan, err = latestScanID(ctx, tx, it.HostID); err != nil && !errors.Is(err, ErrNotFound) {
				return err
			}
			latest[it.HostID] = scan
		}
		// Something already gone from the host may have no item left.
		err := decide(ctx, tx, it.HostID, scan, Decision{Kind: it.Kind, Key: it.Key, Status: StatusAccepted, Seen: it.Seen})
		if err != nil && !errors.As(err, new(ErrUnknownItem)) {
			return err
		}
	}
	for _, r := range forget {
		if _, err := tx.ExecContext(ctx, forgetSignal, r.Source, r.Kind, r.Key, r.Target); err != nil {
			return err
		}
	}
	return nil
}

// ClosedCases returns closed incidents, newest first.
func (s *Store) ClosedCases(ctx context.Context) ([]Case, error) {
	return s.cases(ctx, `status <> 'open'`)
}

// cases reads incident records; where is a constant condition.
func (s *Store) cases(ctx context.Context, where string) ([]Case, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, incident_id, status, note, data_json, updated_at, by_who FROM incident_cases WHERE `+where+` ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Case
	for rows.Next() {
		var c Case
		var data string
		var at int64
		if err := rows.Scan(&c.ID, &c.IncidentID, &c.Status, &c.Note, &data, &at, &c.By); err != nil {
			return nil, err
		}
		c.Data, c.At = collect.MaskStored([]byte(data)), fromMS(at)
		out = append(out, c)
	}
	return out, rows.Err()
}

// forgetItem drops an item that is no longer on its host, so that if it
// comes back it is new again. Accepted items are kept.
const forgetItem = `DELETE FROM baseline_items WHERE host_id=? AND kind=? AND key=? AND status<>'accepted'`

const forgetSignal = `DELETE FROM incident_signals WHERE source=? AND kind=? AND key=? AND host_id IN (SELECT id FROM hosts WHERE target=?)`

// Remembered is a signal of an open incident, kept so the incident does not
// lose it when a later scan no longer reports it.
type Remembered struct {
	Target            string
	Source, Kind, Key string
	Signal            json.RawMessage
}

// ReplaceRemembered keeps exactly the signals read returns. It takes the
// write lock before calling read and holds it until they are saved, so no
// other writer, in this process or another, can change anything in between.
// read gets its own connections to the database and must only read: a write
// there would wait for the lock and fail.
func (s *Store) ReplaceRemembered(ctx context.Context, read func(context.Context, *Store) ([]Remembered, error)) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		// Not from the shared pool: writers waiting for the lock can fill it.
		rs, err := read(ctx, &Store{db: s.reads, path: s.path})
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM incident_signals`); err != nil {
			return err
		}
		for _, r := range rs {
			if len(r.Signal) > maxReport {
				continue
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT OR REPLACE INTO incident_signals(host_id, source, kind, key, signal_json)
				 SELECT id, ?, ?, ?, ? FROM hosts WHERE target = ?`,
				r.Source, r.Kind, r.Key, string(r.Signal), r.Target); err != nil {
				return err
			}
		}
		return nil
	})
}

// Remembered returns the kept signals.
func (s *Store) Remembered(ctx context.Context) ([]Remembered, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT h.target, i.source, i.kind, i.key, i.signal_json FROM incident_signals i JOIN hosts h ON h.id = i.host_id
		 ORDER BY h.target, i.source, i.kind, i.key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Remembered
	for rows.Next() {
		var r Remembered
		var data string
		if err := rows.Scan(&r.Target, &r.Source, &r.Kind, &r.Key, &data); err != nil {
			return nil, err
		}
		r.Signal = collect.MaskStored([]byte(data))
		out = append(out, r)
	}
	return out, rows.Err()
}
