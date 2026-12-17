package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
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

const (
	maxNote   = 4000
	maxClosed = 200
)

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
	if incidentID == "" || len(incidentID) > 64 || len(note) > maxNote {
		return errors.New("store: note or incident ID too long")
	}
	return nil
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

// CloseCase records a closed incident and clears its ticks and open note.
func (s *Store) CloseCase(ctx context.Context, incidentID, status, note string, data json.RawMessage, steps []string) error {
	if err := checkCase(incidentID, note); err != nil {
		return err
	}
	if len(data) > 4*maxReport {
		return errors.New("store: closed incident too large")
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, k := range steps {
			if _, err := tx.ExecContext(ctx, `DELETE FROM response_done WHERE step=?`, k); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM incident_cases WHERE incident_id=? AND status='open'`, incidentID); err != nil {
			return err
		}
		// The report keeps the story and checks; the same things coming back
		// start a clean incident.
		if _, err := tx.ExecContext(ctx, `DELETE FROM incident_stories WHERE id=?`, incidentID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM investigations WHERE scope=?`, "incident:"+incidentID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO incident_cases(incident_id, status, note, data_json, updated_at, by_who) VALUES (?,?,?,?,?,?)`,
			incidentID, status, note, string(data), ms(time.Now()), Actor(ctx)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM incident_cases WHERE status<>'open' AND id NOT IN
			(SELECT id FROM incident_cases WHERE status<>'open' ORDER BY id DESC LIMIT ?)`, maxClosed)
		return err
	})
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
		c.Data, c.At = json.RawMessage(data), fromMS(at)
		out = append(out, c)
	}
	return out, rows.Err()
}

// ForgetItem drops an item that is no longer on its host, so that if it
// comes back it is new again. Accepted items are kept.
func (s *Store) ForgetItem(ctx context.Context, hostID int64, kind, key string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM baseline_items WHERE host_id=? AND kind=? AND key=? AND status<>'accepted'`, hostID, kind, key)
	return err
}

// Remembered is a signal of an open incident, kept so the incident does not
// lose it when a later scan no longer reports it.
type Remembered struct {
	Target            string
	Source, Kind, Key string
	Signal            json.RawMessage
}

// ReplaceRemembered keeps exactly these signals.
func (s *Store) ReplaceRemembered(ctx context.Context, rs []Remembered) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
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
		r.Signal = json.RawMessage(data)
		out = append(out, r)
	}
	return out, rows.Err()
}

// Forget drops a kept signal.
func (s *Store) Forget(ctx context.Context, target, source, kind, key string) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM incident_signals WHERE source=? AND kind=? AND key=? AND host_id IN (SELECT id FROM hosts WHERE target=?)`,
		source, kind, key, target)
	return err
}
