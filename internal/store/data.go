package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

// Host is a scanned machine, identified by the target the user typed.
type Host struct {
	ID         int64     `json:"id"`
	Target     string    `json:"target"`
	Hostname   string    `json:"hostname"`
	Addr       string    `json:"addr"`
	User       string    `json:"user"`
	Kernel     string    `json:"kernel"`
	Release    string    `json:"release"`
	FirstSeen  time.Time `json:"first_seen"`
	LastScanAt time.Time `json:"last_scan_at"`
}

// HostSummary is a host with numbers from its latest successful scan.
type HostSummary struct {
	Host
	LastScanID     int64 `json:"last_scan_id"`
	ActiveFindings int   `json:"active_findings"`
	// MaxSeverity is the worst severity among the active findings, or empty.
	MaxSeverity string `json:"max_severity"`
	Pending     int    `json:"pending"`
	Accepted    int    `json:"accepted"`
	Suspicious  int    `json:"suspicious"`
	// NeedsReview counts items waiting for a human: pending ones, and ones
	// a deep scan flagged suspicious that nobody has looked at yet.
	NeedsReview int `json:"needs_review"`
}

// Finding is a stored finding.
type Finding struct {
	ID             int64             `json:"-"`
	CheckID        string            `json:"check_id"`
	Technique      string            `json:"technique"`
	Severity       string            `json:"severity"`
	Title          string            `json:"title"`
	Detail         string            `json:"detail"`
	Evidence       map[string]string `json:"evidence"`
	Key            string            `json:"key"`
	BaselineStatus string            `json:"baseline_status"`
	// ItemKind and ItemKey name the baseline item that decides this
	// finding's status.
	ItemKind string `json:"-"`
	ItemKey  string `json:"-"`
}

// Item is one baseline item.
type Item struct {
	Kind          string          `json:"kind"`
	Key           string          `json:"key"`
	Label         string          `json:"label"`
	Data          json.RawMessage `json:"data"`
	Status        string          `json:"status"`
	FirstSeenScan int64           `json:"first_seen_scan"`
	DecidedAt     time.Time       `json:"decided_at,omitzero"`
	DecidedBy     string          `json:"decided_by,omitempty"`
	Note          string          `json:"note,omitempty"`
	// Install is the package that brought the item, if known.
	Install json.RawMessage `json:"install,omitempty"`
	// Accepted is Data as it was last accepted, while a change to it waits.
	Accepted json.RawMessage `json:"-"`
}

// ScanRecord is a stored scan.
type ScanRecord struct {
	ID         int64
	HostID     int64
	Target     string
	Hostname   string
	StartedAt  time.Time
	DurationMS int64
	Mode       string
	Status     string
	Error      string
	Counts     json.RawMessage
	Errors     []string
	Summary    json.RawMessage
}

// ErrNotFound reports a missing host, scan or item.
var ErrNotFound = errors.New("store: not found")

// Op is a change to apply to a baseline item during a scan.
type Op string

// Item operations.
const (
	// OpInsert adds the item if it is not there yet.
	OpInsert Op = "insert"
	// OpUpdate refreshes label and data, keeping the status.
	OpUpdate Op = "update"
	// OpRepend refreshes label and data and reopens the decision.
	OpRepend Op = "repending"
	// OpAlone forgets which installation an item came with.
	OpAlone Op = "alone"
	// OpDelete removes the item.
	OpDelete Op = "delete"
)

// ItemOp is one baseline change. Status is used by OpInsert and OpRepend.
type ItemOp struct {
	Op     Op
	Kind   string
	Key    string
	Label  string
	Data   json.RawMessage
	Status string
	// Install is kept by OpInsert and OpRepend; OpUpdate leaves it as it is.
	Install json.RawMessage
}

// ScanInput describes a scan to record.
type ScanInput struct {
	Target     string
	Hostname   string
	Addr       string
	User       string
	Kernel     string
	Release    string
	StartedAt  time.Time
	DurationMS int64
	Counts     json.RawMessage
	Errors     []string
	Facts      json.RawMessage
}

// Plan is what a scan decided after seeing the host's current baseline.
type Plan struct {
	Mode     string
	Findings []Finding
	Items    []ItemOp
	Summary  json.RawMessage
}

// Counts is the number of baseline items per status.
type Counts struct {
	Pending    int `json:"pending"`
	Accepted   int `json:"accepted"`
	Suspicious int `json:"suspicious"`
}

// Saved is the outcome of ApplyScan.
type Saved struct {
	ScanID   int64
	HostID   int64
	Baseline Counts
}

// ApplyScan records a scan in one transaction. Inside it, it loads the
// host's baseline and calls plan, which decides the mode, the findings'
// baseline status and the baseline changes. Because the load and the writes
// share a transaction, a triage decision posted at the same moment cannot be
// lost or applied to a stale view.
func (s *Store) ApplyScan(ctx context.Context, in ScanInput, plan func(last json.RawMessage, base []Item) (Plan, error)) (Saved, error) {
	var out Saved
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if err := scannable(ctx, tx, in.Target); err != nil {
			return err
		}
		hostID, err := upsertHost(ctx, tx, in)
		if err != nil {
			return err
		}
		out.HostID = hostID
		base, err := queryItems(ctx, tx, hostID, "", "")
		if err != nil {
			return err
		}
		// last is the summary of the host's latest good scan, or nil.
		var last []byte
		err = tx.QueryRowContext(ctx, `SELECT summary_json FROM scans WHERE host_id=? AND status='ok' ORDER BY started_at DESC, id DESC LIMIT 1`, hostID).Scan(&last)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		p, err := plan(last, base)
		if err != nil {
			return err
		}
		if p.Mode != ModeDeep && p.Mode != ModeNormal {
			return fmt.Errorf("store: bad scan mode %q", p.Mode)
		}
		counts, errs := orJSON(in.Counts, "{}"), in.Errors
		if errs == nil {
			errs = []string{}
		}
		errsJSON, _ := json.Marshal(errs)
		res, err := tx.ExecContext(ctx,
			`INSERT INTO scans(host_id, started_at, duration_ms, mode, status, counts_json, errors_json, summary_json)
			 VALUES (?,?,?,?,?,?,?,?)`,
			hostID, ms(in.StartedAt), in.DurationMS, p.Mode, ScanOK, string(counts), string(errsJSON), string(orJSON(p.Summary, "{}")))
		if err != nil {
			return err
		}
		if out.ScanID, err = res.LastInsertId(); err != nil {
			return err
		}
		if len(in.Facts) > 0 {
			data, gz, err := packFacts(in.Facts)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO facts(scan_id, data_json, compressed) VALUES (?,?,?)`, out.ScanID, data, gz); err != nil {
				return err
			}
		}
		for _, f := range p.Findings {
			ev, _ := json.Marshal(nonNilMap(f.Evidence))
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO findings(scan_id, check_id, technique, severity, title, detail, evidence_json, key, baseline_status, item_kind, item_key)
				 VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
				out.ScanID, f.CheckID, f.Technique, f.Severity, f.Title, f.Detail, string(ev), f.Key, orDefault(f.BaselineStatus, FindingNew), f.ItemKind, f.ItemKey); err != nil {
				return err
			}
		}
		for _, op := range p.Items {
			if err := applyOp(ctx, tx, hostID, out.ScanID, op); err != nil {
				return err
			}
		}
		out.Baseline, err = countItems(ctx, tx, hostID)
		return err
	})
	return out, err
}

func applyOp(ctx context.Context, tx *sql.Tx, hostID, scanID int64, op ItemOp) error {
	data := string(orJSON(op.Data, "{}"))
	var err error
	switch op.Op {
	case OpInsert:
		st := orDefault(op.Status, StatusPending)
		// A scan's own verdict (pending, or suspicious by default) is not
		// an analyst decision, so decided_at stays empty.
		_, err = tx.ExecContext(ctx,
			`INSERT INTO baseline_items(host_id, kind, key, label, data_json, status, first_seen_scan, install_json)
			 VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(host_id, kind, key) DO NOTHING`,
			hostID, op.Kind, op.Key, op.Label, data, st, scanID, string(op.Install))
	case OpUpdate:
		_, err = tx.ExecContext(ctx, `UPDATE baseline_items SET label=?, data_json=? WHERE host_id=? AND kind=? AND key=?`,
			op.Label, data, hostID, op.Kind, op.Key)
	case OpRepend:
		_, err = tx.ExecContext(ctx,
			`UPDATE baseline_items SET accepted_json=CASE status WHEN 'accepted' THEN data_json ELSE accepted_json END,
			 label=?, data_json=?, status=?, decided_at=NULL, decided_by='', install_json=? WHERE host_id=? AND kind=? AND key=?`,
			op.Label, data, orDefault(op.Status, StatusPending), string(op.Install), hostID, op.Kind, op.Key)
	case OpAlone:
		_, err = tx.ExecContext(ctx, `UPDATE baseline_items SET install_json='' WHERE host_id=? AND kind=? AND key=?`, hostID, op.Kind, op.Key)
	case OpDelete:
		_, err = tx.ExecContext(ctx, `DELETE FROM baseline_items WHERE host_id=? AND kind=? AND key=?`, hostID, op.Kind, op.Key)
	default:
		err = fmt.Errorf("store: unknown item op %q", op.Op)
	}
	return err
}

func upsertHost(ctx context.Context, tx *sql.Tx, in ScanInput) (int64, error) {
	now := ms(time.Now())
	if in.StartedAt.IsZero() {
		in.StartedAt = time.Now()
	}
	_, err := tx.ExecContext(ctx,
		`INSERT INTO hosts(target, hostname, addr, user, kernel, release, first_seen, last_scan_at)
		 VALUES (?,?,?,?,?,?,?,?)
		 ON CONFLICT(target) DO UPDATE SET
		   hostname = CASE WHEN excluded.hostname <> '' THEN excluded.hostname ELSE hostname END,
		   addr     = CASE WHEN excluded.addr <> '' THEN excluded.addr ELSE addr END,
		   user     = CASE WHEN excluded.user <> '' THEN excluded.user ELSE user END,
		   kernel   = CASE WHEN excluded.kernel <> '' THEN excluded.kernel ELSE kernel END,
		   release  = CASE WHEN excluded.release <> '' THEN excluded.release ELSE release END,
		   last_scan_at = excluded.last_scan_at`,
		in.Target, in.Hostname, in.Addr, in.User, in.Kernel, in.Release, now, ms(in.StartedAt))
	if err != nil {
		return 0, err
	}
	var id int64
	err = tx.QueryRowContext(ctx, `SELECT id FROM hosts WHERE target = ?`, in.Target).Scan(&id)
	return id, err
}

// RecordError stores a failed scan (connection refused, auth failure, ...)
// and returns its id.
func (s *Store) RecordError(ctx context.Context, target string, started time.Time, durationMS int64, msg string) (int64, error) {
	var id int64
	err := s.tx(ctx, func(tx *sql.Tx) error {
		hostID, err := upsertHost(ctx, tx, ScanInput{Target: target, StartedAt: started})
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx,
			`INSERT INTO scans(host_id, started_at, duration_ms, mode, status, error) VALUES (?,?,?,?,?,?)`,
			hostID, ms(started), durationMS, "", ScanError, msg)
		if err != nil {
			return err
		}
		id, err = res.LastInsertId()
		return err
	})
	return id, err
}

// Baseline returns the items of a host, filtered by status and kind ("" for
// all), ordered by kind and then oldest first.
func (s *Store) Baseline(ctx context.Context, hostID int64, status, kind string) ([]Item, error) {
	return queryItems(ctx, s.db, hostID, status, kind)
}

type queryer interface {
	QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row
}

func queryItems(ctx context.Context, q queryer, hostID int64, status, kind string) ([]Item, error) {
	query := `SELECT kind, key, label, data_json, status, first_seen_scan, decided_at, note, decided_by, install_json, accepted_json FROM baseline_items WHERE host_id = ?`
	args := []any{hostID}
	if status != "" {
		query += ` AND status = ?`
		args = append(args, status)
	}
	if kind != "" {
		query += ` AND kind = ?`
		args = append(args, kind)
	}
	query += ` ORDER BY kind, first_seen_scan, key`
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []Item{}
	for rows.Next() {
		var it Item
		var data, install, accepted string
		var decided sql.NullInt64
		if err := rows.Scan(&it.Kind, &it.Key, &it.Label, &data, &it.Status, &it.FirstSeenScan, &decided, &it.Note, &it.DecidedBy, &install, &accepted); err != nil {
			return nil, err
		}
		it.Data = collect.MaskStored([]byte(data))
		if install != "" {
			it.Install = json.RawMessage(install)
		}
		if accepted != "" {
			it.Accepted = collect.MaskStored([]byte(accepted))
		}
		it.DecidedAt = nullMS(decided)
		items = append(items, it)
	}
	return items, rows.Err()
}

func countItems(ctx context.Context, q queryer, hostID int64) (Counts, error) {
	var c Counts
	rows, err := q.QueryContext(ctx, `SELECT status, COUNT(*) FROM baseline_items WHERE host_id = ? GROUP BY status`, hostID)
	if err != nil {
		return c, err
	}
	defer rows.Close()
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			return c, err
		}
		switch st {
		case StatusPending:
			c.Pending = n
		case StatusAccepted:
			c.Accepted = n
		case StatusSuspicious:
			c.Suspicious = n
		}
	}
	return c, rows.Err()
}

const reviewCond = `(status='pending' OR (status='suspicious' AND decided_at IS NULL))`

// ReviewItems returns the items that wait for triage, ordered by kind and
// then oldest first: pending ones, and ones a scan flagged suspicious on its
// own that no analyst has decided on yet.
func (s *Store) ReviewItems(ctx context.Context, hostID int64) ([]Item, error) {
	all, err := queryItems(ctx, s.db, hostID, "", "")
	if err != nil {
		return nil, err
	}
	out := all[:0]
	for _, it := range all {
		if it.Status == StatusPending || (it.Status == StatusSuspicious && it.DecidedAt.IsZero()) {
			out = append(out, it)
		}
	}
	return out, nil
}

// BaselineCounts returns the number of items per status.
func (s *Store) BaselineCounts(ctx context.Context, hostID int64) (Counts, error) {
	return countItems(ctx, s.db, hostID)
}

// KindCounts returns item counts per kind and status: kind -> status -> n.
func (s *Store) KindCounts(ctx context.Context, hostID int64) (map[string]map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT kind, status, COUNT(*) FROM baseline_items WHERE host_id = ? GROUP BY kind, status`, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]map[string]int{}
	for rows.Next() {
		var k, st string
		var n int
		if err := rows.Scan(&k, &st, &n); err != nil {
			return nil, err
		}
		if out[k] == nil {
			out[k] = map[string]int{}
		}
		out[k][st] = n
	}
	return out, rows.Err()
}

// Decision is an analyst's verdict on one baseline item.
type Decision struct {
	Kind   string `json:"kind"`
	Key    string `json:"key"`
	Status string `json:"status"` // accepted, suspicious (or pending to undo)
	Note   string `json:"note,omitempty"`
	// Seen is the Fingerprint of the item the analyst looked at. When set, the
	// item must still be the same.
	Seen string `json:"seen,omitempty"`
}

// SeenSettled as Decision.Seen means the host had no such item waiting for a
// decision or held as suspicious: it was gone, or already accepted.
const SeenSettled = "settled"

// Fingerprint changes when anything does that a person sees of an item before
// deciding on it.
func (it Item) Fingerprint() string {
	return fingerprint(string(it.Data), it.Status, string(it.Install))
}

func fingerprint(data, status, install string) string {
	b, _ := json.Marshal([]string{data, status, install})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}

// ErrItemChanged is returned when an item is no longer what the analyst saw.
type ErrItemChanged struct{ Label, Host string }

func (e ErrItemChanged) Error() string {
	return fmt.Sprintf("%q on %s changed in a scan after it was shown, so it needs another look", e.Label, e.Host)
}

// ErrUnknownItem is returned when a decision names an item the host does not have.
type ErrUnknownItem struct{ Kind, Key string }

func (e ErrUnknownItem) Error() string {
	return fmt.Sprintf("host has no baseline item %s %q", e.Kind, e.Key)
}

// Decide applies decisions atomically: if any item is unknown, or not
// what the analyst saw, nothing changes. It also updates the status of the matching findings in the
// host's latest scan.
func (s *Store) Decide(ctx context.Context, hostID int64, ds []Decision) error {
	for _, d := range ds {
		if d.Status != StatusAccepted && d.Status != StatusSuspicious && d.Status != StatusPending {
			return fmt.Errorf("store: bad status %q", d.Status)
		}
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		latest, _ := latestScanID(ctx, tx, hostID)
		for _, d := range ds {
			if err := decide(ctx, tx, hostID, latest, d); err != nil {
				return err
			}
		}
		return nil
	})
}

// decide applies one decision; latest is the host's latest scan, or 0.
func decide(ctx context.Context, tx *sql.Tx, hostID, latest int64, d Decision) error {
	var decided any
	who := ""
	if d.Status != StatusPending {
		decided, who = ms(time.Now()), Actor(ctx)
	}
	if d.Seen != "" {
		var label, data, status, install, host string
		err := tx.QueryRowContext(ctx, `SELECT label, data_json, status, install_json, (SELECT target FROM hosts WHERE id=host_id)
			FROM baseline_items WHERE host_id=? AND kind=? AND key=?`,
			hostID, d.Kind, d.Key).Scan(&label, &data, &status, &install, &host)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrUnknownItem{d.Kind, d.Key}
		}
		if err != nil {
			return err
		}
		// As the item was shown: see collect.MaskStored.
		same := fingerprint(string(collect.MaskStored([]byte(data))), status, install) == d.Seen
		if d.Seen == SeenSettled {
			same = status == StatusAccepted
		}
		if !same {
			return ErrItemChanged{Label: label, Host: host}
		}
	}
	// Whoever takes back an acceptance no longer vouches for what was accepted.
	res, err := tx.ExecContext(ctx,
		`UPDATE baseline_items SET accepted_json=CASE WHEN status='accepted' OR ?='accepted' THEN '' ELSE accepted_json END,
		 status=?, decided_at=?, decided_by=?, note=? WHERE host_id=? AND kind=? AND key=?`,
		d.Status, d.Status, decided, who, d.Note, hostID, d.Kind, d.Key)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrUnknownItem{d.Kind, d.Key}
	}
	if latest != 0 {
		return syncFindings(ctx, tx, latest, d.Kind, d.Key, d.Status)
	}
	return nil
}

func syncFindings(ctx context.Context, tx *sql.Tx, scanID int64, kind, key, status string) error {
	fs := map[string]string{StatusAccepted: FindingBaselined, StatusSuspicious: FindingSuspect, StatusPending: FindingNew}[status]
	_, err := tx.ExecContext(ctx, `UPDATE findings SET baseline_status=? WHERE scan_id=? AND item_kind=? AND item_key=?`, fs, scanID, kind, key)
	return err
}

func latestScanID(ctx context.Context, q queryer, hostID int64) (int64, error) {
	var id int64
	err := q.QueryRowContext(ctx, `SELECT id FROM scans WHERE host_id=? AND status='ok' ORDER BY started_at DESC, id DESC LIMIT 1`, hostID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	return id, err
}

// highRisk is true for a high or critical detection, which is never
// accepted in bulk.
const highRisk = `(kind='finding' AND COALESCE(json_extract(data_json,'$.severity'),'') IN ('high','critical'))`

// AcceptAll marks as accepted every pending item of the host and every item
// in current (inserting the ones the baseline does not have yet). Items held
// as suspicious and high or critical detections are left for a person to
// decide one by one. It returns how many items changed or were added.
func (s *Store) AcceptAll(ctx context.Context, hostID int64, current []ItemOp) (int, error) {
	n := 0
	err := s.tx(ctx, func(tx *sql.Tx) error {
		latest, _ := latestScanID(ctx, tx, hostID)
		for _, op := range current {
			data := string(orJSON(op.Data, "{}"))
			var held, accepted bool
			var old string
			err := tx.QueryRowContext(ctx,
				`SELECT status='suspicious' OR (status<>'accepted' AND `+highRisk+`), status='accepted', data_json FROM baseline_items WHERE host_id=? AND kind=? AND key=?`,
				hostID, op.Kind, op.Key).Scan(&held, &accepted, &old)
			if errors.Is(err, sql.ErrNoRows) {
				// Not in the baseline yet.
				err = tx.QueryRowContext(ctx, `SELECT `+highRisk+` FROM (SELECT ? AS kind, ? AS data_json)`, op.Kind, data).Scan(&held)
			}
			if err != nil {
				return err
			}
			// An accepted item that differs only by masking keeps its decision.
			if held || accepted && string(collect.MaskStored([]byte(old))) == data {
				continue
			}
			res, err := tx.ExecContext(ctx,
				`INSERT INTO baseline_items(host_id, kind, key, label, data_json, status, first_seen_scan, decided_at, decided_by)
				 VALUES (?,?,?,?,?,'accepted',?,?,?)
				 ON CONFLICT(host_id, kind, key) DO UPDATE SET status='accepted', accepted_json='', label=excluded.label, data_json=excluded.data_json, decided_at=excluded.decided_at, decided_by=excluded.decided_by
				 WHERE baseline_items.status <> 'accepted' OR baseline_items.data_json <> excluded.data_json`,
				hostID, op.Kind, op.Key, op.Label, data, latest, ms(time.Now()), Actor(ctx))
			if err != nil {
				return err
			}
			a, _ := res.RowsAffected()
			n += int(a)
			if latest != 0 {
				if err := syncFindings(ctx, tx, latest, op.Kind, op.Key, StatusAccepted); err != nil {
					return err
				}
			}
		}
		rows, err := tx.QueryContext(ctx, `SELECT kind, key FROM baseline_items WHERE host_id=? AND status='pending' AND NOT `+highRisk, hostID)
		if err != nil {
			return err
		}
		var pend [][2]string
		for rows.Next() {
			var k [2]string
			if err := rows.Scan(&k[0], &k[1]); err != nil {
				rows.Close()
				return err
			}
			pend = append(pend, k)
		}
		rows.Close()
		for _, k := range pend {
			if _, err := tx.ExecContext(ctx, `UPDATE baseline_items SET status='accepted', accepted_json='', decided_at=?, decided_by=? WHERE host_id=? AND kind=? AND key=?`, ms(time.Now()), Actor(ctx), hostID, k[0], k[1]); err != nil {
				return err
			}
			n++
			if latest != 0 {
				if err := syncFindings(ctx, tx, latest, k[0], k[1], StatusAccepted); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return n, err
}

// HostByTarget returns the host a target maps to, or ErrNotFound.
func (s *Store) HostByTarget(ctx context.Context, target string) (Host, error) {
	rows, err := s.queryHosts(ctx, `WHERE target = ?`, target)
	if err != nil {
		return Host{}, err
	}
	if len(rows) == 0 {
		return Host{}, ErrNotFound
	}
	return rows[0], nil
}

func (s *Store) queryHosts(ctx context.Context, where string, args ...any) ([]Host, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, target, hostname, addr, user, kernel, release, first_seen, last_scan_at FROM hosts `+where+` ORDER BY target`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Host
	for rows.Next() {
		var h Host
		var first int64
		var last sql.NullInt64
		if err := rows.Scan(&h.ID, &h.Target, &h.Hostname, &h.Addr, &h.User, &h.Kernel, &h.Release, &first, &last); err != nil {
			return nil, err
		}
		h.FirstSeen, h.LastScanAt = fromMS(first), nullMS(last)
		out = append(out, h)
	}
	return out, rows.Err()
}

// Hosts lists known hosts with their latest numbers, by target.
func (s *Store) Hosts(ctx context.Context) ([]HostSummary, error) {
	hs, err := s.queryHosts(ctx, ``)
	if err != nil {
		return nil, err
	}
	out := make([]HostSummary, 0, len(hs))
	for _, h := range hs {
		sum := HostSummary{Host: h}
		if id, err := latestScanID(ctx, s.db, h.ID); err == nil {
			sum.LastScanID = id
			err := s.db.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM findings WHERE scan_id=? AND baseline_status <> 'baselined'`, id).Scan(&sum.ActiveFindings)
			if err != nil {
				return nil, err
			}
			fc, err := s.FindingCounts(ctx, []int64{id})
			if err != nil {
				return nil, err
			}
			sum.MaxSeverity = worstSeverity(fc[id])
		} else if !errors.Is(err, ErrNotFound) {
			return nil, err
		}
		c, err := countItems(ctx, s.db, h.ID)
		if err != nil {
			return nil, err
		}
		sum.Pending, sum.Accepted, sum.Suspicious = c.Pending, c.Accepted, c.Suspicious
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM baseline_items WHERE host_id=? AND `+reviewCond, h.ID).Scan(&sum.NeedsReview); err != nil {
			return nil, err
		}
		out = append(out, sum)
	}
	return out, nil
}

// LatestScanID returns the id of the host's latest successful scan.
func (s *Store) LatestScanID(ctx context.Context, hostID int64) (int64, error) {
	return latestScanID(ctx, s.db, hostID)
}

// ScanSummary is a scan row for lists.
type ScanSummary struct {
	ScanRecord
	ProcessCount int
}

// ListScans returns the most recent scans, newest first.
func (s *Store) ListScans(ctx context.Context, limit int) ([]ScanRecord, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	return s.queryScans(ctx, `ORDER BY s.started_at DESC, s.id DESC LIMIT ?`, limit)
}

func (s *Store) queryScans(ctx context.Context, tail string, args ...any) ([]ScanRecord, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT s.id, s.host_id, h.target, h.hostname, s.started_at, s.duration_ms, s.mode, s.status, s.error, s.counts_json, s.errors_json, s.summary_json
		 FROM scans s JOIN hosts h ON h.id = s.host_id `+tail, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ScanRecord{}
	for rows.Next() {
		var r ScanRecord
		var started int64
		var counts, errsJSON, summary string
		if err := rows.Scan(&r.ID, &r.HostID, &r.Target, &r.Hostname, &started, &r.DurationMS, &r.Mode, &r.Status, &r.Error, &counts, &errsJSON, &summary); err != nil {
			return nil, err
		}
		r.StartedAt = fromMS(started)
		r.Counts, r.Summary = json.RawMessage(counts), collect.MaskStored([]byte(summary))
		if json.Unmarshal([]byte(errsJSON), &r.Errors) != nil || r.Errors == nil {
			r.Errors = []string{}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetScan returns a scan, its findings and (when not yet pruned) its facts
// JSON. The facts are nil after retention removed them.
func (s *Store) GetScan(ctx context.Context, id int64) (ScanRecord, []Finding, json.RawMessage, error) {
	recs, err := s.queryScans(ctx, `WHERE s.id = ?`, id)
	if err != nil {
		return ScanRecord{}, nil, nil, err
	}
	if len(recs) == 0 {
		return ScanRecord{}, nil, nil, ErrNotFound
	}
	fs, err := s.Findings(ctx, id)
	if err != nil {
		return ScanRecord{}, nil, nil, err
	}
	var data []byte
	var gz bool
	err = s.db.QueryRowContext(ctx, `SELECT data_json, compressed FROM facts WHERE scan_id = ?`, id).Scan(&data, &gz)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return recs[0], fs, nil, nil
	case err != nil:
		return ScanRecord{}, nil, nil, err
	}
	raw, err := unpackFacts(data, gz)
	if err != nil {
		return ScanRecord{}, nil, nil, fmt.Errorf("store: facts of scan %d: %w", id, err)
	}
	return recs[0], fs, collect.MaskStored(raw), nil
}

// Findings returns the findings of a scan in insertion order.
func (s *Store) Findings(ctx context.Context, scanID int64) ([]Finding, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, check_id, technique, severity, title, detail, evidence_json, key, baseline_status, item_kind, item_key
		 FROM findings WHERE scan_id = ? ORDER BY id`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Finding{}
	for rows.Next() {
		var f Finding
		var ev string
		if err := rows.Scan(&f.ID, &f.CheckID, &f.Technique, &f.Severity, &f.Title, &f.Detail, &ev, &f.Key, &f.BaselineStatus, &f.ItemKind, &f.ItemKey); err != nil {
			return nil, err
		}
		if json.Unmarshal(collect.MaskStored([]byte(ev)), &f.Evidence) != nil || f.Evidence == nil {
			f.Evidence = map[string]string{}
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func orJSON(b []byte, def string) []byte {
	if len(strings.TrimSpace(string(b))) == 0 {
		return []byte(def)
	}
	return b
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func nonNilMap(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

var severityOrder = []string{"critical", "high", "medium", "low", "info"}

func worstSeverity(m map[string]int) string {
	for _, s := range severityOrder {
		if m[s] > 0 {
			return s
		}
	}
	for s, n := range m {
		if n > 0 {
			return s
		}
	}
	return ""
}

// HostScans returns a host's most recent scans, newest first.
func (s *Store) HostScans(ctx context.Context, hostID int64, limit int) ([]ScanRecord, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	return s.queryScans(ctx, `WHERE s.host_id = ? ORDER BY s.started_at DESC, s.id DESC LIMIT ?`, hostID, limit)
}

// LastLooks returns a host's latest successful scan and its latest attempt,
// successful or not. Either is nil when there is none.
func (s *Store) LastLooks(ctx context.Context, hostID int64) (ok, last *ScanRecord, err error) {
	const tail = `ORDER BY s.started_at DESC, s.id DESC LIMIT 1`
	for _, q := range []struct {
		where string
		into  **ScanRecord
	}{{`WHERE s.host_id = ? AND s.status = 'ok' `, &ok}, {`WHERE s.host_id = ? `, &last}} {
		recs, err := s.queryScans(ctx, q.where+tail, hostID)
		if err != nil {
			return nil, nil, err
		}
		if len(recs) > 0 {
			*q.into = &recs[0]
		}
	}
	return ok, last, nil
}

// FindingCounts returns, per scan id, the number of active findings (those
// not already in the baseline) by severity.
func (s *Store) FindingCounts(ctx context.Context, ids []int64) (map[int64]map[string]int, error) {
	out := map[int64]map[string]int{}
	if len(ids) == 0 {
		return out, nil
	}
	if len(ids) > 1000 {
		ids = ids[:1000]
	}
	ph := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT scan_id, severity, COUNT(*) FROM findings WHERE baseline_status <> 'baselined' AND scan_id IN (`+ph+`) GROUP BY scan_id, severity`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var sev string
		var n int
		if err := rows.Scan(&id, &sev, &n); err != nil {
			return nil, err
		}
		if out[id] == nil {
			out[id] = map[string]int{}
		}
		out[id][sev] = n
	}
	return out, rows.Err()
}
