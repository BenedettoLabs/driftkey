package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

// Activity is one request an AI assistant made through the MCP server.
type Activity struct {
	ID int64     `json:"id"`
	At time.Time `json:"at"`
	// Who is the person the assistant acted for: the local user in a
	// single-user install.
	Who string `json:"who"`
	// Client is the assistant's app as it named itself (not verified).
	Client string `json:"client"`
	// Session tells apart the connections calls came over.
	Session string `json:"session,omitempty"`
	// Review is where a person acts on what the call left waiting, such as
	// proposed checks: "host:<name>" or "incident:<id>".
	Review string `json:"review,omitempty"`
	// Outdated means the server was an older build than the one installed.
	Outdated bool `json:"outdated,omitempty"`
	// Thread is the topic title the assistant gave; Question the person's
	// words. Both are optional and set by the assistant.
	Thread   string          `json:"thread,omitempty"`
	Question string          `json:"question,omitempty"`
	Tool     string          `json:"tool"`
	Input    json.RawMessage `json:"input"`
	Summary  string          `json:"summary"`
	Result   json.RawMessage `json:"result,omitempty"`
	Error    string          `json:"error,omitempty"`
}

const (
	maxActivity       = 5000
	maxActivityResult = 256 << 10
)

// ErrActivityTooLarge means an activity record's result is over the cap;
// callers save it without the result.
var ErrActivityTooLarge = errors.New("store: activity result too large")

// LogActivity saves one assistant request and returns its id. Only the
// newest records are kept.
func (s *Store) LogActivity(ctx context.Context, a Activity) (int64, error) {
	if len(a.Result) > maxActivityResult {
		return 0, ErrActivityTooLarge
	}
	if len(a.Input) == 0 {
		a.Input = json.RawMessage("{}")
	}
	if len(a.Result) == 0 {
		a.Result = json.RawMessage("null")
	}
	if a.At.IsZero() {
		a.At = time.Now()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx,
		`INSERT INTO activity(at, who, client, session, thread, question, tool, input_json, summary, result_json, error, review, outdated) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		ms(a.At), a.Who, a.Client, a.Session, a.Thread, a.Question, a.Tool, string(a.Input), a.Summary, string(a.Result), a.Error, a.Review, a.Outdated)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM activity WHERE id <= ?`, id-maxActivity); err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

// ActivitySince returns up to limit records newer than after, newest first.
// Results are left out; ActivityByID has them.
func (s *Store) ActivitySince(ctx context.Context, after int64, limit int) ([]Activity, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	return s.activities(ctx,
		`SELECT id, at, who, client, session, thread, question, tool, input_json, summary, error, review, outdated FROM activity WHERE id > ? ORDER BY id DESC LIMIT ?`, after, limit)
}

func (s *Store) activities(ctx context.Context, query string, args ...any) ([]Activity, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Activity{}
	for rows.Next() {
		var a Activity
		var at int64
		var in string
		if err := rows.Scan(&a.ID, &at, &a.Who, &a.Client, &a.Session, &a.Thread, &a.Question, &a.Tool, &in, &a.Summary, &a.Error, &a.Review, &a.Outdated); err != nil {
			return nil, err
		}
		a.At, a.Input = fromMS(at), json.RawMessage(in)
		out = append(out, a)
	}
	return out, rows.Err()
}

// ActivityOf returns up to limit records without an error made with these
// tools, newest first and without results. With a scope, only those whose
// input has it as "scope". Other tools' records do not count, however many
// came later.
func (s *Store) ActivityOf(ctx context.Context, tools []string, scope string, limit int) ([]Activity, error) {
	if len(tools) == 0 {
		return nil, nil
	}
	q := `SELECT id, at, who, client, session, thread, question, tool, input_json, summary, error, review, outdated FROM activity WHERE error = '' AND tool IN (?` + strings.Repeat(",?", len(tools)-1) + `)`
	var args []any
	for _, t := range tools {
		args = append(args, t)
	}
	if scope != "" {
		q += ` AND CASE WHEN json_valid(input_json) THEN json_extract(input_json, '$.scope') = ? ELSE 0 END`
		args = append(args, scope)
	}
	return s.activities(ctx, q+` ORDER BY id DESC LIMIT ?`, append(args, limit)...)
}

// ActivityByID returns one record with its result, or nil.
func (s *Store) ActivityByID(ctx context.Context, id int64) (*Activity, error) {
	var a Activity
	var at int64
	var in, res string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, at, who, client, session, thread, question, tool, input_json, summary, result_json, error, review, outdated FROM activity WHERE id = ?`, id).
		Scan(&a.ID, &at, &a.Who, &a.Client, &a.Session, &a.Thread, &a.Question, &a.Tool, &in, &a.Summary, &res, &a.Error, &a.Review, &a.Outdated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	a.At, a.Input, a.Result = fromMS(at), json.RawMessage(in), collect.MaskStored([]byte(res))
	return &a, nil
}
