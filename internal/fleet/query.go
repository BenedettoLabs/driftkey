// Package fleet answers questions about every scanned host from Driftkey's
// own records: baseline items (what each host has), open alerts and host
// details. A question becomes a Query, a small structured search that is
// validated here and run without SQL, so neither a model nor a user can
// make it do anything but read and filter.
package fleet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/baseline"
	"github.com/BenedettoLabs/driftkey/internal/checks"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// Kinds a query can search, beyond the baseline item kinds.
const (
	KindAny   = ""      // every kind of baseline item
	KindAlert = "alert" // open findings from each host's latest scan
	KindHost  = "host"  // the hosts themselves
)

// Fields lists, per kind, the fields a match can test. "text" is the
// item's one-line description (an alert's title) and works for every kind;
// "host" is the host's name ("target" is accepted for it too).
var Fields = map[string][]string{
	KindAny:                 {"text", "host"},
	baseline.KindListener:   {"text", "host", "proto", "addr", "port", "process", "exe"},
	baseline.KindUser:       {"text", "host", "name", "uid", "shell", "home", "member_of", "state"},
	baseline.KindCron:       {"text", "host", "source", "user", "schedule", "command"},
	baseline.KindUnit:       {"text", "host", "name", "path", "exec_start", "library"},
	baseline.KindSSHKey:     {"text", "host", "user", "file", "type", "fingerprint", "comment"},
	baseline.KindFile:       {"text", "host", "path", "sha256", "owner", "mode", "content"},
	baseline.KindModule:     {"text", "host", "name", "taint", "path", "signer"},
	baseline.KindSUID:       {"text", "host", "path", "owner", "mode"},
	baseline.KindContainer:  {"text", "host", "workload", "namespace", "name", "image", "power"},
	baseline.KindProcessExe: {"text", "host", "exe", "image", "workload"},
	KindAlert:               {"text", "host", "check_id", "technique", "severity", "evidence"},
	KindHost:                {"text", "target", "hostname", "kernel", "release", "group"},
}

// PodMeanings explains the fields about Kubernetes to every model.
const PodMeanings = `Of a process_exe, image and workload are set only for a program in a Kubernetes pod; container holds only the Kubernetes containers with power over their host, workload being namespace/name and power what they can do.`

// KindNames describe each kind for people and models.
var KindNames = map[string]string{
	KindAny: "anything a host has", baseline.KindListener: "listening ports", baseline.KindUser: "accounts",
	baseline.KindCron: "scheduled jobs", baseline.KindUnit: "systemd services and timers", baseline.KindSSHKey: "SSH keys",
	baseline.KindFile: "startup files, sudo rules and other files the system runs", baseline.KindModule: "kernel modules",
	baseline.KindSUID: "programs that run with their owner's rights", baseline.KindProcessExe: "programs seen running",
	baseline.KindContainer: "Kubernetes containers with power over their host",
	KindAlert:              "open alerts", KindHost: "hosts",
}

// Ops a match can use. lt and gt compare numbers.
var Ops = []string{"contains", "equals", "prefix", "suffix", "lt", "gt"}

// Match is one test on one field.
type Match struct {
	Field string `json:"field"`
	Op    string `json:"op"`
	Value string `json:"value"`
	// Not inverts the test.
	Not bool `json:"not,omitempty"`
}

// Query is one structured search.
type Query struct {
	Kind  string  `json:"kind"`
	Match []Match `json:"match,omitempty"`
	// Status keeps baseline items in these review states: accepted,
	// pending, suspicious.
	Status []string `json:"status,omitempty"`
	// SinceDays keeps what was first seen in the last N days. For baseline
	// items, what a host had at its first scan never counts as new.
	SinceDays int `json:"since_days,omitempty"`
	// MinSeverity keeps alerts at least this serious.
	MinSeverity string `json:"min_severity,omitempty"`
	// Group and Hosts limit the hosts searched.
	Group string   `json:"group,omitempty"`
	Hosts []string `json:"hosts,omitempty"`
	// Without lists the hosts that have no match instead, for questions
	// like "which hosts do not run auditd".
	Without bool `json:"without,omitempty"`
}

// Limits.
const (
	MaxMatches = 6
	MaxValue   = 200
	MaxRows    = 500
	MaxHosts   = 50
)

// Validate checks a query against the schema and the known groups and
// hosts, and normalizes it.
func (q *Query) Validate(groups, hosts []string) error {
	q.Kind = strings.TrimSpace(strings.ToLower(q.Kind))
	fields, ok := Fields[q.Kind]
	if !ok {
		return fmt.Errorf("unknown kind %q", q.Kind)
	}
	if len(q.Match) > MaxMatches {
		return fmt.Errorf("at most %d conditions", MaxMatches)
	}
	for i := range q.Match {
		m := &q.Match[i]
		m.Field, m.Op = strings.ToLower(strings.TrimSpace(m.Field)), strings.ToLower(strings.TrimSpace(m.Op))
		if m.Field == "target" && q.Kind != KindHost {
			m.Field = "host"
		}
		if !has(fields, m.Field) {
			return fmt.Errorf("%s have no field %q", KindNames[q.Kind], m.Field)
		}
		if !has(Ops, m.Op) {
			return fmt.Errorf("unknown comparison %q", m.Op)
		}
		if m.Value == "" || len(m.Value) > MaxValue {
			return errors.New("a condition needs a value of at most 200 characters")
		}
		if m.Op == "lt" || m.Op == "gt" {
			if _, err := strconv.ParseFloat(m.Value, 64); err != nil {
				return fmt.Errorf("%q is not a number", m.Value)
			}
		}
	}
	for _, s := range q.Status {
		if s != store.StatusAccepted && s != store.StatusPending && s != store.StatusSuspicious {
			return fmt.Errorf("unknown review status %q", s)
		}
	}
	if len(q.Status) > 0 && (q.Kind == KindAlert || q.Kind == KindHost) {
		q.Status = nil
	}
	if q.SinceDays < 0 || q.SinceDays > 3650 {
		return errors.New("since_days must be between 0 and 3650")
	}
	if q.MinSeverity != "" {
		q.MinSeverity = strings.ToLower(q.MinSeverity)
		if checks.Severity(q.MinSeverity).Rank() == 0 && q.MinSeverity != "info" {
			return fmt.Errorf("unknown severity %q", q.MinSeverity)
		}
	}
	if q.Group != "" && !has(groups, q.Group) {
		return fmt.Errorf("there is no group named %q", q.Group)
	}
	if len(q.Hosts) > MaxHosts {
		return fmt.Errorf("name at most %d hosts", MaxHosts)
	}
	for _, h := range q.Hosts {
		if !has(hosts, h) {
			return fmt.Errorf("no scanned host is named %q", h)
		}
	}
	if q.Without && q.Kind == KindHost {
		return errors.New("a search of hosts cannot ask for hosts without a match")
	}
	return nil
}

func has(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// Row is one thing found.
type Row struct {
	Host      string            `json:"host"`
	Kind      string            `json:"kind"`
	Text      string            `json:"text"`
	Status    string            `json:"status,omitempty"`
	Severity  string            `json:"severity,omitempty"`
	FirstSeen time.Time         `json:"first_seen,omitzero"`
	Data      map[string]string `json:"data,omitempty"`
}

// Result is a query's answer.
type Result struct {
	Query Query `json:"query"`
	Rows  []Row `json:"rows"`
	// Total counts every row found; Rows holds the first MaxRows.
	Total int `json:"total"`
	// Hosts are the hosts with a match (or, with Without, those without).
	Hosts []string `json:"hosts"`
	// Searched counts the hosts looked at.
	Searched int `json:"searched"`
}

// Run searches the store.
func Run(ctx context.Context, st *store.Store, q Query, now time.Time) (*Result, error) {
	hosts, err := st.Hosts(ctx)
	if err != nil {
		return nil, err
	}
	groups, err := st.Groups(ctx)
	if err != nil {
		return nil, err
	}
	memberOf := map[string][]string{}
	var groupNames []string
	for _, g := range groups {
		groupNames = append(groupNames, g.Name)
		for _, m := range g.Members {
			memberOf[m] = append(memberOf[m], g.Name)
		}
	}
	var targets []string
	for _, h := range hosts {
		if h.LastScanID != 0 {
			targets = append(targets, h.Target)
		}
	}
	if err := q.Validate(groupNames, targets); err != nil {
		return nil, err
	}
	var alerts map[string][]store.Alert
	if q.Kind == KindAlert {
		all, err := st.Alerts(ctx)
		if err != nil {
			return nil, err
		}
		alerts = map[string][]store.Alert{}
		for _, a := range all {
			alerts[a.Target] = append(alerts[a.Target], a)
		}
	}
	var since time.Time
	if q.SinceDays > 0 {
		since = now.Add(-time.Duration(q.SinceDays) * 24 * time.Hour)
	}
	res := &Result{Query: q, Rows: []Row{}, Hosts: []string{}}
	for _, h := range hosts {
		if h.LastScanID == 0 || (q.Group != "" && !has(memberOf[h.Target], q.Group)) || (len(q.Hosts) > 0 && !has(q.Hosts, h.Target)) {
			continue
		}
		res.Searched++
		var rows []Row
		switch q.Kind {
		case KindHost:
			r := Row{Host: h.Target, Kind: KindHost, Text: h.Target, FirstSeen: h.FirstSeen,
				Data: map[string]string{"target": h.Target, "hostname": h.Hostname, "kernel": h.Kernel, "release": h.Release, "group": strings.Join(memberOf[h.Target], ", ")}}
			if q.matches(r, memberOf[h.Target]) && (since.IsZero() || r.FirstSeen.After(since)) {
				rows = append(rows, r)
			}
		case KindAlert:
			for _, a := range alerts[h.Target] {
				r := Row{Host: h.Target, Kind: KindAlert, Text: a.Title, Severity: a.Severity, Status: a.BaselineStatus, FirstSeen: a.FirstSeen,
					Data: map[string]string{"check_id": a.CheckID, "technique": a.Technique, "severity": a.Severity}}
				for k, v := range a.Evidence {
					r.Data["evidence."+k] = v
				}
				if q.MinSeverity != "" && checks.Severity(a.Severity).Rank() < checks.Severity(q.MinSeverity).Rank() {
					continue
				}
				if q.matches(r, nil) && (since.IsZero() || r.FirstSeen.After(since)) {
					rows = append(rows, r)
				}
			}
		default:
			items, err := st.Baseline(ctx, h.ID, "", q.Kind)
			if err != nil {
				return nil, err
			}
			var times map[int64]time.Time
			var firstScan int64
			for _, it := range items {
				if it.Kind == baseline.KindFinding || (len(q.Status) > 0 && !has(q.Status, it.Status)) {
					continue
				}
				r := Row{Host: h.Target, Kind: it.Kind, Text: it.Label, Status: it.Status}
				_ = json.Unmarshal(it.Data, &r.Data)
				if !q.matches(r, nil) {
					continue
				}
				if times == nil {
					if times, err = st.ScanTimes(ctx, h.ID); err != nil {
						return nil, err
					}
					for id := range times {
						if firstScan == 0 || id < firstScan {
							firstScan = id
						}
					}
				}
				r.FirstSeen = times[it.FirstSeenScan]
				// What a host already had at its first scan was not
				// added recently, however recent that scan.
				if !since.IsZero() && (!r.FirstSeen.After(since) || it.FirstSeenScan == firstScan) {
					continue
				}
				delete(r.Data, "content")
				rows = append(rows, r)
			}
		}
		if (len(rows) > 0) != q.Without {
			res.Hosts = append(res.Hosts, h.Target)
		}
		if q.Without {
			continue
		}
		res.Total += len(rows)
		for _, r := range rows {
			if len(res.Rows) < MaxRows {
				res.Rows = append(res.Rows, r)
			}
		}
	}
	sort.Strings(res.Hosts)
	return res, nil
}

// matches reports whether a row passes every condition.
func (q *Query) matches(r Row, groups []string) bool {
	for _, m := range q.Match {
		var vals []string
		switch {
		case m.Field == "text":
			vals = []string{r.Text}
		case m.Field == "host" && r.Kind != KindHost:
			vals = []string{r.Host}
		case m.Field == "evidence":
			for k, v := range r.Data {
				if strings.HasPrefix(k, "evidence.") {
					vals = append(vals, v)
				}
			}
		case m.Field == "exec_start":
			// All that a unit runs: what comes before and after its main
			// command counts, and so does a drop-in file's.
			vals = append(vals, r.Data["exec_start"], r.Data["commands"])
			for _, c := range strings.Split(r.Data["commands"], "; ") {
				if _, v, ok := strings.Cut(c, "="); ok {
					vals = append(vals, v)
				}
			}
		case m.Field == "group" && r.Kind == KindHost:
			vals = groups
		default:
			vals = []string{r.Data[m.Field]}
		}
		ok := false
		for _, v := range vals {
			if test(m.Op, v, m.Value) {
				ok = true
				break
			}
		}
		if ok == m.Not {
			return false
		}
	}
	return true
}

func test(op, have, want string) bool {
	h, w := strings.ToLower(have), strings.ToLower(want)
	switch op {
	case "contains":
		return strings.Contains(h, w)
	case "equals":
		return h == w
	case "prefix":
		return strings.HasPrefix(h, w)
	case "suffix":
		return strings.HasSuffix(h, w)
	case "lt", "gt":
		a, err1 := strconv.ParseFloat(strings.TrimSpace(have), 64)
		b, err2 := strconv.ParseFloat(want, 64)
		if err1 != nil || err2 != nil {
			return false
		}
		if op == "lt" {
			return a < b
		}
		return a > b
	}
	return false
}

// Describe says in plain words what a query searches, so a person can check
// how a question was understood.
func (q Query) Describe() string {
	var b strings.Builder
	if q.Without {
		b.WriteString("Hosts without ")
	} else {
		b.WriteString(strings.ToUpper(KindNames[q.Kind][:1]) + KindNames[q.Kind][1:])
	}
	if q.Without {
		b.WriteString(KindNames[q.Kind])
	}
	var conds []string
	for _, m := range q.Match {
		op := map[string]string{"contains": "contains", "equals": "is", "prefix": "starts with", "suffix": "ends with", "lt": "is below", "gt": "is above"}[m.Op]
		if m.Not {
			op = "not " + op
			if m.Op == "equals" {
				op = "is not"
			}
		}
		field := m.Field
		if field == "text" {
			field = "description"
		}
		conds = append(conds, fmt.Sprintf("%s %s %q", field, op, m.Value))
	}
	if len(q.Status) > 0 {
		conds = append(conds, "review status "+strings.Join(q.Status, " or "))
	}
	if q.MinSeverity != "" {
		conds = append(conds, "severity "+q.MinSeverity+" or worse")
	}
	if q.SinceDays > 0 {
		conds = append(conds, fmt.Sprintf("new in the last %d days", q.SinceDays))
	}
	if len(conds) > 0 {
		b.WriteString(" where " + strings.Join(conds, ", "))
	}
	switch {
	case q.Group != "":
		fmt.Fprintf(&b, ", in group %q", q.Group)
	case len(q.Hosts) > 0:
		fmt.Fprintf(&b, ", on %s", strings.Join(q.Hosts, ", "))
	default:
		b.WriteString(", on every scanned host")
	}
	return b.String()
}
