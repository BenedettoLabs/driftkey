package sweep

import (
	"encoding/csv"
	"fmt"
	"io"
	"strings"
	"time"
)

// Coverage says what was searched and what may be missing, one line each.
func (r *Result) Coverage() []string {
	plural := func(n int, word string) string {
		if n == 1 {
			return "1 " + word
		}
		return fmt.Sprintf("%d %ss", n, word)
	}
	list := func(hosts []string) string {
		if len(hosts) > 10 {
			return strings.Join(hosts[:10], ", ") + fmt.Sprintf(" and %d more", len(hosts)-10)
		}
		return strings.Join(hosts, ", ")
	}
	line := fmt.Sprintf("Searched %s and %s.", plural(len(r.Hosts), "host"), plural(r.Scans, "stored scan"))
	if !r.OldestScan.IsZero() {
		line += " The oldest scan available is from " + when(r.OldestScan) + "."
	}
	out := []string{line}
	if len(r.Partial) > 0 {
		out = append(out, "Latest scan was partial, so something may be missing: "+list(r.Partial))
	}
	if len(r.NoDetails) > 0 {
		out = append(out, "Details of the latest scan are not stored: "+list(r.NoDetails))
	}
	if len(r.NoScan) > 0 {
		out = append(out, "Not searched, no successful scan: "+list(r.NoScan))
	}
	if r.Pruned > 0 {
		out = append(out, plural(r.Pruned, "older scan")+" had details removed by the retention setting and could not be searched.")
	}
	if r.Unreadable > 0 {
		out = append(out, plural(r.Unreadable, "stored scan")+" could not be read.")
	}
	return out
}

func when(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

// CSV writes the result as a table: a row for every place seen, and one for
// every entry that was not seen or not searched.
func (r *Result) CSV() string {
	var b strings.Builder
	w := csv.NewWriter(&b)
	row := func(cells ...string) { _ = WriteRow(w, cells...) } // a Builder does not fail
	row("indicator", "type", "result", "host", "kind", "where", "first_seen", "last_seen", "in_latest_scan")
	for _, m := range r.Indicators {
		if len(m.Sightings) == 0 {
			row(m.Value, m.Type, m.Summary, "", "", "", "", "", "")
		}
		for _, s := range m.Sightings {
			latest := "no"
			if s.InLatest {
				latest = "yes"
			}
			row(m.Value, m.Type, "seen", s.Host, s.Kind, s.Where, when(s.FirstSeen), when(s.LastSeen), latest)
		}
		if m.Capped {
			row(m.Value, m.Type, "more places matched than are listed", "", "", "", "", "", "")
		}
	}
	for _, u := range r.Unusable {
		row(u.Input, "", "not searched: "+u.Reason, "", "", "", "", "", "")
	}
	w.Flush()
	return b.String()
}

// WriteRow writes one CSV row that a spreadsheet will not run.
func WriteRow(w *csv.Writer, cells ...string) error {
	safe := make([]string, len(cells))
	for i, c := range cells {
		safe[i] = safeCell(c)
	}
	return w.Write(safe)
}

// csvValues returns the first column of a table Driftkey wrote (a sweep
// result or a case export's indicators.csv), and false for other text. The
// other columns hold hosts, places and times, which are not indicators.
func csvValues(text string) ([]string, bool) {
	text = strings.TrimLeft(strings.TrimPrefix(strings.TrimLeft(text, " \t\r\n"), "\ufeff"), " \t\r\n")
	if !strings.HasPrefix(text, "indicator,type,result,") {
		return nil, false
	}
	r := csv.NewReader(strings.NewReader(text))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	var out []string
	for first := true; ; first = false {
		row, err := r.Read()
		if err == io.EOF {
			return out, true
		}
		if err != nil {
			return nil, false
		}
		if first || len(row) == 0 {
			continue
		}
		v := row[0]
		if len(v) > 1 && v[0] == '\'' && strings.ContainsRune("=+-@\t\r\n", rune(v[1])) {
			v = v[1:]
		}
		out = append(out, strings.TrimSpace(v))
	}
}

// safeCell keeps a spreadsheet from running a value as a formula.
func safeCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r\n", rune(s[0])) {
		return "'" + s
	}
	return s
}
