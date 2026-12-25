// Package export packs one incident, or one host's case, into a zip that can be handed to another
// team or attached to a ticket. Everything in it that came from a host is
// attacker-controllable: entry names are built from safe characters only,
// tables are written so a spreadsheet will not run them, and the total size
// is capped. Secrets are masked unless a full export was asked for.
package export

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/incident"
	"github.com/BenedettoLabs/driftkey/internal/report"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
	"github.com/BenedettoLabs/driftkey/internal/sweep"
)

// DefaultMaxBytes caps what the files of an export hold, before compression.
// README.txt and SHA256SUMS are always written.
const DefaultMaxBytes = 64 << 20

// Limits.
const (
	maxChecks        = 500
	maxHostScans     = 10
	maxIndicatorRows = 20000
	maxCutsListed    = 30
)

// Options say how to write an export.
type Options struct {
	Version string
	// Full leaves passwords, tokens and keys as they are.
	Full bool
	// Now is the export time; zero means the current time.
	Now time.Time
	// MaxBytes is DefaultMaxBytes when zero.
	MaxBytes int
}

// Case names an incident to export: an open one, or a closed one by its
// record number.
type Case struct {
	Open   *incident.Incident
	Closed *store.Case
	// Host is set when Open is one host's case, not an incident.
	Host string
}

// FindHost returns the case of one host's current alerts and unreviewed
// changes.
func FindHost(ctx context.Context, st *store.Store, target string) (Case, error) {
	inc, err := scan.HostCase(ctx, st, target)
	if err != nil {
		return Case{}, err
	}
	return Case{Open: &inc, Host: inc.Hosts[0]}, nil
}

// Find returns the open incident, or else the newest closed one, whose ID
// starts with prefix.
func Find(ctx context.Context, st *store.Store, prefix string) (Case, error) {
	inc, err := scan.FindIncident(ctx, st, prefix)
	if err == nil {
		return Case{Open: &inc}, nil
	}
	if !errors.Is(err, scan.ErrNoIncident) {
		return Case{}, err
	}
	cases, lerr := st.ClosedCases(ctx)
	if lerr != nil {
		return Case{}, lerr
	}
	prefix = strings.ToLower(strings.TrimSpace(prefix))
	var found *store.Case
	for i := range cases {
		c := &cases[i]
		if prefix == "" || !strings.HasPrefix(c.IncidentID, prefix) {
			continue
		}
		if found == nil {
			found = c // newest first
		} else if found.IncidentID != c.IncidentID {
			return Case{}, fmt.Errorf("several closed incidents have an ID starting with %q; give more of it", prefix)
		}
	}
	if found == nil {
		return Case{}, err
	}
	return Case{Closed: found}, nil
}

// FindClosed returns the closed incident with a record number.
func FindClosed(ctx context.Context, st *store.Store, n int64) (Case, error) {
	cases, err := st.ClosedCases(ctx)
	if err != nil {
		return Case{}, err
	}
	for i := range cases {
		if cases[i].ID == n {
			return Case{Closed: &cases[i]}, nil
		}
	}
	return Case{}, scan.ErrNoIncident
}

// Filename is the suggested name of the zip.
func (c Case) Filename(full bool) string {
	id := ""
	switch {
	case c.Open != nil:
		id = c.Open.ID
	case c.Closed != nil:
		id = c.Closed.IncidentID
	}
	id = safeName(id, 12)
	if c.Host != "" {
		id = "host-" + safeName(c.Host, 60)
	}
	if full {
		id += "-full"
	}
	return "case-" + id + ".zip"
}

// Result says what was written.
type Result struct {
	// Cut lists what the size limit left out or shortened.
	Cut []string
	// Closed means only what a closed record keeps was there to write.
	Closed bool
}

// Write writes the case as a zip to w.
func Write(ctx context.Context, st *store.Store, w io.Writer, c Case, o Options) (*Result, error) {
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	o.Now = o.Now.UTC().Truncate(time.Second)
	if o.MaxBytes <= 0 {
		o.MaxBytes = DefaultMaxBytes
	}
	p := &pack{ctx: ctx, st: st, zw: zip.NewWriter(w), o: o}
	var err error
	p.host = c.Host
	switch {
	case c.Open != nil:
		err = p.open(*c.Open)
	case c.Closed != nil:
		p.closed = true
		err = p.closedCase(*c.Closed)
	default:
		err = errors.New("no case to export")
	}
	if err != nil {
		return nil, err
	}
	if err := p.finish(); err != nil {
		return nil, err
	}
	return &Result{Cut: p.cuts, Closed: p.closed}, nil
}

type pack struct {
	ctx    context.Context
	st     *store.Store
	zw     *zip.Writer
	o      Options
	used   int
	sums   []string // lines of SHA256SUMS
	files  []string // entry names written
	cuts   []string
	notes  []string // gaps in what there was to export
	closed bool
	id     string
	host   string // set for one host's case
}

func (p *pack) left() int { return p.o.MaxBytes - p.used }

func (p *pack) cut(format string, a ...any) { p.cuts = append(p.cuts, fmt.Sprintf(format, a...)) }

// write adds an entry and its checksum.
func (p *pack) write(name string, data []byte) error {
	h := &zip.FileHeader{Name: name, Method: zip.Deflate, Modified: p.o.Now}
	h.SetMode(0o600)
	f, err := p.zw.CreateHeader(h)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	p.sums = append(p.sums, hex.EncodeToString(sum[:])+"  "+name+"\n")
	p.files = append(p.files, name)
	return nil
}

// add writes an entry if it fits under the size limit.
func (p *pack) add(name string, data []byte) error {
	if len(data) > p.left() {
		p.cut("%s was left out (%d bytes)", name, len(data))
		return nil
	}
	p.used += len(data)
	return p.write(name, data)
}

// text masks a string unless the export is full.
func (p *pack) text(s string) string {
	if p.o.Full {
		return s
	}
	return ai.Redact(s)
}

// json encodes v, masking every string in it unless the export is full.
func (p *pack) json(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var g any
	if err := d.Decode(&g); err != nil {
		return nil, err
	}
	if !p.o.Full {
		g = mask(g)
	}
	out, err := json.MarshalIndent(g, "", " ")
	return append(out, '\n'), err
}

// mask redacts every string. A list of strings, such as a file's lines, is
// masked as one text, so that a private key spread over lines is found.
func mask(v any) any {
	switch x := v.(type) {
	case string:
		return ai.Redact(x)
	case []any:
		lines := make([]string, 0, len(x))
		for _, e := range x {
			s, ok := e.(string)
			if !ok {
				break
			}
			lines = append(lines, s)
		}
		if len(lines) == len(x) && len(x) > 0 {
			all := strings.Join(lines, "\n")
			if r := ai.Redact(all); r != all {
				return strings.Split(r, "\n")
			}
			return x
		}
		for i := range x {
			x[i] = mask(x[i])
		}
	case map[string]any:
		// The arguments repeat a command line in pieces, where a secret may
		// not be recognized any more.
		if line, ok := x["cmdline"].(string); ok && x["args"] != nil && ai.Redact(line) != line {
			delete(x, "args")
		}
		for k := range x {
			x[k] = mask(x[k])
		}
	}
	return v
}

// caseFile is incident.json.
type caseFile struct {
	Status   string `json:"status"`
	Note     string `json:"note"`
	Exported string `json:"exported_at"`
	Version  string `json:"driftkey_version"`
	Secrets  string `json:"secrets"`
	incident.Incident
	EventsLeftOut int          `json:"events_left_out,omitempty"`
	Verdict       *verdict     `json:"verdict,omitempty"`
	Story         *agent.Story `json:"story,omitempty"`
	StoryBy       string       `json:"story_written_by,omitempty"`
}

type verdict struct {
	Verdict string `json:"verdict"`
	Summary string `json:"summary"`
	By      string `json:"by"`
}

func (p *pack) secrets() string {
	if p.o.Full {
		return "full"
	}
	return "masked"
}

func (p *pack) open(inc incident.Incident) error {
	p.id = inc.ID
	members := slices.Clone(inc.Members())

	scope, status := scan.IncidentScope(inc.ID), store.CaseOpen
	if p.host != "" {
		scope, status = scan.HostScope(p.host), "host"
	}
	in, err := scan.CaseInput(p.ctx, p.st, inc, p.o.Version, !p.o.Full, p.o.Now, p.host != "")
	if err != nil {
		return err
	}
	if err := p.report(report.IncidentMarkdown(in)); err != nil {
		return err
	}
	page, err := p.html(in)
	if err != nil {
		return err
	}
	if err := p.add("report.html", page); err != nil {
		return err
	}

	notes, err := p.st.CaseNotes(p.ctx)
	if err != nil {
		return err
	}
	story, err := scan.LoadStory(p.ctx, p.st, inc.ID)
	if err != nil {
		p.notes = append(p.notes, "The saved AI story could not be read.")
		story = nil
	}
	rounds, err := p.rounds(scope)
	if err != nil {
		return err
	}
	cf := caseFile{Status: status, Note: notes[inc.ID], Exported: p.o.Now.Format(time.RFC3339),
		Version: p.o.Version, Secrets: p.secrets(), Incident: inc, Story: story}
	cf.Omitted = 0
	if story != nil {
		cf.StoryBy = story.Model
	}
	for _, r := range rounds {
		if a := r.Analysis; a != nil {
			cf.Verdict = &verdict{Verdict: a.Verdict, Summary: a.Summary, By: a.Model}
		}
	}
	for keep := len(members); ; keep /= 2 {
		cf.Events, cf.EventsLeftOut = members[:keep], len(members)-keep
		b, err := p.json(cf)
		if err != nil {
			return err
		}
		if len(b) <= p.left() || keep == 0 {
			if keep < len(members) {
				p.cut("incident.json holds %d of %d events", keep, len(members))
			}
			if err := p.add("incident.json", b); err != nil {
				return err
			}
			break
		}
	}

	if err := p.indicators(inc); err != nil {
		return err
	}
	layer, err := p.json(navigatorLayer(inc))
	if err != nil {
		return err
	}
	if err := p.add("attack-navigator-layer.json", layer); err != nil {
		return err
	}
	if err := p.checks(rounds); err != nil {
		return err
	}
	return p.hosts(inc)
}

func (p *pack) report(md string) error {
	const note = "\n\n[Cut here: the export reached its size limit.]\n"
	if len(md) > p.left() {
		md = strings.ToValidUTF8(md[:max(0, p.left()-len(note))], "") + note
		p.cut("report.md was cut short")
	}
	return p.add("report.md", []byte(md))
}

// rounds are the follow-up rounds of every investigation of the case.
func (p *pack) rounds(scope string) ([]scan.Round, error) {
	saved, err := p.st.Investigations(p.ctx, scope)
	if err != nil {
		return nil, err
	}
	var out []scan.Round
	for _, data := range saved {
		var inv scan.Investigation
		if json.Unmarshal(data, &inv) != nil {
			p.notes = append(p.notes, "One saved set of follow-up checks could not be read.")
			continue
		}
		out = append(out, inv.Rounds...)
	}
	return out, nil
}

// checks writes one text file for each follow-up check that ran.
func (p *pack) checks(rounds []scan.Round) error {
	n := 0
	for _, r := range rounds {
		for _, x := range r.Results {
			n++
			if n > maxChecks {
				continue
			}
			var b strings.Builder
			fmt.Fprintf(&b, "Check: %s (%s)\nHost: %s\nCommand: %s\n", line(x.Title), line(x.Check), line(x.Host), line(x.Command))
			by := r.ApprovedBy
			if by == "" {
				by = "not recorded"
			}
			fmt.Fprintf(&b, "Approved by: %s\nRan at: %s\nExit code: %d\n", line(by), x.RanAt.UTC().Format(time.RFC3339), x.ExitCode)
			if x.Error != "" {
				fmt.Fprintf(&b, "Error: %s\n", line(x.Error))
			}
			if x.Truncated {
				b.WriteString("Driftkey kept only the first part of this output.\n")
			}
			b.WriteString("----- output, as the host sent it -----\n")
			b.WriteString(printable(x.Output))
			name := fmt.Sprintf("checks/%03d-%s-%s.txt", n, safeName(x.Check, 40), safeName(x.Host, 60))
			if err := p.add(name, []byte(p.text(b.String()))); err != nil {
				return err
			}
		}
	}
	if n > maxChecks {
		p.cut("%d follow-up checks past the first %d were left out", n-maxChecks, maxChecks)
	}
	return nil
}

type hostFile struct {
	Host     string     `json:"host"`
	Hostname string     `json:"hostname,omitempty"`
	Scans    []hostScan `json:"scans"`
}

type hostScan struct {
	ScanID    int64           `json:"scan_id"`
	StartedAt string          `json:"started_at"`
	Why       string          `json:"why_included"`
	Partial   bool            `json:"partial"`
	Details   string          `json:"details"`
	Facts     json.RawMessage `json:"facts,omitempty"`
}

// hosts writes, for each involved host, the stored facts of the latest scan
// and of the scans that first saw an event of the incident.
func (p *pack) hosts(inc incident.Incident) error {
	seen := map[string]map[int64]bool{}
	for _, e := range inc.Members() {
		if seen[e.Target] == nil {
			seen[e.Target] = map[int64]bool{}
		}
		seen[e.Target][e.Seen.UnixMilli()] = true
	}
	for n, target := range inc.Hosts {
		if err := p.ctx.Err(); err != nil {
			return err
		}
		name := fmt.Sprintf("hosts/%d-%s.json", n+1, safeName(target, 60))
		h, err := p.st.HostByTarget(p.ctx, target)
		if errors.Is(err, store.ErrNotFound) {
			p.notes = append(p.notes, name+": the host is no longer in Driftkey, so it has no facts.")
			continue
		}
		if err != nil {
			return err
		}
		scans, err := p.st.ScanIndexes(p.ctx, h.ID)
		if err != nil {
			return err
		}
		hf := hostFile{Host: h.Target, Hostname: h.Hostname, Scans: []hostScan{}}
		var picked []store.ScanIndex
		var whys []string
		skipped := 0
		for i, sc := range scans {
			var why []string
			if i == 0 {
				why = append(why, "latest scan")
			}
			if seen[target][sc.StartedAt.UnixMilli()] {
				why = append(why, "first saw an event of this case")
			}
			if len(why) == 0 {
				continue
			}
			if len(picked) == maxHostScans {
				skipped++
				continue
			}
			picked, whys = append(picked, sc), append(whys, strings.Join(why, "; "))
		}
		if skipped > 0 {
			p.cut("%s: %d older scans were left out", name, skipped)
		}
		room, removed := p.left(), 0
		for i, sc := range picked {
			x := hostScan{ScanID: sc.ID, StartedAt: sc.StartedAt.UTC().Format(time.RFC3339), Why: whys[i], Partial: sc.Partial, Details: "included"}
			raw, err := p.st.ScanFacts(p.ctx, sc.ID)
			switch {
			case errors.Is(err, store.ErrBadFacts):
				x.Details = "stored details could not be read"
				p.notes = append(p.notes, fmt.Sprintf("%s: the details of scan %d could not be read.", name, sc.ID))
			case err != nil:
				return err
			case raw == nil:
				x.Details = "removed by the retention setting"
				removed++
			default:
				b, err := p.json(json.RawMessage(raw))
				if err != nil {
					x.Details = "stored details could not be read"
					p.notes = append(p.notes, fmt.Sprintf("%s: the details of scan %d could not be read.", name, sc.ID))
					break
				}
				var small bytes.Buffer
				if err := json.Compact(&small, b); err != nil {
					return err
				}
				if small.Len()+4096 > room {
					x.Details = "left out: the export reached its size limit"
					p.cut("%s: the facts of scan %d were left out", name, sc.ID)
				} else {
					x.Facts = small.Bytes()
					room -= small.Len()
				}
			}
			hf.Scans = append(hf.Scans, x)
		}
		if removed > 0 {
			p.notes = append(p.notes, fmt.Sprintf("%s: the retention setting had removed the details of %d of its %d scans.", name, removed, len(picked)))
		}
		if len(picked) == 0 {
			p.notes = append(p.notes, name+": no successful scan is stored.")
		}
		// Facts are already masked; the rest is Driftkey's own text and names.
		hf.Host, hf.Hostname = p.text(hf.Host), p.text(hf.Hostname)
		b, err := json.Marshal(hf)
		if err != nil {
			return err
		}
		if err := p.add(name, append(b, '\n')); err != nil {
			return err
		}
	}
	return nil
}

func (p *pack) indicators(inc incident.Incident) error {
	latest, err := p.latest(inc)
	if err != nil {
		return err
	}
	rows, masked := Indicators(inc, latest, !p.o.Full)
	if masked > 0 {
		p.notes = append(p.notes, fmt.Sprintf("indicators.csv leaves out %d values that hold a secret; a full export has them.", masked))
	}
	distinct := map[string]bool{}
	for _, r := range rows {
		distinct[r.Type+"\x00"+r.Value] = true
	}
	if len(distinct) > sweep.MaxTableIndicators {
		p.notes = append(p.notes, fmt.Sprintf("indicators.csv has %d different values; driftkey sweep takes at most %d at a time, so split the file.", len(distinct), sweep.MaxTableIndicators))
	}
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	row := func(cells ...string) error {
		if err := sweep.WriteRow(w, cells...); err != nil {
			return err
		}
		w.Flush()
		return w.Error()
	}
	if err := row("indicator", "type", "result", "host", "where", "first_seen", "last_seen"); err != nil {
		return err
	}
	for i, r := range rows {
		n := b.Len()
		if err := row(r.Value, r.Type, SeenLabel, p.text(r.Host), p.text(r.Where), when(r.FirstSeen), when(r.LastSeen)); err != nil {
			return err
		}
		if b.Len() > p.left() || i == maxIndicatorRows {
			b.Truncate(n)
			p.cut("indicators.csv holds %d of %d rows", i, len(rows))
			break
		}
	}
	return p.add("indicators.csv", b.Bytes())
}

// latest is when each host of the case was last scanned.
func (p *pack) latest(inc incident.Incident) (map[string]time.Time, error) {
	latest := map[string]time.Time{}
	for _, t := range inc.Hosts {
		h, err := p.st.HostByTarget(p.ctx, t)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		scans, err := p.st.ScanIndexes(p.ctx, h.ID)
		if err != nil {
			return nil, err
		}
		if len(scans) > 0 {
			latest[t] = scans[0].StartedAt
		}
	}
	return latest, nil
}

// closedCase writes what a closed record keeps: the report saved when the
// incident was closed, and its summary.
func (p *pack) closedCase(c store.Case) error {
	p.id = c.IncidentID
	var rec scan.ClosedRecord
	if err := json.Unmarshal(c.Data, &rec); err != nil {
		return errors.New("the closed record could not be read")
	}
	if err := p.report(p.text(rec.Report)); err != nil {
		return err
	}
	page, err := p.closedHTML(c, rec)
	if err != nil {
		return err
	}
	if err := p.add("report.html", page); err != nil {
		return err
	}
	b, err := p.json(map[string]any{
		"id": c.IncidentID, "status": c.Status, "note": c.Note, "title": rec.Title, "severity": rec.Severity,
		"hosts": rec.Hosts, "event_count": rec.Events, "closed_at": c.At.UTC().Format(time.RFC3339), "closed_by": c.By,
		"exported_at": p.o.Now.Format(time.RFC3339), "driftkey_version": p.o.Version, "secrets": p.secrets(),
	})
	if err != nil {
		return err
	}
	return p.add("incident.json", b)
}

func (p *pack) finish() error {
	if err := p.write("README.txt", []byte(p.readme())); err != nil {
		return err
	}
	f, err := p.zw.CreateHeader(func() *zip.FileHeader {
		h := &zip.FileHeader{Name: "SHA256SUMS", Method: zip.Deflate, Modified: p.o.Now}
		h.SetMode(0o600)
		return h
	}())
	if err != nil {
		return err
	}
	if _, err := io.WriteString(f, strings.Join(p.sums, "")); err != nil {
		return err
	}
	return p.zw.Close()
}

var about = []struct{ prefix, text string }{
	{"report.md", "report.md: the draft incident report, for a person to check and complete."},
	{"report.html", "report.html: the same case as one page to open in a browser, print or send."},
	{"incident.json", "incident.json: the incident as data."},
	{"indicators.csv", "indicators.csv: addresses, hashes, paths, key fingerprints, accounts and names seen in\n  this case. Being listed does not mean a value is malicious. last_seen is empty when the\n  latest scan of the host no longer saw it. Values are not defanged. `driftkey sweep\n  --file indicators.csv` searches all stored scans for them (at most 1000 different values)."},
	{"attack-navigator-layer.json", "attack-navigator-layer.json: the ATT&CK techniques found, as an ATT&CK Navigator layer."},
	{"checks/", "checks/: each follow-up check a person approved, with its command and stored output."},
	{"hosts/", "hosts/: the stored facts of each involved host, from its latest scan and from the scans\n  that first saw an event of this case. These hold everything the scan collected, not only\n  what belongs to the case."},
}

func (p *pack) readme() string {
	var b strings.Builder
	what := "Incident: " + safeName(p.id, 64)
	if p.host != "" {
		what = "Host: " + line(p.text(p.host)) + "\nThis is one host's current alerts and unreviewed changes. They were not linked into\nan incident, so some may be unrelated."
	}
	fmt.Fprintf(&b, "Driftkey case export\n\n%s\nExported: %s\nDriftkey version: %s\n",
		what, p.o.Now.Format(time.RFC3339), line(p.o.Version))
	if p.o.Full {
		b.WriteString("Secrets: FULL, NOT MASKED. Passwords, tokens and private keys found on the hosts are in\nthese files as they are. Share only with people who may see them.\n")
	} else {
		b.WriteString("Secrets: masked. Passwords, tokens and private keys that Driftkey recognizes are replaced.\nMasking works by pattern and can miss a secret: check before you share.\n")
	}
	b.WriteString("\nFiles\n")
	for _, a := range about {
		if slices.ContainsFunc(p.files, func(f string) bool { return strings.HasPrefix(f, a.prefix) }) {
			b.WriteString("- " + a.text + "\n")
		}
	}
	b.WriteString("- README.txt: this file.\n- SHA256SUMS: checksums of every other file. Check with: shasum -a 256 -c SHA256SUMS\n")
	if p.closed {
		b.WriteString("\nThis incident is closed\nA closed record keeps only the report written when it was closed and a short summary.\nNot in this export: the list of events, indicators.csv, the ATT&CK Navigator layer, the\nfull output of follow-up checks (report.md has the start of each) and the host facts.\n")
		if p.o.Full {
			b.WriteString("If masking was on when the incident was closed, report.md is still masked.\n")
		}
	}
	list := func(title string, items []string) {
		if len(items) == 0 {
			return
		}
		b.WriteString("\n" + title + "\n")
		for i, s := range items {
			if i == maxCutsListed {
				fmt.Fprintf(&b, "- and %d more\n", len(items)-i)
				break
			}
			b.WriteString("- " + line(p.text(s)) + "\n")
		}
	}
	list("Missing from this export", p.notes)
	list(fmt.Sprintf("CUT: the export reached a limit (%d bytes for all files)", p.o.MaxBytes), p.cuts)
	b.WriteString(`
Limits
- These are records Driftkey parsed during scans, not disk or memory images.
- Times are when a scan saw something, not when it happened.
- A compromised host can lie to the scan.
- The checksums only show whether the files changed after the export. They do not show who
  made them or that the hosts told the truth.
`)
	return b.String()
}

// safeName makes part of an entry name from host text: lower-case letters,
// digits, dots, dashes and underscores, so it cannot leave its folder.
// Callers put a number first, which keeps names apart.
func safeName(s string, n int) string {
	out := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			return r
		case r >= 'A' && r <= 'Z':
			return unicode.ToLower(r)
		}
		return '_'
	}, s)
	if len(out) > n {
		out = out[:n]
	}
	out = strings.Trim(out, ".")
	if out == "" {
		return "x"
	}
	return out
}

// printable drops control and direction characters, so reading a file in a
// terminal cannot run anything.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r != '\n' && r != '\t' && (unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r)) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, "�"))
}

// line is printable on one line.
func line(s string) string {
	return strings.Join(strings.Fields(printable(s)), " ")
}

func when(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
