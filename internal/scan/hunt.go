package scan

// Turning a threat report into a hunt: the indicators in its text, and the
// behaviour it describes as searches of what Driftkey recorded. The report is
// untrusted, and so is whatever a model made of it. Nothing runs on a host
// and no address in the report is contacted.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/fleet"
	"github.com/BenedettoLabs/driftkey/internal/store"
	"github.com/BenedettoLabs/driftkey/internal/sweep"
	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// What a hunt says about one behaviour.
const (
	HuntSeen    = "seen"
	HuntNotSeen = "not_seen"
	HuntCannot  = "cannot_check"
	// HuntUnclear is for a result that says little either way: most hosts are
	// alike in it, or it fits only what a person marked as normal.
	HuntUnclear = "inconclusive"
)

const (
	maxHuntRows  = 20
	maxHuntHosts = 100
	// huntDays is the shortest "added lately" a hunt accepts, so that a
	// report cannot narrow a search until it finds nothing.
	huntDays = 30
)

// HuntRequest is a report to look for. Names and Behaviours are what an
// assistant read in it; with a provider the built-in AI reads it instead.
type HuntRequest struct {
	Report     string
	Names      []string
	Behaviours []agent.Behaviour
	Redact     bool
	// By names the assistant that read the report.
	By string
}

// Hunt is the answer to "is any of this on my hosts?".
type Hunt struct {
	// ID is the activity record that holds the report and this result.
	ID int64     `json:"id,omitempty"`
	At time.Time `json:"at"`
	// Headline is the result in Driftkey's own words.
	Headline string `json:"headline"`
	// Text explains it, by the AI named in Model.
	Text  string `json:"text,omitempty"`
	Model string `json:"model,omitempty"`
	// AIError is set when the AI could not read the report or explain the
	// result. What Driftkey found by itself still counts.
	AIError  string   `json:"ai_error,omitempty"`
	Warnings []string `json:"warnings,omitempty"`

	Sweep    *sweep.Result `json:"sweep"`
	Coverage []string      `json:"coverage"`
	// Added are the names the AI pointed out, all of them in the report.
	Added []string `json:"names_from_ai,omitempty"`
	// More counts indicators past the limit, which were not searched.
	More       int             `json:"indicators_not_searched,omitempty"`
	Behaviours []HuntBehaviour `json:"behaviours,omitempty"`
	NotChecked []agent.Gap     `json:"not_checked,omitempty"`
}

// HuntBehaviour is one thing the report describes and what the records show.
type HuntBehaviour struct {
	What   string `json:"behaviour"`
	Why    string `json:"why,omitempty"`
	Status string `json:"status"`
	// Reason says why it cannot be checked, or how to read a match.
	Reason string `json:"reason,omitempty"`
	// Search is the query in plain words.
	Search    string       `json:"search,omitempty"`
	Query     *fleet.Query `json:"query,omitempty"`
	Total     int          `json:"total,omitempty"`
	HostCount int          `json:"host_count,omitempty"`
	Hosts     []string     `json:"hosts,omitempty"`
	Rows      []fleet.Row  `json:"rows,omitempty"`
	Searched  int          `json:"searched,omitempty"`
}

// RunHunt looks for a report. p may be nil. The error is for a report that
// cannot be used or a database that cannot be read, not for a model's failure.
func RunHunt(ctx context.Context, st *store.Store, p ai.Provider, req HuntRequest) (*Hunt, error) {
	now := time.Now()
	in, more, err := sweep.FromReport(req.Report)
	if err != nil {
		return nil, err
	}
	h := &Hunt{At: now.UTC(), More: more, Model: req.By}
	names, behaviours := req.Names, req.Behaviours
	if agent.Aimed(req.Report, nil) {
		h.warn("The report contains text that seems aimed at an AI. Read it yourself; the AI's part of this result may be steered.")
	}
	if p != nil {
		h.Model = p.Name()
		read, err := agent.ReadReport(ctx, p, req.Report, req.Redact)
		if err != nil {
			h.AIError = clipText(err.Error(), 400)
		} else {
			names, behaviours = read.Names, read.Behaviours
			if read.Partial {
				h.warn("The report is long, so the AI read only its first part. Every indicator in it was still looked for.")
			}
		}
	}
	if n := h.addNames(&in, req.Report, names); n > 0 {
		h.warn(fmt.Sprintf("%s left out: not in the report.", count(n, "name the AI suggested was", "names the AI suggested were")))
	}
	if h.Sweep, err = sweep.Run(ctx, st, in); err != nil {
		return nil, err
	}
	if len(in.Indicators) > 0 {
		h.Coverage = h.Sweep.Coverage()
	}
	if len(behaviours) > agent.MaxBehaviours {
		behaviours = behaviours[:agent.MaxBehaviours]
	}
	hosts, err := st.Hosts(ctx)
	if err != nil {
		return nil, err
	}
	windows := slices.ContainsFunc(hosts, func(x store.HostSummary) bool { return x.Kernel == transport.WindowsKernel })
	for _, b := range behaviours {
		x, err := huntFor(ctx, st, b, sweep.Refang(req.Report), windows, now)
		if err != nil {
			return nil, err
		}
		h.Behaviours = append(h.Behaviours, x)
	}
	for _, b := range h.Behaviours {
		if b.Search != "" {
			h.Coverage = append(h.Coverage, "Behaviour is looked for in what each host has as of its latest good scan, not in older scans.")
			break
		}
	}
	if h.NotChecked, err = FleetGaps(ctx, st, nil, now); err != nil {
		return nil, err
	}
	h.Headline = h.headline()
	// With nothing seen, the headline is the whole answer. Asked to say more,
	// a small model makes hosts up.
	if p != nil && h.AIError == "" && h.Seen() {
		text, warning, err := agent.ExplainHunt(ctx, p, h.facts(), h.described(true), h.described(false), req.Redact, len(h.NotChecked))
		if err != nil {
			h.AIError = clipText(err.Error(), 400)
		} else {
			h.Text = text
			h.warn(warning)
		}
	}
	return h, nil
}

func (h *Hunt) warn(s string) {
	if s != "" {
		h.Warnings = append(h.Warnings, s)
	}
}

func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// addNames adds the names a model gave that are in the report, word for word
// once defanging is undone, and counts the rest.
func (h *Hunt) addNames(in *sweep.Input, report string, names []string) int {
	have := map[string]bool{}
	for _, x := range in.Indicators {
		have[x.Type+"\x00"+x.Value] = true
	}
	text := sweep.Refang(report)
	dropped := 0
	for i, n := range names {
		if i == agent.MaxReportNames {
			dropped += len(names) - i
			break
		}
		x, ok := sweep.One(n)
		if !sweep.Occurs(text, n) {
			dropped++
			continue
		}
		if !ok || sweep.Ordinary(x) != "" {
			continue // in the report, but nothing to search for
		}
		key := x.Type + "\x00" + x.Value
		if have[key] {
			continue
		}
		if len(in.Indicators) >= sweep.MaxIndicators {
			h.More++
			continue
		}
		have[key] = true
		in.Indicators = append(in.Indicators, x)
		h.Added = append(h.Added, x.Value)
	}
	return dropped
}

// huntFor runs one behaviour's search, after undoing what could make it miss
// something quietly: a host, a group or a review state to look at, or a very
// short time. The error is only for a database that cannot be read.
func huntFor(ctx context.Context, st *store.Store, b agent.Behaviour, report string, windows bool, now time.Time) (HuntBehaviour, error) {
	out := HuntBehaviour{What: line(b.What, 300), Why: line(b.Why, 300), Status: HuntCannot, Reason: line(b.Cannot, 300)}
	if b.Query == nil {
		if out.Reason == "" {
			out.Reason = "no search over Driftkey's records was given for it"
		} else {
			out.Reason = "No search was given for it: " + out.Reason
		}
		return out, nil
	}
	q := *b.Query
	q.Hosts, q.Group, q.Status = nil, "", nil
	q.Match = append([]fleet.Match(nil), q.Match...)
	if why := widen(&q, windows); why != "" {
		out.Reason = why
		return out, nil
	}
	if q.SinceDays > 0 {
		q.SinceDays = max(q.SinceDays, huntDays)
	}
	narrows := q.SinceDays > 0
	for i := range q.Match {
		m := &q.Match[i]
		if q.Without {
			m.Not = false
		}
		exact := m.Op == "equals" || m.Op == "lt" || m.Op == "gt"
		narrows = narrows || !m.Not && (exact || len(strings.TrimSpace(m.Value)) > 1)
	}
	if narrows {
		q.MinSeverity = ""
	}
	if err := q.Validate(nil, nil); err != nil || !narrows && q.MinSeverity == "" {
		out.Reason = "the search suggested for it is not one Driftkey can run"
		return out, nil
	}
	res, err := fleet.Run(ctx, st, q, now)
	if err != nil {
		return out, err
	}
	out.Query, out.Search, out.Reason = &res.Query, line(res.Query.Describe(), 600), ""
	out.Total, out.HostCount, out.Searched = res.Total, len(res.Hosts), res.Searched
	out.Hosts = res.Hosts[:min(len(res.Hosts), maxHuntHosts)]
	out.Rows = res.Rows[:min(len(res.Rows), maxHuntRows)]
	for i := range out.Rows {
		out.Rows[i].Data = nil // the description says it, and data can be large
	}
	switch {
	case res.Searched == 0:
		out.Reason = "no host has been scanned"
	case len(res.Hosts) == 0 && !q.Without && elsewhere(q):
		out.Reason = whyFile
	case len(res.Hosts) == 0 && byWords(q):
		out.Status, out.Reason = HuntUnclear, "This looked for words in Driftkey's alerts. An alert about the same thing may use others."
	case len(res.Hosts) == 0:
		out.Status = HuntNotSeen
	case !q.Without && allNormal(res) && !fromReport(q, report):
		out.Status, out.Reason = HuntUnclear, "Everything it fits was there at the first scan or was marked as normal, so it may well be ordinary. Check that it is yours."
	default:
		out.Status = HuntSeen
		if q.Without && len(res.Hosts)*2 > res.Searched {
			out.Status = HuntUnclear
			out.Reason = fmt.Sprintf("%d of %s lack this, so it is more likely how your hosts are set up than the attack.", len(res.Hosts), count(res.Searched, "host", "hosts"))
			if res.Searched == 1 {
				out.Reason = "Your only scanned host lacks this, and there is no other host to compare it with."
			}
		} else if res.Searched > 2 && len(res.Hosts)*2 > res.Searched {
			out.Reason = "This fits most of your hosts, so it is more likely ordinary than an attack."
			// Something new on most hosts could still be the attack.
			if anyNormal(res) && !fromReport(q, report) {
				out.Status = HuntUnclear
			}
		}
	}
	return out, nil
}

// allNormal reports that everything found is marked as normal.
func allNormal(res *fleet.Result) bool {
	for _, r := range res.Rows {
		if r.Status != store.StatusAccepted {
			return false
		}
	}
	return len(res.Rows) > 0 && res.Total == len(res.Rows)
}

func anyNormal(res *fleet.Result) bool {
	return slices.ContainsFunc(res.Rows, func(r fleet.Row) bool { return r.Status == store.StatusAccepted })
}

// fromReport reports a search for something particular that the report names,
// rather than for a tool or folder every host has. An attacker who was there
// before the first scan is marked as normal too.
func fromReport(q fleet.Query, report string) bool {
	return slices.ContainsFunc(q.Match, func(m fleet.Match) bool {
		x, ok := sweep.One(m.Value)
		return ok && !m.Not && sweep.Ordinary(x) == "" && sweep.Occurs(report, m.Value)
	})
}

// line keeps one line of text without control characters.
func line(s string, n int) string {
	s, _ = cleanOutput([]byte(s))
	return clipText(strings.Join(strings.Fields(s), " "), n)
}

// Seen reports whether anything in the report was found.
func (h *Hunt) Seen() bool {
	for _, b := range h.Behaviours {
		if b.Status == HuntSeen {
			return true
		}
	}
	return h.Sweep.Matched()
}

func (h *Hunt) headline() string {
	hosts, seen := map[string]bool{}, 0
	for _, m := range h.Sweep.Indicators {
		if len(m.Hosts) > 0 {
			seen++
		}
		for _, t := range m.Hosts {
			hosts[t] = true
		}
	}
	n := map[string]int{}
	for _, b := range h.Behaviours {
		n[b.Status]++
	}
	var parts []string
	if all := len(h.Sweep.Indicators); all > 0 {
		s := fmt.Sprintf("%d of %s seen", seen, count(all, "indicator", "indicators"))
		if seen > 0 {
			s += " on " + count(len(hosts), "host", "hosts")
		}
		parts = append(parts, s)
	}
	if all := len(h.Behaviours); all > 0 {
		s := fmt.Sprintf("%d of %s fits something on your hosts", n[HuntSeen], count(all, "behaviour", "behaviours"))
		if n[HuntSeen] != 1 {
			s = strings.Replace(s, "fits", "fit", 1)
		}
		if n[HuntUnclear] > 0 {
			s += fmt.Sprintf(", %d inconclusive", n[HuntUnclear])
		}
		if n[HuntCannot] > 0 {
			s += fmt.Sprintf(", %d not checked", n[HuntCannot])
		}
		parts = append(parts, s)
	}
	switch {
	case len(parts) == 0:
		return "Driftkey found nothing in this report that it can look for. That says nothing about your hosts."
	case seen == 0 && n[HuntSeen] == 0:
		return strings.Join(parts, "; ") + ". Not seen in stored scans does not mean a host is clean."
	}
	return strings.Join(parts, "; ") + ". A match is a reason to look closer, not proof of the attack."
}

// described lists the behaviours that were seen, or the others.
func (h *Hunt) described(seen bool) []string {
	var out []string
	for _, b := range h.Behaviours {
		if (b.Status == HuntSeen) == seen {
			out = append(out, b.What)
		}
	}
	return out
}

// Misstates reports a text that tells something from the report as if it had
// happened here, though the hunt did not see it.
func (h *Hunt) Misstates(text string) bool {
	return agent.StatesUnseen(text, h.described(true), h.described(false))
}

var factNames = map[string]string{HuntSeen: "seen", HuntNotSeen: "not seen in stored scans", HuntUnclear: "inconclusive", HuntCannot: "not searched for"}

// facts is the hunt in short, for a model to explain: plain sentences sorted
// by result, which even a small model can retell without mixing them up.
func (h *Hunt) facts() map[string]any {
	out := map[string][]string{}
	add := func(result, s string) { out[result] = append(out[result], clipText(s, 400)) }
	on := func(hosts []string, n int) string {
		s := strings.Join(hosts[:min(len(hosts), 5)], ", ")
		if n > 5 {
			s += fmt.Sprintf(" and %d more", n-5)
		}
		return s
	}
	notSeen := 0
	for _, m := range h.Sweep.Indicators {
		switch {
		case len(m.Hosts) == 0:
			notSeen++
		case len(out[HuntSeen]) < 25:
			s := fmt.Sprintf("The %s %s on %s", m.Type, clipText(m.Value, 150), on(m.Hosts, len(m.Hosts)))
			if len(m.Sightings) > 0 {
				s += ", in: " + clipText(m.Sightings[0].Kind+" "+m.Sightings[0].Where, 150)
			}
			add(HuntSeen, s)
		}
	}
	if notSeen > 0 {
		add(HuntNotSeen, count(notSeen, "address, file or name", "addresses, files or names")+" from the report")
	}
	for _, b := range h.Behaviours {
		s := strings.TrimRight(b.What, ". ")
		switch b.Status {
		case HuntSeen:
			s += ": on " + on(b.Hosts, b.HostCount)
			if b.Query.Without {
				s += ", which lack what others have"
			} else if len(b.Rows) > 0 {
				s += ", for example " + clipText(b.Rows[0].Text, 150)
			}
		case HuntUnclear:
			if len(b.Hosts) > 0 {
				s += ": fits on " + on(b.Hosts, b.HostCount)
			}
			s += ": " + b.Reason
		}
		add(b.Status, s)
	}
	if n := len(h.Sweep.Unusable); n > 0 {
		add(HuntCannot, count(n, "indicator", "indicators")+" of a kind Driftkey does not record, such as domain names")
	}
	if h.More > 0 {
		add(HuntCannot, count(h.More, "indicator", "indicators")+" past the limit of one hunt")
	}
	facts := map[string]any{}
	for k, v := range out {
		facts[factNames[k]] = v
	}
	if len(h.NotChecked) > 0 {
		facts["not_checked"] = h.NotChecked
	}
	return facts
}

// HuntTool names a hunt in the activity log.
const HuntTool = "hunt_report"

// HuntRecord is a hunt as the activity log keeps it.
type HuntRecord struct {
	Report string `json:"report"`
	Hunt   *Hunt  `json:"hunt"`
}

// Record is h with its report, shortened until it can be saved.
func (h *Hunt) Record(report string) json.RawMessage {
	for _, most := range []int{sweep.MaxPerHost * 5, 10, 3, 1} {
		c := *h
		s := *h.Sweep
		s.Indicators = nil
		for _, m := range h.Sweep.Indicators {
			x := *m
			if len(x.Sightings) > most {
				x.Sightings, x.Capped = x.Sightings[:most], true
			}
			s.Indicators = append(s.Indicators, &x)
		}
		c.Sweep = &s
		if data := compact(HuntRecord{Report: report, Hunt: &c}); len(data) > 0 && len(data) <= 240<<10 {
			return data
		}
	}
	return compact(HuntRecord{Report: report})
}

// compact is JSON without the escapes that make text with many < and & six
// times as long.
func compact(v any) json.RawMessage {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if e.Encode(v) != nil {
		return nil
	}
	return bytes.TrimSpace(b.Bytes())
}

// RecordHunt saves a hunt made with the built-in AI, or without AI, to the
// activity log, and sets its ID. An assistant finds the report by that ID.
func RecordHunt(ctx context.Context, st *store.Store, h *Hunt, report string, l AskLog) error {
	ctx = context.WithoutCancel(ctx)
	base := store.Activity{Who: l.Who, Client: l.Client, Session: l.Session, Thread: HuntTopic(h.At), Question: HuntQuestion}
	a := base
	a.Tool, a.Summary, a.Result = HuntTool, h.Headline, h.Record(report)
	a.Input, _ = json.Marshal(HuntInput(0, HuntRequest{Report: report}))
	id, err := st.LogActivity(ctx, a)
	if err != nil {
		return err
	}
	h.ID = id
	a = base
	a.Tool, a.Summary = "save_answer", clipText(h.answer(), 300)
	a.Input, _ = json.Marshal(map[string]string{"question": HuntQuestion, "answer": h.answer()})
	_, err = st.LogActivity(ctx, a)
	return err
}

func (h *Hunt) answer() string { return strings.TrimSpace(h.Headline + " " + h.Text) }

// HuntQuestion is what a hunt answers.
const HuntQuestion = "Is any of this threat report on my hosts?"

// HuntTopic titles a hunt. It holds nothing from the report: titles end up in
// prompts the person copies.
func HuntTopic(at time.Time) string {
	return "Threat report " + at.UTC().Format("2006-01-02 15:04:05")
}

// ErrNoHunt means no saved hunt has the ID.
var ErrNoHunt = errors.New("no saved threat report has that ID")

// huntInput is what the activity log keeps of a hunt's input. Root is the
// first hunt for the same report, which later ones refer to.
type huntInput struct {
	Root    int64  `json:"report_id,omitempty"`
	Size    string `json:"report,omitempty"`
	Names   int    `json:"names,omitempty"`
	Queries int    `json:"behaviours,omitempty"`
}

// HuntInput describes a hunt for the activity log without its report, which
// is in the result. root is 0 for a report not seen before.
func HuntInput(root int64, req HuntRequest) any {
	return huntInput{Root: root, Size: count(len(req.Report), "character", "characters"), Names: len(req.Names), Queries: len(req.Behaviours)}
}

// LoadHunt reads a saved hunt and its report, and the ID of the first hunt
// for the same report.
func LoadHunt(ctx context.Context, st *store.Store, id int64) (*HuntRecord, int64, error) {
	a, err := st.ActivityByID(ctx, id)
	if err != nil {
		return nil, 0, err
	}
	var rec HuntRecord
	if a == nil || a.Tool != HuntTool || json.Unmarshal(a.Result, &rec) != nil || rec.Report == "" {
		return nil, 0, ErrNoHunt
	}
	if rec.Hunt != nil {
		rec.Hunt.ID = id
	}
	var in huntInput
	_ = json.Unmarshal(a.Input, &in)
	if in.Root == 0 {
		in.Root = id
	}
	return &rec, in.Root, nil
}

// HuntSummaryTool names an assistant's explanation of a hunt in the log.
const HuntSummaryTool = "save_hunt_summary"

// HuntSummary is an assistant's explanation of a hunt.
type HuntSummary struct {
	HuntID  int64  `json:"hunt_id"`
	Summary string `json:"summary"`
	By      string `json:"by"`
}

// LatestHunt returns the newest hunt for the report first hunted as root, or
// the newest of all when root is 0, with the newest explanation of it.
func LatestHunt(ctx context.Context, st *store.Store, root int64) (*Hunt, int64, error) {
	list, err := st.ActivityOf(ctx, []string{HuntTool, HuntSummaryTool}, "", 500)
	if err != nil {
		return nil, 0, err
	}
	summaries := map[int64]HuntSummary{}
	for _, a := range list {
		if a.Tool == HuntSummaryTool {
			var s HuntSummary
			if json.Unmarshal(a.Input, &s) == nil && summaries[s.HuntID].Summary == "" {
				summaries[s.HuntID] = s
			}
		}
		if a.Tool != HuntTool {
			continue
		}
		var in huntInput
		if json.Unmarshal(a.Input, &in) != nil || root != 0 && a.ID != root && in.Root != root {
			continue
		}
		rec, first, err := LoadHunt(ctx, st, a.ID)
		if errors.Is(err, ErrNoHunt) || err == nil && rec.Hunt == nil {
			continue
		}
		if err != nil {
			return nil, 0, err
		}
		if s := summaries[a.ID]; s.Summary != "" {
			rec.Hunt.Text, rec.Hunt.Model, rec.Hunt.AIError = s.Summary, s.By, ""
		}
		return rec.Hunt, first, nil
	}
	return nil, 0, ErrNoHunt
}
