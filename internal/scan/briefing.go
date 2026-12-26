package scan

// The briefing: what is new on the whole fleet since the person last looked,
// most urgent first. All of it is worked out here; an AI may only put it in
// a few sentences.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/incident"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

const (
	settingBriefingRead = "briefing_read"    // JSON BriefingMark
	settingBriefingText = "briefing_summary" // JSON savedBriefing

	// firstBriefing is how far back a briefing looks before one was read.
	firstBriefing    = 24 * time.Hour
	maxBriefingItems = 25
	maxBriefingHosts = 20
)

// Kinds of briefing items.
const (
	BriefIncident = "incident"
	BriefAlert    = "alert"
	BriefFailing  = "failing"
	BriefGap      = "gap"
	BriefLesser   = "lesser_alerts"
	BriefReview   = "review"
)

// BriefingMark is where the person stopped reading. Scan is the newest scan
// that briefing knew of: a scan that began before At may end after it.
type BriefingMark struct {
	At   time.Time `json:"at"`
	Scan int64     `json:"scan"`
}

// Briefing is what needs attention, most urgent first.
type Briefing struct {
	Mark BriefingMark `json:"mark"`
	// Since is the time it starts from. FromMark says that this is the last
	// briefing marked as read, and not a number of hours.
	Since    time.Time `json:"since"`
	FromMark bool      `json:"since_last_briefing"`
	// Key changes when the content does; a summary belongs to one key.
	Key      string         `json:"key"`
	Headline string         `json:"headline"`
	Items    []BriefingItem `json:"items"`
	// More counts items past the limit, all less urgent than those shown.
	More   int            `json:"more_items,omitempty"`
	Counts BriefingCounts `json:"counts"`
	// Text sums it up, by the AI named in Model.
	Text       string      `json:"text,omitempty"`
	Model      string      `json:"model,omitempty"`
	Warning    string      `json:"warning,omitempty"`
	NotChecked []agent.Gap `json:"not_checked,omitempty"`

	hosts []string
}

// BriefingCounts are how things stand now, new or not.
type BriefingCounts struct {
	Hosts     int `json:"hosts"`
	Scanned   int `json:"hosts_scanned_since"`
	Incidents int `json:"open_incidents"`
	Alerts    int `json:"open_alerts"`
	Failing   int `json:"hosts_failing"`
	Review    int `json:"items_waiting_for_review"`
}

// SinceText says from when the briefing starts, for text output.
func (b *Briefing) SinceText() string {
	s := b.Since.UTC().Format("2006-01-02 15:04") + " UTC"
	if b.FromMark {
		s += ", your last briefing"
	}
	return s
}

// BriefingItem is one thing to look at.
type BriefingItem struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Severity string `json:"severity,omitempty"`
	Title    string `json:"title"`
	// What says what is new about it.
	What      string    `json:"what"`
	Hosts     []string  `json:"hosts"`
	MoreHosts int       `json:"more_hosts,omitempty"`
	Incident  string    `json:"incident,omitempty"`
	Seen      time.Time `json:"seen,omitzero"`
}

// urgency orders items: the lower, the sooner to look.
func (x BriefingItem) urgency() int {
	rank := 4 - incident.Rank(x.Severity) // critical 0, high 1, medium 2, ...
	switch x.Kind {
	case BriefIncident:
		if rank > 1 {
			return 20 + rank
		}
		return rank * 2
	case BriefAlert:
		return rank*2 + 1
	case BriefFailing:
		return 10
	case BriefGap:
		return 30
	case BriefLesser:
		return 40
	}
	return 50
}

// LoadBriefingMark returns where the person stopped reading; it is zero
// before the first time.
func LoadBriefingMark(ctx context.Context, st *store.Store) (BriefingMark, error) {
	var m BriefingMark
	v, err := st.Setting(ctx, settingBriefingRead)
	if err != nil || v == "" {
		return m, err
	}
	if json.Unmarshal([]byte(v), &m) != nil {
		m = BriefingMark{}
	}
	return m, nil
}

// MarkBriefingRead makes the next briefing start after the one that has mark.
func MarkBriefingRead(ctx context.Context, st *store.Store, mark BriefingMark) error {
	if mark.At.IsZero() || mark.At.After(time.Now().Add(time.Minute)) || mark.Scan < 0 {
		return errors.New("that is not a briefing to mark as read")
	}
	old, err := LoadBriefingMark(ctx, st)
	if err != nil {
		return err
	}
	if !mark.At.After(old.At) {
		return nil // an older page; what was read since stays read
	}
	data, _ := json.Marshal(mark)
	return st.SetSetting(ctx, settingBriefingRead, string(data))
}

// hostNews is what changed on one host since a briefing.
type hostNews struct {
	scans  map[int64]bool     // the new scans
	times  map[time.Time]bool // and when they started
	latest *store.ScanRecord  // the last good scan
	last   *store.ScanRecord  // the last attempt
	before *store.ScanRecord  // the last good scan that is not new
	active map[string]string  // alerts of before, by key, with their severity
}

// scanned reports whether the last good scan is new.
func (n *hostNews) scanned() bool { return n.latest != nil && n.scans[n.latest.ID] }

// newAlert reports whether an alert was not there, or was less serious,
// before.
func (n *hostNews) newAlert(key, severity string) bool {
	if n == nil || !n.scanned() {
		return false
	}
	was, ok := n.active[key]
	return !ok || incident.Rank(severity) > incident.Rank(was)
}

// BuildBriefing works out what is new since the last briefing marked as read,
// or over the given time when ahead is over zero.
func BuildBriefing(ctx context.Context, st *store.Store, ahead time.Duration) (*Briefing, error) {
	now := time.Now().UTC()
	mark, err := LoadBriefingMark(ctx, st)
	if err != nil {
		return nil, err
	}
	b := &Briefing{Mark: BriefingMark{At: now}, Items: []BriefingItem{}}
	seenScan := int64(0)
	switch {
	case ahead > 0:
		b.Since = now.Add(-ahead)
	case !mark.At.IsZero():
		b.Since, b.FromMark, seenScan = mark.At, true, mark.Scan
	default:
		b.Since = now.Add(-firstBriefing)
	}
	hosts, err := st.Hosts(ctx)
	if err != nil {
		return nil, err
	}
	news := map[string]*hostNews{}
	var items []BriefingItem
	failing, gaps := map[string]*BriefingItem{}, map[string]*BriefingItem{}
	for _, h := range hosts {
		n, err := newsOf(ctx, st, h.ID, b.Since, seenScan, &b.Mark.Scan)
		if err != nil {
			return nil, err
		}
		news[h.Target] = n
		b.hosts = append(b.hosts, h.Target)
		b.Counts.Hosts++
		b.Counts.Alerts += h.ActiveFindings
		if n.scanned() {
			b.Counts.Scanned++
		}
		if n.last != nil && n.last.Status == store.ScanError {
			b.Counts.Failing++
			began, err := failingSince(ctx, st, h.ID, len(n.scans))
			if err != nil {
				return nil, err
			}
			if n.scans[began.ID] {
				what := "The latest scan attempt failed, so changes there do not show."
				if n.latest == nil {
					what = "No scan has succeeded yet, so nothing is known."
				}
				addHost(failing, what, BriefingItem{Kind: BriefFailing, Title: "Hosts cannot be scanned", What: what, Seen: began.StartedAt}, h.Target)
			}
		}
		for _, g := range newGaps(n, b.Since, now) {
			addHost(gaps, g, BriefingItem{Kind: BriefGap, Title: "Scans no longer see everything", What: upper(g) + ".", Seen: n.latest.StartedAt}, h.Target)
		}
	}
	incs, _, err := Incidents(ctx, st)
	if err != nil {
		return nil, err
	}
	b.Counts.Incidents = len(incs)
	inIncident := map[[2]string]bool{}
	for _, inc := range incs {
		if x, ok := newsOfIncident(inc, news); ok {
			items = append(items, x)
		}
		for _, e := range inc.Members() {
			if e.Source == "finding" {
				inIncident[[2]string{e.Target, e.Key}] = true
			}
		}
	}
	alerts, err := st.Alerts(ctx)
	if err != nil {
		return nil, err
	}
	serious, lesser := map[string]*BriefingItem{}, map[string]*BriefingItem{}
	lesserCount := 0
	for _, a := range alerts {
		if !news[a.Target].newAlert(a.Key, a.Severity) {
			continue
		}
		if inIncident[[2]string{a.Target, a.Key}] {
			continue // shown with its incident
		}
		if incident.Rank(a.Severity) >= incident.Rank("high") {
			title := line(a.Title, 300)
			addHost(serious, a.Severity+"\x00"+title, BriefingItem{Kind: BriefAlert, Severity: a.Severity, Title: title, What: "New " + a.Severity + " alert.", Seen: a.ScannedAt}, a.Target)
			continue
		}
		lesserCount++
		addHost(lesser, "", BriefingItem{Kind: BriefLesser, Seen: a.ScannedAt}, a.Target)
	}
	if x := lesser[""]; x != nil {
		x.Title = count(lesserCount, "less serious new alert", "less serious new alerts")
		x.What = "Medium severity or lower, and not part of an incident."
	}
	review, waiting, err := newReview(ctx, st, hosts, news)
	if err != nil {
		return nil, err
	}
	b.Counts.Review = waiting
	for _, group := range []map[string]*BriefingItem{failing, gaps, serious, lesser} {
		for _, x := range group {
			items = append(items, *x)
		}
	}
	if review != nil {
		review.What = fmt.Sprintf("%d of the %s waiting for you to say whether they are normal.", review.count, count(b.Counts.Review, "item", "items"))
		items = append(items, review.BriefingItem)
	}
	sort.SliceStable(items, func(i, j int) bool {
		x, y := items[i], items[j]
		if x.urgency() != y.urgency() {
			return x.urgency() < y.urgency()
		}
		if nx, ny := len(x.Hosts)+x.MoreHosts, len(y.Hosts)+y.MoreHosts; nx != ny {
			return nx > ny
		}
		if !x.Seen.Equal(y.Seen) {
			return x.Seen.After(y.Seen)
		}
		return x.Title+x.What+x.Incident < y.Title+y.What+y.Incident
	})
	if len(items) > maxBriefingItems {
		items, b.More = items[:maxBriefingItems], len(items)-maxBriefingItems
	}
	for i := range items {
		items[i].ID = fmt.Sprintf("B%d", i+1)
	}
	b.Items = append(b.Items, items...)
	if b.NotChecked, err = FleetGaps(ctx, st, nil, now); err != nil {
		return nil, err
	}
	b.Headline = b.headline()
	b.Key = b.key()
	return b, b.loadText(ctx, st)
}

// newsOf reads what one host's scans say has changed. newest is raised to the
// host's newest scan.
func newsOf(ctx context.Context, st *store.Store, hostID int64, since time.Time, seenScan int64, newest *int64) (*hostNews, error) {
	times, err := st.ScanTimes(ctx, hostID)
	if err != nil {
		return nil, err
	}
	n := &hostNews{scans: map[int64]bool{}, times: map[time.Time]bool{}, active: map[string]string{}}
	for id, t := range times {
		*newest = max(*newest, id)
		if t.After(since) || seenScan > 0 && id > seenScan {
			n.scans[id], n.times[t] = true, true
		}
	}
	if n.latest, n.last, err = st.LastLooks(ctx, hostID); err != nil || !n.scanned() {
		return n, err
	}
	recs, err := st.HostScans(ctx, hostID, min(1000, len(n.scans)+50))
	if err != nil {
		return nil, err
	}
	for i := range recs {
		if recs[i].Status == store.ScanOK && !n.scans[recs[i].ID] {
			n.before = &recs[i]
			break
		}
	}
	if n.before == nil {
		return n, nil
	}
	found, err := st.Findings(ctx, n.before.ID)
	if err != nil {
		return nil, err
	}
	for _, f := range found {
		if f.BaselineStatus != store.FindingBaselined {
			n.active[f.Key] = f.Severity
		}
	}
	return n, nil
}

// failingSince is the first of the failed attempts since the last good scan.
func failingSince(ctx context.Context, st *store.Store, hostID int64, recent int) (store.ScanRecord, error) {
	recs, err := st.HostScans(ctx, hostID, min(1000, recent+50))
	if err != nil {
		return store.ScanRecord{}, err
	}
	var first store.ScanRecord
	for _, r := range recs {
		if r.Status != store.ScanError {
			break
		}
		first = r
	}
	return first, nil
}

// newGaps lists what the last good scan could not see and the one before the
// briefing could, and whether it has become old since.
func newGaps(n *hostNews, since, now time.Time) []string {
	if n.latest == nil {
		return nil
	}
	var out []string
	if old := n.latest.StartedAt.Add(staleAfter); old.After(since) && old.Before(now) {
		out = append(out, gapStale)
	}
	if !n.scanned() {
		return out
	}
	var had []string
	if n.before != nil {
		had = ownGaps(*n.before)
	}
	for _, g := range ownGaps(*n.latest) {
		if !slices.Contains(had, g) {
			out = append(out, g)
		}
	}
	return out
}

func newsOfIncident(inc incident.Incident, news map[string]*hostNews) (BriefingItem, bool) {
	fresh, all := 0, 0
	hosts := map[string]bool{}
	var latest time.Time
	for _, e := range inc.Members() {
		all++
		n := news[e.Target]
		if n == nil || e.Gone {
			continue
		}
		if e.Source == "finding" && !n.newAlert(e.Key, e.Severity) || e.Source != "finding" && !n.times[e.Seen] {
			continue
		}
		fresh++
		hosts[e.Target] = true
		if e.Seen.After(latest) {
			latest = e.Seen
		}
	}
	if fresh == 0 {
		return BriefingItem{}, false
	}
	x := BriefingItem{Kind: BriefIncident, Severity: inc.Severity, Title: line(inc.Title, 300), Incident: inc.ID, Seen: latest}
	for _, t := range inc.Hosts {
		x.addHost(t)
	}
	if fresh == all {
		x.What = "New incident: " + count(fresh, "linked event", "linked events") + " on " + count(len(inc.Hosts), "host", "hosts") + "."
	} else {
		x.What = count(fresh, "new event", "new events") + " on " + count(len(hosts), "host", "hosts") + " in an incident you may know."
	}
	return x, true
}

type reviewNews struct {
	BriefingItem
	count int
}

// newReview counts the items that began to wait for a decision, and all that
// wait. Like the Baseline page, it leaves out those handled on Incidents or
// Alerts, which have their own lines.
func newReview(ctx context.Context, st *store.Store, hosts []store.HostSummary, news map[string]*hostNews) (*reviewNews, int, error) {
	claims, err := FleetClaims(ctx, st)
	if err != nil {
		return nil, 0, err
	}
	out, all := &reviewNews{BriefingItem: BriefingItem{Kind: BriefReview}}, 0
	for _, h := range hosts {
		if h.NeedsReview == 0 {
			continue
		}
		waiting, err := st.ReviewItems(ctx, h.ID)
		if err != nil {
			return nil, 0, err
		}
		n, fresh := news[h.Target], 0
		for _, it := range waiting {
			if claims.Taken(h.Target, it.Kind, it.Key) {
				continue
			}
			all++
			if n.scans[it.FirstSeenScan] {
				fresh++
			}
		}
		if fresh > 0 {
			out.count += fresh
			out.addHost(h.Target)
			if n.latest.StartedAt.After(out.Seen) {
				out.Seen = n.latest.StartedAt
			}
		}
	}
	if out.count == 0 {
		return nil, all, nil
	}
	out.Title = count(out.count, "new item to review", "new items to review")
	return out, all, nil
}

func (x *BriefingItem) addHost(target string) {
	if slices.Contains(x.Hosts, target) {
		return
	}
	if len(x.Hosts) < maxBriefingHosts {
		x.Hosts = append(x.Hosts, target)
	} else {
		x.MoreHosts++
	}
}

// addHost puts a host in the group's item with this key, making it first.
func addHost(group map[string]*BriefingItem, key string, x BriefingItem, target string) {
	have := group[key]
	if have == nil {
		have = &x
		group[key] = have
	}
	have.addHost(target)
	if x.Seen.After(have.Seen) {
		have.Seen = x.Seen
	}
}

func upper(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func (b *Briefing) headline() string {
	if b.Counts.Hosts == 0 {
		return "No host has been scanned yet."
	}
	if len(b.Items) == 0 {
		if b.Counts.Scanned == 0 {
			return "No host was scanned in this time, so nothing new is known."
		}
		return "Nothing new. " + count(b.Counts.Scanned, "host was", "hosts were") + " scanned in this time."
	}
	n := map[string]int{}
	for _, x := range b.Items {
		if x.Kind == BriefFailing {
			n[x.Kind] += len(x.Hosts) + x.MoreHosts
			continue
		}
		n[x.Kind]++
	}
	var parts []string
	for _, p := range [][3]string{
		{BriefIncident, "incident", "incidents"}, {BriefAlert, "serious alert", "serious alerts"}, {BriefFailing, "host that cannot be scanned", "hosts that cannot be scanned"},
		{BriefGap, "new gap in what scans see", "new gaps in what scans see"},
	} {
		if n[p[0]] > 0 {
			parts = append(parts, count(n[p[0]], p[1], p[2]))
		}
	}
	for _, x := range b.Items {
		if x.Kind == BriefLesser || x.Kind == BriefReview {
			parts = append(parts, x.Title)
		}
	}
	return upper(strings.Join(parts, ", ")) + "."
}

func (b *Briefing) key() string {
	h := sha256.New()
	for _, x := range b.Items {
		fmt.Fprintf(h, "%s\x00%s\x00%s\x00%s\x00%d\x00%s\n", x.Kind, x.Severity, x.Title, strings.Join(x.Hosts, ","), x.MoreHosts, x.Incident)
		if x.Kind != BriefReview { // its count of everything waiting drops as the person works
			fmt.Fprintln(h, x.What)
		}
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

type savedBriefing struct {
	Key     string `json:"key"`
	Text    string `json:"text"`
	Model   string `json:"model"`
	Warning string `json:"warning,omitempty"`
}

func (b *Briefing) loadText(ctx context.Context, st *store.Store) error {
	v, err := st.Setting(ctx, settingBriefingText)
	if err != nil {
		return err
	}
	var s savedBriefing
	if v != "" && json.Unmarshal([]byte(v), &s) == nil && s.Key == b.Key && len(b.Items) > 0 {
		b.Text, b.Model, b.Warning = s.Text, s.Model, s.Warning
	}
	return nil
}

func (b *Briefing) saveText(ctx context.Context, st *store.Store) error {
	data, err := json.Marshal(savedBriefing{Key: b.Key, Text: b.Text, Model: b.Model, Warning: b.Warning})
	if err != nil {
		return err
	}
	return st.SetSetting(ctx, settingBriefingText, string(data))
}

// facts is what the built-in AI is told, and may say, about the briefing.
func (b *Briefing) facts(redact bool) agent.BriefingFacts {
	out := agent.BriefingFacts{Items: map[string][]string{}, Severity: map[string]string{}, Hosts: b.hosts, Gaps: len(b.NotChecked), Redact: redact}
	var items []map[string]any
	for _, x := range b.Items {
		hosts := x.Hosts[:min(len(x.Hosts), 8)]
		out.Items[x.ID], out.Severity[x.ID] = hosts, x.Severity
		m := map[string]any{"id": x.ID, "kind": x.Kind, "title": clipText(x.Title, 200), "what": x.What, "hosts": hosts, "host_count": len(x.Hosts) + x.MoreHosts}
		if x.Severity != "" {
			m["severity"] = x.Severity
		}
		items = append(items, m)
	}
	out.Data = map[string]any{"overview": b.Headline, "most_urgent_first": items, "now": b.Counts, "not_checked": b.NotChecked}
	return out
}

// ErrNothingNew means a briefing has nothing to sum up.
var ErrNothingNew = errors.New("there is nothing new to sum up")

// SummarizeBriefing has the AI put the briefing in a few sentences, and saves
// them for as long as its content stays the same.
func SummarizeBriefing(ctx context.Context, st *store.Store, p ai.Provider, b *Briefing, redact bool) error {
	if len(b.Items) == 0 {
		return ErrNothingNew
	}
	text, warning, err := agent.SummarizeBriefing(ctx, p, b.facts(redact))
	if err != nil {
		return err
	}
	for _, x := range b.Items {
		if agent.Aimed(x.Title, nil) {
			warning = strings.TrimSpace("Text on a host here seems aimed at an AI, so read the list itself. " + warning)
			break
		}
	}
	b.Text, b.Model, b.Warning = text, p.Name(), warning
	return b.saveText(context.WithoutCancel(ctx), st)
}

// PostBriefing saves a summary that the person's assistant wrote for the
// briefing with this key.
func PostBriefing(ctx context.Context, st *store.Store, ahead time.Duration, key, text, by string) error {
	b, err := BuildBriefing(ctx, st, ahead)
	if err != nil {
		return err
	}
	switch {
	case len(b.Items) == 0:
		return ErrNothingNew
	case b.Key != key:
		return errors.New("the briefing has changed since you read it; call get_briefing again")
	case strings.TrimSpace(text) == "" || len(text) > agent.MaxBriefingText:
		return fmt.Errorf("give a summary of at most %d characters", agent.MaxBriefingText)
	}
	// An assistant was sent the whole briefing.
	facts := agent.BriefingFacts{Data: b, Items: map[string][]string{}, Hosts: b.hosts}
	for _, x := range b.Items {
		facts.Items[x.ID] = x.Hosts
	}
	if err := agent.CheckBriefingText(text, facts); err != nil {
		return fmt.Errorf("not saved: %w", err)
	}
	b.Text, b.Model, b.Warning = strings.TrimSpace(text), by, ""
	return b.saveText(ctx, st)
}
