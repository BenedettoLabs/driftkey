package report

// The HTML report is one page a person can send. It is opened in browsers
// that know nothing about Driftkey, so it must be harmless by itself: every
// value goes through html/template as plain text, there are no scripts,
// links, images or fonts, and a content security policy refuses them all.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"html/template"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/incident"
	"github.com/BenedettoLabs/driftkey/internal/remedy"
)

// HTMLInput is what an HTML report is made from: the same as the Markdown
// report, and what a reader who does not have Driftkey also needs.
type HTMLInput struct {
	IncidentInput
	// Todo says what to do about each thing, most urgent first.
	Todo []Todo
	// Indicators are the values seen in the case, one for each place.
	Indicators []Indicator
	// NotChecked lists the gaps in what the scans could see.
	NotChecked []string
}

// Todo is one thing to deal with on one host.
type Todo struct {
	Target, Title string
	Done, Gone    bool
	// Guide must be built from evidence that is already masked.
	Guide *remedy.Guide
	// Numbers are the process numbers in it. Things that differ only in
	// these and the host share one guide.
	Numbers []string
}

// Indicator is one value seen on one host.
type Indicator struct {
	Type, Value, Host   string
	FirstSeen, LastSeen time.Time
}

// ClosedInput is what the page of a closed incident is made from: only what
// its record kept.
type ClosedInput struct {
	Title, Severity, Status, Note, By string
	Hosts                             []string
	Events                            int
	Closed, Generated                 time.Time
	// Report is the Markdown report saved when it was closed.
	Report  string
	Version string
	Redact  bool
}

// Limits of the HTML report, beside those of the Markdown one.
const (
	maxTodo       = 30
	maxIndicators = 200
	maxGaps       = 100
	maxFields     = 30 // evidence fields of one finding
	maxChecksHTML = 60
	maxOutputHTML = 4000
	maxSaved      = 200_000 // a closed incident's saved report
)

// cleaner makes host text fit for the page. Markup is html/template's job;
// this masks secrets, removes control and direction characters, bounds the
// length and writes addresses so that no viewer turns them into links.
type cleaner struct{ redact bool }

// line is s on one line.
func (c cleaner) line(s string, n int) string {
	if c.redact {
		s = ai.Redact(s)
	}
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "�"))
	return Defang(clip(strings.Join(strings.Fields(s), " "), n))
}

// block is s with its lines kept.
func (c cleaner) block(s string, n int) string {
	if c.redact {
		s = ai.Redact(s)
	}
	s = strings.Map(func(r rune) rune {
		if r == '\n' {
			return r
		}
		return printable(r)
	}, strings.ToValidUTF8(s, "�"))
	return Defang(clip(s, n))
}

// command is a guide's command, to be copied and run: addresses in it stay
// whole, so that it works, and only web links are defanged.
func command(s string) string {
	s = strings.Map(printable, clip(strings.ToValidUTF8(s, "�"), 1000))
	s = schemeRe.ReplaceAllStringFunc(s, Defang)
	return wwwRe.ReplaceAllString(s, "www[.]")
}

func (c cleaner) lines(list []string, n, most int) []string {
	var out []string
	for i, s := range list {
		if i == most {
			out = append(out, fmt.Sprintf("%d more are not shown.", len(list)-most))
			break
		}
		out = append(out, c.line(s, n))
	}
	return out
}

type page struct {
	Title, Kind, Verdict, Secrets string
	Sub, Facts, Note              []string
	Story                         *pageStory
	Hosts                         []pageHost
	MoreHosts                     string
	Timeline                      []pageEvent
	Findings                      []pageFinding
	MoreRows, Omitted             string
	Logins                        []string
	Gaps                          string
	Todo                          []pageTodo
	MoreTodo                      string
	Done                          []string
	Suggested                     []pageAdvice
	Rounds                        []pageRound
	MoreChecks                    string
	Indicators                    []pageIndicator
	MoreIndicators                string
	NotChecked                    []string
	Saved                         string
	Version, Created              string
}

type pageStory struct {
	By, Confidence, Summary, Warning, Entry, Spread string
	Unrelated                                       []string
}

type pageHost struct {
	Name, Role, Worst string
	Events            int
}

type pageEvent struct {
	When, Where, Severity, Title, Meaning, By string
	Gone                                      bool
}

type pageFinding struct {
	Title, Severity, Where, Type, Technique string
	Fields                                  []pageField
}

type pageField struct{ Name, Value string }

type pageTodo struct {
	Title, Hosts, Verify, Note string
	Done, Gone                 bool
	Investigate, Contain       []pageStep
}

type pageStep struct {
	Text     string
	Commands []pageCommand
}

// pageCommand is a command, with whom it is for when the hosts differ.
type pageCommand struct{ For, Command string }

type pageAdvice struct {
	By    string
	Items []string
}

type pageRound struct {
	N                    int
	Verdict, Summary, By string
	Next                 []string
	Checks               []pageCheck
}

type pageCheck struct {
	Title, Host, When, Meaning, By, Output string
	Exit                                   int
}

type pageIndicator struct {
	Type, Value, Hosts, First, Last string
}

// verdict says how bad it looks, and never more than Driftkey knows: it
// links and ranks what scans found, and cannot show a host was not broken
// into.
func verdict(severity string) string {
	switch severity {
	case "critical":
		return "Possible break-in, not verified yet"
	case "high":
		return "Suspicious activity, not verified yet"
	}
	return "Changes that need review, not verified yet"
}

func severityName(s string) string {
	if _, ok := map[string]bool{"info": true, "low": true, "medium": true, "high": true, "critical": true}[s]; ok {
		return strings.ToUpper(s)
	}
	return "UNKNOWN"
}

func secretsNote(redact bool) string {
	if redact {
		return "Passwords, tokens and private keys that Driftkey recognizes are masked. Masking works by pattern and can miss one: check before you send this."
	}
	return "NOT MASKED: this page can hold passwords, tokens and private keys found on the hosts. Send it only to people who may see them."
}

// HTML writes the report of an incident or of one host's case.
func HTML(in HTMLInput) ([]byte, error) {
	c := cleaner{in.Redact}
	inc := in.Incident
	st := in.Story
	if st != nil && st.IncidentID != inc.ID {
		st = nil
	}
	p := page{
		Kind: "Incident report", Title: c.line(inc.Title, 200), Verdict: verdict(inc.Severity),
		Secrets: secretsNote(in.Redact), Version: c.line(in.Version, 80), Created: stamp(in.Generated),
	}
	if in.HostCase {
		p.Kind = "Host report"
		p.Sub = append(p.Sub, "These are one host's current alerts and unreviewed changes. Driftkey did not link them into an incident, so some may be unrelated.")
	}
	p.Sub = append(p.Sub, "Driftkey found these with read-only scans. It cannot tell from them that nothing else happened.")
	switch in.Status {
	case "resolved", "false_alarm":
		p.Sub = append(p.Sub, "A person closed it: "+statusNames[in.Status]+".")
	}
	for i := len(in.Rounds) - 1; i >= 0; i-- {
		if r := in.Rounds[i]; r.Verdict != "" {
			p.Sub = append(p.Sub, fmt.Sprintf("The latest reading of follow-up checks, advice from %s, says: %s.",
				c.line(r.By, 120), c.line(strings.ReplaceAll(r.Verdict, "_", " "), 40)))
			break
		}
	}
	p.Facts = []string{
		"Highest severity: " + severityName(inc.Severity),
		fmt.Sprintf("Hosts: %d. Events: %d.", len(inc.Hosts), len(inc.Events)+inc.Omitted),
		"First seen " + stamp(inc.Start) + ", last seen " + stamp(inc.End) + ". These are the times a scan first saw something, which can be well after it happened.",
	}
	if in.Note != "" {
		p.Note = []string{c.line(in.Note, 2000)}
	}

	meaning := map[int]string{}
	if st != nil {
		s := &pageStory{By: c.line(st.Model, 120), Confidence: c.line(st.Confidence, 20), Summary: c.line(st.Summary, 2000),
			Warning: c.line(st.Warning, 600), Entry: c.line(st.EntryPoint, 600), Spread: c.line(st.Spread, 600)}
		for _, i := range st.Unrelated {
			if i >= 0 && i < len(inc.Events) && len(s.Unrelated) < 20 {
				s.Unrelated = append(s.Unrelated, c.line(inc.Events[i].Title, 300)+" on "+c.line(inc.Events[i].Target, 160))
			}
		}
		p.Story = s
		for _, x := range st.Steps {
			meaning[x.Event] = c.line(x.Meaning, 400)
		}
	}

	count, worst := map[string]int{}, map[string]string{}
	for _, e := range inc.Events {
		count[e.Target]++
		if incident.Rank(e.Severity) >= incident.Rank(worst[e.Target]) {
			worst[e.Target] = e.Severity
		}
	}
	for i, h := range inc.Hosts {
		if i == maxHostRows {
			p.MoreHosts = fmt.Sprintf("%d more hosts are not listed.", len(inc.Hosts)-i)
			break
		}
		p.Hosts = append(p.Hosts, pageHost{Name: c.line(h, 160), Role: c.line(in.Roles[h], 200), Events: count[h], Worst: severityName(worst[h])})
	}

	rows := inc.Rows()
	for i, r := range rows {
		if i == maxRows {
			p.MoreRows = fmt.Sprintf("%d more kinds of event are not shown here; see Driftkey.", len(rows)-i)
			break
		}
		where := c.line(r.Target, 160)
		if len(r.Hosts) > 1 {
			var hs []string
			for _, h := range r.Hosts[:min(len(r.Hosts), 10)] {
				hs = append(hs, c.line(h, 160))
			}
			where = strings.Join(hs, ", ")
			if len(r.Hosts) > 10 {
				where += fmt.Sprintf(" and %d more", len(r.Hosts)-10)
			}
		}
		title := c.line(r.Title, 300)
		ev := pageEvent{When: stamp(r.Seen), Where: where, Severity: severityName(r.Severity), Title: title, Gone: r.Gone, Meaning: meaning[r.First]}
		if ev.Meaning != "" {
			ev.By = p.Story.By
		}
		p.Timeline = append(p.Timeline, ev)

		f := pageFinding{Title: title, Severity: ev.Severity, Where: where, Technique: c.line(r.Technique, 40), Type: "Detection " + c.line(r.Kind, 40)}
		if r.Source == "change" {
			f.Type = "New since the baseline (" + c.line(r.Kind, 40) + ")"
		}
		keys := make([]string, 0, len(r.Evidence))
		for k, v := range r.Evidence {
			if v != "" && !internalField(k) {
				keys = append(keys, k)
			}
		}
		slices.Sort(keys)
		for n, k := range keys {
			if n == maxFields {
				f.Fields = append(f.Fields, pageField{"Left out", fmt.Sprintf("%d more fields", len(keys)-n)})
				break
			}
			name := fieldNames[k]
			if name == "" {
				name = c.line(k, 40)
			}
			f.Fields = append(f.Fields, pageField{name, c.line(r.Evidence[k], maxValue)})
		}
		p.Findings = append(p.Findings, f)
	}
	if inc.Omitted > 0 {
		p.Omitted = fmt.Sprintf("%d later events are not in this report.", inc.Omitted)
	}

	p.Logins = logins(c, in.Logins)

	p.Todo, p.MoreTodo = guides(c, in.Todo)
	p.Done = c.lines(in.Done, 400, maxRows)
	if st != nil {
		for _, a := range []pageAdvice{{"Response suggested by " + p.Story.By, c.lines(st.Response, 600, 20)},
			{"Next steps suggested by " + p.Story.By, c.lines(st.NextSteps, 600, 20)}} {
			if len(a.Items) > 0 {
				p.Suggested = append(p.Suggested, a)
			}
		}
	}

	checks, shown := 0, 0
	for i, r := range in.Rounds {
		x := pageRound{N: i + 1, Summary: c.line(r.Summary, 2000), Verdict: c.line(strings.ReplaceAll(r.Verdict, "_", " "), 40),
			By: c.line(r.By, 120), Next: c.lines(r.NextSteps, 600, 20)}
		for _, k := range r.Checks {
			if checks++; checks > maxChecksHTML {
				continue
			}
			shown++
			// Masked as one text, so a key that starts in one part is found.
			x.Checks = append(x.Checks, pageCheck{Title: c.line(k.Title, 200), Host: c.line(k.Host, 160), When: stamp(k.RanAt), Exit: k.ExitCode,
				Meaning: c.line(k.Meaning, 600), By: x.By, Output: c.block(k.Command+"\n"+k.Output, maxOutputHTML)})
		}
		p.Rounds = append(p.Rounds, x)
	}
	if checks > shown {
		p.MoreChecks = fmt.Sprintf("%d more follow-up checks are not shown; a case download has them.", checks-shown)
	}

	p.Indicators, p.MoreIndicators = indicators(c, in.Indicators)
	p.NotChecked = c.lines(in.NotChecked, 600, maxGaps)
	p.Gaps = gapLine(p.NotChecked)
	return render(p)
}

// ClosedHTML writes the page of a closed incident from what its record kept.
func ClosedHTML(in ClosedInput) ([]byte, error) {
	c := cleaner{in.Redact}
	p := page{
		Kind: "Closed incident", Title: c.line(in.Title, 200), Verdict: "Closed by a person as: " + statusNames[in.Status],
		Secrets: secretsNote(in.Redact), Version: c.line(in.Version, 80), Created: stamp(in.Generated),
		Facts: []string{
			"Highest severity: " + severityName(in.Severity),
			fmt.Sprintf("Hosts: %d. Events: %d.", len(in.Hosts), in.Events),
			"Closed " + stamp(in.Closed) + ".",
		},
		NotChecked: []string{
			"A closed record keeps only the report written when the incident was closed. What the scans could not read is not listed here.",
			"This page does not say whether the hosts have changed since it was closed.",
		},
		Saved: c.block(savedText(in.Report), maxSaved),
	}
	p.Gaps = "Not checked: what the scans could not see is not in a closed record, nor what changed since."
	if in.By != "" {
		p.Facts = append(p.Facts, "Closed by "+c.line(in.By, 120)+".")
	}
	if in.Note != "" {
		p.Note = []string{c.line(in.Note, 2000)}
	}
	for i, h := range in.Hosts {
		if i == maxHostRows {
			p.MoreHosts = fmt.Sprintf("%d more hosts are not listed.", len(in.Hosts)-i)
			break
		}
		p.Hosts = append(p.Hosts, pageHost{Name: c.line(h, 160)})
	}
	return render(p)
}

var (
	hashLine = regexp.MustCompile(`(?m)^- \*\*\w+_hash:\*\* .*\n`)
	mdEscape = regexp.MustCompile("\\\\([\\\\`*_\\[\\]|~!#])")
)

// savedText takes the Markdown escaping out of a saved report, which is read
// here as plain text. html/template escapes the result.
func savedText(md string) string {
	plain := strings.NewReplacer("&lt;", "<", "&gt;", ">", "&amp;", "&")
	lines := strings.Split(md, "\n")
	for i, l := range lines {
		if !strings.HasPrefix(l, "    ") { // a check's output is not escaped
			l = strings.ReplaceAll(l, "<br>", " ") // the report's own; a host's is escaped
			lines[i] = plain.Replace(mdEscape.ReplaceAllString(l, "$1"))
		}
	}
	// Field names are escaped too, so this comes last.
	return hashLine.ReplaceAllString(strings.Join(lines, "\n"), "")
}

func logins(c cleaner, hosts []incident.HostLogins) []string {
	var out []string
	n := 0
	for _, h := range hosts {
		for _, l := range h.Logins {
			if n++; n > maxRows {
				continue
			}
			var why []string
			for _, r := range l.Why {
				why = append(why, incident.LoginReasons[r])
			}
			times := "once, " + stamp(l.First)
			if l.Count != 1 {
				times = fmt.Sprintf("%d times, %s to %s", l.Count, stamp(l.First), stamp(l.Last))
			}
			s := fmt.Sprintf("%s: %s from %s (%s), %s", c.line(h.Target, 160), c.line(l.User, 80), c.line(l.Address, 80),
				strings.TrimSpace(c.line(l.Method, 40)+" "+c.line(l.Key, 80)), times)
			if len(why) > 0 {
				s += ". Stands out: " + strings.Join(why, "; ")
			}
			out = append(out, s)
		}
	}
	if n > maxRows {
		out = append(out, fmt.Sprintf("%d more logins are in Driftkey.", n-maxRows))
	}
	return out
}

// guides writes the guide of each thing, once for things that differ only in
// the host and process numbers.
func guides(c cleaner, todo []Todo) ([]pageTodo, string) {
	// Guide values are masked already; masking a whole command would take
	// Driftkey's own options, such as -p, for passwords.
	var plain cleaner
	type one struct {
		host, title string
		g           remedy.Guide
		numbers     *regexp.Regexp
	}
	var keys []string
	groups := map[string][]one{}
	for _, t := range todo {
		x := one{host: c.line(t.Target, 160), title: c.line(t.Title, 300)}
		if t.Guide != nil {
			x.g = *t.Guide
		}
		var ns []string
		for _, n := range t.Numbers {
			// From the host: only a plain number goes into the pattern.
			if n != "" && len(n) <= 10 && strings.Trim(n, "0123456789") == "" {
				ns = append(ns, n)
			}
		}
		if len(ns) > 0 {
			x.numbers = regexp.MustCompile(`\b(` + strings.Join(ns, "|") + `)\b`)
		}
		shape := fmt.Sprintf("%q %v %v %q %q", x.title, t.Done, t.Gone, x.g.Verify, x.g.Note)
		for _, list := range [][]remedy.Step{x.g.Investigate, x.g.Contain} {
			shape += "|"
			for _, s := range list {
				shape += fmt.Sprintf("%q %q;", s.Text, s.Command)
			}
		}
		if x.numbers != nil {
			shape = x.numbers.ReplaceAllString(shape, "N")
		}
		if groups[shape] == nil {
			keys = append(keys, shape)
		}
		groups[shape] = append(groups[shape], x)
	}

	var out []pageTodo
	left := 0
	for i, k := range keys {
		g := groups[k]
		if i >= maxTodo {
			left += len(g)
			continue
		}
		var hosts []string
		sameTitle := true
		for _, x := range g {
			if !slices.Contains(hosts, x.host) {
				hosts = append(hosts, x.host)
			}
			sameTitle = sameTitle && x.title == g[0].title
		}
		steps := func(pick func(remedy.Guide) []remedy.Step) []pageStep {
			var out []pageStep
			for j, s := range pick(g[0].g) {
				step := pageStep{Text: plain.line(s.Text, 600)}
				var cmds, whom []string
				for _, x := range g {
					cmd := command(pick(x.g)[j].Command)
					name := x.host
					if len(hosts) < len(g) {
						name += " (" + x.title + ")"
					}
					if n := slices.Index(cmds, cmd); n >= 0 {
						whom[n] += ", " + name
						continue
					}
					cmds, whom = append(cmds, cmd), append(whom, name)
				}
				for n, cmd := range cmds {
					if len(cmds) == 1 {
						whom[n] = ""
					}
					if cmd != "" {
						step.Commands = append(step.Commands, pageCommand{whom[n], cmd})
					}
				}
				out = append(out, step)
			}
			return out
		}
		first := todo[0]
		for _, t := range todo {
			if c.line(t.Target, 160) == g[0].host && c.line(t.Title, 300) == g[0].title {
				first = t
				break
			}
		}
		x := pageTodo{Title: g[0].title, Hosts: strings.Join(c.lines(hosts, 160, 10), ", "), Done: first.Done, Gone: first.Gone,
			Verify: plain.line(g[0].g.Verify, 600), Note: plain.line(g[0].g.Note, 600),
			Investigate: steps(func(r remedy.Guide) []remedy.Step { return r.Investigate }),
			Contain:     steps(func(r remedy.Guide) []remedy.Step { return r.Contain })}
		if !sameTitle && g[0].numbers != nil {
			x.Title = g[0].numbers.ReplaceAllString(x.Title, "…")
		}
		out = append(out, x)
	}
	more := ""
	if left > 0 {
		more = fmt.Sprintf("Guides for %d more things are in Driftkey.", left)
	}
	return out, more
}

// gapLine names the main gaps in one line. Lines are "host: what"; the same
// gap on several hosts is said once.
func gapLine(gaps []string) string {
	var whats []string
	hosts := map[string][]string{}
	for _, g := range gaps {
		host, what, ok := strings.Cut(g, ": ")
		if !ok {
			host, what = "", g
		}
		if _, seen := hosts[what]; !seen {
			whats = append(whats, what)
			hosts[what] = nil
		}
		if host != "" {
			hosts[what] = append(hosts[what], host)
		}
	}
	var out []string
	for i, w := range whats {
		if i == 3 {
			out = append(out, fmt.Sprintf("and %d more below", len(whats)-i))
			break
		}
		if h := hosts[w]; len(h) > 3 {
			w = fmt.Sprintf("%d hosts: %s", len(h), w)
		} else if len(h) > 0 {
			w = strings.Join(h, ", ") + ": " + w
		}
		out = append(out, strings.TrimSuffix(w, "."))
	}
	if len(out) == 0 {
		return ""
	}
	return clip("Not checked: "+strings.Join(out, "; ")+".", 400)
}

// fieldNames are plain labels for evidence fields; others keep their name.
var fieldNames = map[string]string{
	"address": "Address", "addr": "Listening address", "alias": "Alias", "cmdline": "Command line", "comm": "Process name",
	"command": "Command", "commands": "Exec lines", "comment": "Key comment", "cwd": "Working folder", "exe": "Program file",
	"exec_start": "Starts", "fd0": "Input", "fd1": "Output", "file": "File", "fingerprint": "Key fingerprint", "fstype": "File system",
	"lines": "Lines", "link": "Links to", "mode": "Mode", "mount_point": "Mounted over", "name": "Name", "owner": "Owner",
	"path": "Path", "pid": "Process ID", "port": "Port", "ppid": "Parent process ID", "process": "Program", "proto": "Protocol",
	"root": "Folder mounted", "schedule": "Schedule", "sha256": "SHA-256", "shell": "Shell", "source": "Source", "type": "Type",
	"uid": "User ID", "user": "Account", "home": "Home folder",
	"failures": "Wrong passwords", "failures_for_this_account": "For this account", "first_failure": "First wrong password",
	"last_failure": "Last wrong password", "login": "Logged in at", "method": "Login method", "names_tried": "Account names tried",
	"times": "Times logged in",
}

// indicators puts the places of one value on one row.
func indicators(c cleaner, list []Indicator) ([]pageIndicator, string) {
	type sum struct {
		hosts       []string
		first, last time.Time
	}
	var keys [][2]string
	at := map[[2]string]*sum{}
	for _, x := range list {
		k := [2]string{x.Type, x.Value}
		s := at[k]
		if s == nil {
			s = &sum{first: x.FirstSeen}
			at[k], keys = s, append(keys, k)
		}
		if !slices.Contains(s.hosts, x.Host) {
			s.hosts = append(s.hosts, x.Host)
		}
		if x.FirstSeen.Before(s.first) {
			s.first = x.FirstSeen
		}
		if x.LastSeen.After(s.last) {
			s.last = x.LastSeen
		}
	}
	more := ""
	if len(keys) > maxIndicators {
		more = fmt.Sprintf("%d more values are not shown; a case download has them.", len(keys)-maxIndicators)
		keys = keys[:maxIndicators]
	}
	var out []pageIndicator
	for _, k := range keys {
		s := at[k]
		x := pageIndicator{Type: c.line(k[0], 40), Value: c.line(k[1], maxValue), First: stamp(s.first), Last: "not in the latest scan"}
		x.Hosts = strings.Join(c.lines(s.hosts, 160, 10), ", ")
		if !s.last.IsZero() {
			x.Last = stamp(s.last)
		}
		out = append(out, x)
	}
	return out, more
}

// htmlCSS has no comments: html/template would drop them, and the policy
// allows the style only by the hash of exactly this text.
const htmlCSS = `
:root{color-scheme:light}
body{margin:0 auto;max-width:52rem;padding:1.25rem;background:#fff;color:#1a1a1a;font:16px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;overflow-wrap:anywhere}
h1{font-size:1.5rem;line-height:1.25;margin:.25rem 0}
h2{font-size:1.2rem;border-bottom:2px solid #444;padding-bottom:.2rem;margin-top:2rem;break-after:avoid}
h3{font-size:1rem;margin:0 0 .4rem;break-after:avoid}
h4{font-size:.95rem;margin:.6rem 0 .2rem;break-after:avoid}
ul,ol{padding-left:1.3rem}
.kind,.muted{color:#555;font-size:.9rem}
.verdict{border:3px solid #1a1a1a;padding:.6rem .8rem;font-size:1.25rem;font-weight:700;margin:.8rem 0}
.box{border:1px solid #bbb;border-radius:6px;padding:.7rem .9rem;margin:.7rem 0;break-inside:avoid}
.advice{border-left:6px double #777;background:#f6f6f6}
.advice h2{margin-top:0}
.sev{border:1px solid #1a1a1a;border-radius:3px;padding:0 .3rem;font-size:.75rem;font-weight:700;white-space:nowrap}
dl{display:grid;grid-template-columns:minmax(6rem,max-content) 1fr;gap:.15rem .8rem;margin:.5rem 0 0}
dt{font-weight:600}
dd{margin:0;min-width:0}
pre,code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.82rem}
pre{white-space:pre-wrap;background:#f3f3f3;border:1px solid #ddd;border-radius:4px;padding:.4rem .6rem;margin:.3rem 0}
li{margin:.25rem 0;break-inside:avoid}
footer{margin-top:2rem;border-top:1px solid #bbb;padding-top:.5rem}
@media (max-width:30rem){body{padding:.75rem}dl{display:block}dd{margin-bottom:.35rem}}
.guide{break-inside:auto}
@media print{body{max-width:none;padding:0;font-size:9.5pt;line-height:1.35}h1{font-size:15pt}h2{font-size:12pt;margin-top:1rem}h3,.verdict{font-size:10.5pt}pre,code,.mono{font-size:8pt}pre,.advice{background:#fff}pre{padding:.1rem .4rem;margin:.1rem 0}ol,ul{margin:.3rem 0}li{margin:.05rem 0}p{margin:.35rem 0}.box{padding:.4rem .6rem;margin:.4rem 0}dl{margin:.2rem 0 0;gap:0 .8rem}@page{margin:12mm}}
`

var htmlPolicy = func() string {
	sum := sha256.Sum256([]byte(htmlCSS))
	return "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'; base-uri 'none'; form-action 'none'"
}()

func render(p page) ([]byte, error) {
	var b bytes.Buffer
	if err := htmlTemplate.Execute(&b, struct {
		page
		Policy string
	}{p, htmlPolicy}); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

var htmlTemplate = template.Must(template.New("report").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{{.Policy}}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="format-detection" content="telephone=no, address=no, email=no">
<meta name="referrer" content="no-referrer">
<title>{{.Kind}}: {{.Title}}</title>
<style>` + htmlCSS + `</style>
</head>
<body>
<header>
<div class="kind">Driftkey {{.Kind}} (draft: check it before you rely on it)</div>
<h1>{{.Title}}</h1>
<div class="verdict">{{.Verdict}}</div>
{{with .Gaps}}<p><strong>{{.}}</strong></p>
{{end}}{{range .Sub}}<p>{{.}}</p>
{{end}}<ul>{{range .Facts}}<li>{{.}}</li>{{end}}</ul>
{{range .Note}}<p><strong>Note from the person who handled it:</strong> {{.}}</p>
{{end}}<p class="muted">{{.Secrets}} Addresses and web links are written defanged (hxxp, [.]) so that nothing becomes a link{{if .Todo}}; in the commands under “What to do”, addresses are left whole so that they work{{end}}. Long values end in “…”.</p>
</header>
{{if .Hosts}}<section id="hosts">
<h2>Hosts</h2>
<ul>{{range .Hosts}}<li><strong>{{.Name}}</strong>{{if .Role}} ({{.Role}}){{end}}{{if .Worst}}: {{.Events}} events, worst <span class="sev">{{.Worst}}</span>{{end}}</li>{{end}}</ul>
{{with .MoreHosts}}<p class="muted">{{.}}</p>{{end}}
</section>
{{end}}{{with .Story}}<section id="story" class="box advice">
<h2>What may have happened</h2>
<p class="muted">Advice written by {{.By}} ({{.Confidence}} confidence). Driftkey's own checks found the events; this account only explains them and may be wrong.</p>
{{with .Warning}}<p><strong>Warning:</strong> {{.}}</p>{{end}}
<p>{{.Summary}}</p>
{{with .Entry}}<p><strong>How it may have started:</strong> {{.}}</p>{{end}}
{{with .Spread}}<p><strong>How it may have spread:</strong> {{.}}</p>{{end}}
{{if .Unrelated}}<p><strong>Events that may not belong:</strong></p><ul>{{range .Unrelated}}<li>{{.}}</li>{{end}}</ul>{{end}}
</section>
{{end}}{{if .Timeline}}<section id="timeline">
<h2>Timeline</h2>
<p class="muted">Times are when a scan first saw each event.</p>
<ol>{{range .Timeline}}<li><strong>{{.When}}</strong> <span class="sev">{{.Severity}}</span> {{.Where}}: {{.Title}}{{if .Gone}} (no longer seen in the latest scan){{end}}{{if .Meaning}}<br><em>Advice from {{.By}}: {{.Meaning}}</em>{{end}}</li>
{{end}}</ol>
{{with .MoreRows}}<p class="muted">{{.}}</p>{{end}}{{with .Omitted}}<p class="muted">{{.}}</p>{{end}}
</section>
{{end}}{{if .Logins}}<section id="logins">
<h2>SSH logins around this time</h2>
<p class="muted">From each host's own log, which an intruder with root can change. Ordinary logins are listed too.</p>
<ul>{{range .Logins}}<li>{{.}}</li>{{end}}</ul>
</section>
{{end}}{{if .Findings}}<section id="findings">
<h2>Findings</h2>
{{range .Findings}}<div class="box finding">
<h3><span class="sev">{{.Severity}}</span> {{.Title}}</h3>
<dl>
<dt>Hosts</dt><dd>{{.Where}}</dd>
<dt>Type</dt><dd>{{.Type}}</dd>
{{if .Technique}}<dt>ATT&amp;CK</dt><dd>{{.Technique}}</dd>
{{end}}{{range .Fields}}<dt>{{.Name}}</dt><dd class="mono">{{.Value}}</dd>
{{end}}</dl>
</div>
{{end}}{{with .MoreRows}}<p class="muted">{{.}}</p>{{end}}
</section>
{{end}}{{if or .Todo .Suggested .Done}}<section id="todo">
<h2>What to do</h2>
<p class="muted">Driftkey runs none of these and changes nothing on a host. Read each command before you run it. Containment is a person's decision.</p>
{{if .Done}}<p><strong>Marked as dealt with:</strong></p><ul>{{range .Done}}<li>{{.}}</li>{{end}}</ul>
{{end}}{{range .Suggested}}<div class="box advice"><h3>{{.By}}</h3><p class="muted">Advice. Check each one before acting.</p><ul>{{range .Items}}<li>{{.}}</li>{{end}}</ul></div>
{{end}}{{range .Todo}}<div class="box guide">
<h3>{{.Title}} on {{.Hosts}}{{if .Done}} (marked done){{end}}{{if .Gone}} (no longer seen){{end}}</h3>
{{with .Note}}<p><strong>Caution:</strong> {{.}}</p>{{end}}
{{if .Investigate}}<h4>Check first</h4><ol>{{range .Investigate}}{{template "step" .}}{{end}}</ol>{{end}}
{{if .Contain}}<h4>Contain (changes the host)</h4><ol>{{range .Contain}}{{template "step" .}}{{end}}</ol>{{end}}
{{with .Verify}}<p><strong>Confirm:</strong> {{.}}</p>{{end}}
</div>
{{end}}{{with .MoreTodo}}<p class="muted">{{.}}</p>{{end}}
</section>
{{end}}{{if .Rounds}}<section id="checks">
<h2>Follow-up checks</h2>
<p class="muted">Read-only commands run on the hosts after a person approved them.</p>
{{range .Rounds}}<h3>Round {{.N}}</h3>
{{if .Summary}}<div class="box advice"><p><strong>Reading by {{.By}} (advice):</strong> {{.Verdict}}. {{.Summary}}</p>{{if .Next}}<ul>{{range .Next}}<li>{{.}}</li>{{end}}</ul>{{end}}</div>
{{end}}{{range .Checks}}<div class="box">
<h4>{{.Title}} on {{.Host}}</h4>
<p class="muted">{{.When}}, exit {{.Exit}}</p>
{{if .Meaning}}<p><em>Advice from {{.By}}: {{.Meaning}}</em></p>{{end}}
<pre>{{.Output}}</pre>
</div>
{{end}}{{end}}{{with .MoreChecks}}<p class="muted">{{.}}</p>{{end}}
</section>
{{end}}{{if .Indicators}}<section id="indicators">
<h2>Indicators</h2>
<p class="muted">Values seen in this case. Being listed does not mean a value is malicious.</p>
<ul>{{range .Indicators}}<li><strong>{{.Type}}</strong> <span class="mono">{{.Value}}</span><br><span class="muted">{{.Hosts}}. First seen {{.First}}; last seen {{.Last}}.</span></li>
{{end}}</ul>
{{with .MoreIndicators}}<p class="muted">{{.}}</p>{{end}}
</section>
{{end}}<section id="not-checked">
<h2>What was not checked</h2>
{{if .NotChecked}}<ul>{{range .NotChecked}}<li>{{.}}</li>{{end}}</ul>
{{end}}<p>Always: these are records Driftkey read during scans, not disk or memory images. A compromised host can lie to a scan. Hosts that Driftkey does not scan are not covered.</p>
</section>
{{with .Saved}}<section id="saved">
<h2>Report saved when it was closed</h2>
<pre>{{.}}</pre>
</section>
{{end}}<footer class="muted">Made by Driftkey {{.Version}} on {{.Created}}.</footer>
</body>
</html>
{{define "step"}}<li>{{.Text}}{{range .Commands}}{{with .For}}<div class="muted">On {{.}}:</div>{{end}}<pre>{{.Command}}</pre>{{end}}</li>{{end}}`))
