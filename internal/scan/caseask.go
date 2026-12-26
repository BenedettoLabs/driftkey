package scan

// Questions about one incident or one host, answered from its own records.

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/baseline"
	"github.com/BenedettoLabs/driftkey/internal/incident"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// Tools that log an answered question about a case: the built-in AI's, and an
// assistant's.
const (
	CaseAskTool  = "ask_case"
	CaseSaveTool = "save_case_answer"
)

const (
	maxCaseEvents  = 40
	maxCaseItems   = 30
	maxCaseLogins  = 15
	maxCaseResults = 8
	maxCaseHosts   = 5 // hosts whose baseline is searched
	maxCaseHistory = 20
)

// Case is what a question about an incident or a host is answered from.
type Case struct {
	Scope string `json:"scope"`
	// Key changes with the records, whose IDs count from S1.
	Key        string             `json:"key"`
	Question   string             `json:"question"`
	Hosts      []string           `json:"hosts"`
	Records    []agent.CaseRecord `json:"records"`
	NotChecked []agent.Gap        `json:"not_checked,omitempty"`

	incidentID, target string
	inv                *Investigation // nil when no check can be proposed
	allHosts           []string
}

// CaseAnswer is an answered question, as shown and as kept.
type CaseAnswer struct {
	Question string    `json:"question"`
	Text     string    `json:"answer"`
	Model    string    `json:"model"`
	Warning  string    `json:"warning,omitempty"`
	At       time.Time `json:"at"`
	// Sources are the records it rests on.
	Sources []agent.CaseRecord `json:"sources"`
	// Checks would help to settle it. They are not proposed yet.
	Checks     []FollowCheck `json:"checks,omitempty"`
	NotChecked []agent.Gap   `json:"not_checked,omitempty"`
}

// LoadCase gathers the records for a question about an incident, or about a
// host when target is set. The question picks which of the hosts' many known
// items come along.
func LoadCase(ctx context.Context, st *store.Store, incidentID, target, question string) (*Case, error) {
	question = line(question, agent.MaxQuestion+4)
	if question == "" || len(question) > agent.MaxQuestion {
		return nil, fmt.Errorf("ask a question of 1 to %d characters", agent.MaxQuestion)
	}
	now := time.Now()
	c := &Case{Question: question}
	var inc incident.Incident
	switch {
	case (incidentID == "") == (target == ""):
		return nil, errors.New("name an incident or a host")
	case incidentID != "":
		found, err := FindIncident(ctx, st, incidentID)
		if err != nil {
			return nil, err
		}
		inc, c.Scope, c.incidentID = found, IncidentScope(found.ID), found.ID
	default:
		if _, err := st.HostByTarget(ctx, target); errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: no scanned host is named %q", ErrNoHostCase, target)
		} else if err != nil {
			return nil, err
		}
		found, err := HostCase(ctx, st, target)
		if err != nil && !errors.Is(err, ErrNoHostCase) {
			return nil, err
		}
		inc, c.Scope, c.target = found, HostScope(target), target
		inc.Hosts = []string{target}
	}
	c.Hosts = inc.Hosts
	if len(inc.Events) > 0 {
		// Without a case to look into, there is nothing to propose.
		c.inv, _ = NewInvestigation(ctx, st, c.incidentID, c.target)
	}
	add := func(r agent.CaseRecord) {
		r.ID = fmt.Sprintf("S%d", len(c.Records)+1)
		c.Records = append(c.Records, r)
	}
	known, err := knownPrograms(ctx, st, inc)
	if err != nil {
		return nil, err
	}
	c.addEvents(inc, known, add)
	if err := c.addResults(ctx, st, add); err != nil {
		return nil, err
	}
	if err := c.addItems(ctx, st, inc, add); err != nil {
		return nil, err
	}
	if err := c.addLogins(ctx, st, inc, add); err != nil {
		return nil, err
	}
	first := c.Hosts[:min(len(c.Hosts), maxCaseHosts)]
	roles := hostRoles(ctx, st, first)
	for _, t := range first {
		if roles[t] != "" {
			add(agent.CaseRecord{Host: t, Kind: "what the host is for", Text: line(roles[t], 300)})
		}
	}
	if c.NotChecked, err = GapsOn(ctx, st, c.Hosts, now); err != nil {
		return nil, err
	}
	hosts, err := st.AllHosts(ctx)
	if err != nil {
		return nil, err
	}
	for _, h := range hosts {
		c.allHosts = append(c.allHosts, h.Target)
	}
	data, _ := json.Marshal(c.Records)
	sum := sha256.Sum256(data)
	c.Key = hex.EncodeToString(sum[:8])
	return c, nil
}

func (c *Case) addEvents(inc incident.Incident, known map[string][]knownJob, add func(agent.CaseRecord)) {
	rows := inc.Rows()
	// The most serious first when not all fit.
	sort.SliceStable(rows, func(i, j int) bool { return incident.Rank(rows[i].Severity) > incident.Rank(rows[j].Severity) })
	for _, r := range rows[:min(len(rows), maxCaseEvents)] {
		kind := r.Severity + " alert"
		if r.Source == "change" {
			kind = "change waiting for review"
		}
		if r.Gone {
			kind += ", no longer seen"
		}
		detail := pairs(r.Evidence)
		if same := sameProgram(r.Evidence, known); same != "" {
			detail = same + "; " + detail
		}
		if len(r.Hosts) > 1 {
			detail = "on " + strings.Join(r.Hosts[:min(len(r.Hosts), 10)], ", ") + "; " + detail
		}
		add(agent.CaseRecord{Host: r.Target, Kind: kind, Time: r.Seen.UTC(), Text: line(r.Title, 300), Detail: clipText(detail, 1200)})
	}
}

// plainCommand is a command that only starts one program file. With anything
// a shell would act on, or a comment, the program in front could be cover.
var (
	plainCommand = regexp.MustCompile(`^(/[\w@%+.,/-]+)(\s[\w@%+.,:=/ -]*)?$`)
	plainSwitch  = regexp.MustCompile(`^--?[\w-]+$`)
	commonFolder = regexp.MustCompile(`^(/usr)?/s?bin/|^/dev/|^/proc/|^/tmp/|^/var/tmp/|/\.`)
)

// knownJob is an accepted job: what to call it, and the words after its program.
type knownJob struct {
	name string
	args []string
}

// knownPrograms maps the program files that accepted jobs on the case's hosts
// run to those jobs. "Is this ours?" often turns
// on it, and it is a fact, so no AI has to find it.
func knownPrograms(ctx context.Context, st *store.Store, inc incident.Incident) (map[string][]knownJob, error) {
	inCase := map[string]bool{}
	for _, e := range inc.Members() {
		inCase[e.Target+"\x00"+e.ItemKind+"\x00"+e.ItemKey] = true
	}
	out := map[string][]knownJob{}
	for _, target := range inc.Hosts[:min(len(inc.Hosts), maxCaseHosts)] {
		h, err := st.HostByTarget(ctx, target)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		items, err := st.Baseline(ctx, h.ID, store.StatusAccepted, baseline.KindCron)
		if err != nil {
			return nil, err
		}
		for _, it := range items {
			if inCase[target+"\x00"+it.Kind+"\x00"+it.Key] {
				continue
			}
			var data map[string]string
			_ = json.Unmarshal(it.Data, &data)
			if p, args := program(data); p != "" {
				out[p] = append(out[p], knownJob{changeNoun[it.Kind] + " " + line(it.Label, 160) + " on " + target, args})
			}
		}
	}
	return out, nil
}

// program is the program file a job starts, with the words after it.
func program(data map[string]string) (string, []string) {
	m := plainCommand.FindStringSubmatch(strings.TrimSpace(data["command"]))
	if m == nil || commonFolder.MatchString(m[1]) {
		return "", nil
	}
	return m[1], strings.Fields(m[2])
}

// sameProgram names a known job that does the same as this one. What a program
// is told matters as much as the program: /opt/venv/bin/python runs anything.
// So the known job must have every word of this one, plain switches aside.
func sameProgram(evidence map[string]string, known map[string][]knownJob) string {
	p, args := program(evidence)
	for _, k := range known[p] {
		if !slices.ContainsFunc(args, func(w string) bool { return !slices.Contains(k.args, w) && !plainSwitch.MatchString(w) }) {
			return agent.SameProgram + k.name
		}
	}
	return ""
}

func pairs(m map[string]string) string {
	var out []string
	for k, v := range m {
		if v != "" {
			out = append(out, line(k, 40)+": "+line(v, 400))
		}
	}
	slices.Sort(out)
	return strings.Join(out, "; ")
}

func (c *Case) addResults(ctx context.Context, st *store.Store, add func(agent.CaseRecord)) error {
	inv, err := LoadInvestigation(ctx, st, "", c.Scope)
	if err != nil || inv == nil {
		return err
	}
	var all []FollowResult
	for _, r := range inv.Rounds {
		all = append(all, r.Results...)
	}
	for _, x := range all[max(0, len(all)-maxCaseResults):] {
		detail := x.Output
		if x.Error != "" {
			detail = "could not run"
		}
		add(agent.CaseRecord{Host: x.Host, Kind: "check result", Time: x.RanAt.UTC(), Text: strings.TrimSpace(x.Title + " " + x.Arg), Detail: clipText(detail, 1500)})
	}
	return nil
}

// kindWords are words in a question that point at a kind of item.
var kindWords = map[string][]string{
	baseline.KindCron:       {"job", "jobs", "cron", "crontab", "schedule", "scheduled", "timer"},
	baseline.KindUnit:       {"service", "services", "unit", "daemon", "timer", "systemd"},
	baseline.KindUser:       {"account", "accounts", "user", "users"},
	baseline.KindSSHKey:     {"key", "keys"},
	baseline.KindListener:   {"port", "ports", "listen", "listening", "network"},
	baseline.KindProcessExe: {"program", "programs", "process", "processes", "running", "binary"},
	baseline.KindModule:     {"module", "modules", "kernel"},
	baseline.KindFile:       {"file", "files", "sudo", "startup", "profile"},
	baseline.KindSUID:       {"setuid", "suid"},
	baseline.KindContainer:  {"container", "containers", "pod", "pods", "kubernetes", "privileged"},
}

var plainWords = map[string]bool{}

func init() {
	for _, w := range strings.Fields("the and for was were are this that these those with from have has had can could would should our your its their what who when where why how did does done not but any all one new old just been being our may might mean normal here there host server incident alert real safe legit bad something someone") {
		plainWords[w] = true
	}
}

// questionWords are the words worth looking for in a host's items.
func questionWords(q string) []string {
	var out []string
	for _, w := range strings.FieldsFunc(strings.ToLower(q), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune("-_./", r)
	}) {
		w = strings.Trim(w, "-_.")
		if len(w) < 3 || plainWords[w] {
			continue
		}
		if len(w) > 4 && strings.HasSuffix(w, "s") {
			w = w[:len(w)-1]
		}
		if !slices.Contains(out, w) {
			out = append(out, w)
		}
	}
	return out
}

// addItems adds what the hosts are known to have that the question is about.
func (c *Case) addItems(ctx context.Context, st *store.Store, inc incident.Incident, add func(agent.CaseRecord)) error {
	words := questionWords(c.Question)
	inCase := map[string]bool{}
	for _, e := range inc.Members() {
		inCase[e.Target+"\x00"+e.ItemKind+"\x00"+e.ItemKey] = true
	}
	type hit struct {
		score int
		rec   agent.CaseRecord
	}
	var hits []hit
	for _, target := range c.Hosts[:min(len(c.Hosts), maxCaseHosts)] {
		h, err := st.HostByTarget(ctx, target)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		items, err := st.Baseline(ctx, h.ID, "", "")
		if err != nil {
			return err
		}
		times, err := st.ScanTimes(ctx, h.ID)
		if err != nil {
			return err
		}
		for _, it := range items {
			if it.Kind == baseline.KindFinding || inCase[target+"\x00"+it.Kind+"\x00"+it.Key] {
				continue
			}
			var data map[string]string
			_ = json.Unmarshal(it.Data, &data)
			detail := pairs(data)
			text := strings.ToLower(it.Label + " " + detail)
			score := 0
			for _, w := range words {
				if strings.Contains(text, w) {
					score += 3
				}
				if slices.Contains(kindWords[it.Kind], w) || slices.Contains(kindWords[it.Kind], w+"s") {
					score++
				}
			}
			if score == 0 {
				continue
			}
			noun := changeNoun[it.Kind]
			if noun == "" {
				noun = it.Kind
			}
			hits = append(hits, hit{score, agent.CaseRecord{Host: target, Kind: noun + ", " + it.Status, Time: times[it.FirstSeenScan], Text: line(it.Label, 300), Detail: clipText(detail, 600)}})
		}
	}
	slices.SortStableFunc(hits, func(a, b hit) int {
		return cmp.Or(cmp.Compare(b.score, a.score), cmp.Compare(a.rec.Host, b.rec.Host), cmp.Compare(a.rec.Kind+a.rec.Text, b.rec.Kind+b.rec.Text))
	})
	for _, x := range hits[:min(len(hits), maxCaseItems)] {
		add(x.rec)
	}
	return nil
}

// Related returns the records that share the most with the question, for when
// there is no usable answer from an AI.
func (c *Case) Related(most int) []agent.CaseRecord {
	words := questionWords(c.Question)
	score := func(r agent.CaseRecord) int {
		text, n := strings.ToLower(r.Kind+" "+r.Text+" "+r.Detail), 0
		for _, w := range words {
			if strings.Contains(text, w) {
				n++
			}
		}
		return n
	}
	out := slices.Clone(c.Records)
	slices.SortStableFunc(out, func(a, b agent.CaseRecord) int { return cmp.Compare(score(b), score(a)) })
	return out[:min(len(out), most)]
}

func (c *Case) addLogins(ctx context.Context, st *store.Store, inc incident.Incident, add func(agent.CaseRecord)) error {
	if len(inc.Events) == 0 {
		return nil
	}
	logins, err := IncidentLogins(ctx, st, inc)
	if err != nil {
		return err
	}
	n := 0
	for _, h := range logins {
		for _, l := range h.Logins {
			if n++; n > maxCaseLogins {
				return nil
			}
			var why []string
			for _, w := range l.Why {
				why = append(why, incident.LoginReasons[w])
			}
			detail := l.Method + ", " + count(l.Count, "time", "times")
			if l.Key != "" {
				detail += ", key " + l.Key
			}
			if len(why) > 0 {
				detail += "; " + strings.Join(why, ", ")
			}
			add(agent.CaseRecord{Host: h.Target, Kind: "SSH login", Time: l.Last.UTC(), Text: line(l.User+" from "+l.Address, 200), Detail: line(detail, 400)})
		}
	}
	return nil
}

func (c *Case) question(earlier []agent.Exchange, redact bool) agent.CaseQuestion {
	q := agent.CaseQuestion{Question: c.Question, Records: c.Records, Hosts: c.Hosts, AllHosts: c.allHosts, Earlier: earlier, NotChecked: c.NotChecked, Redact: redact}
	if c.inv != nil {
		q.Allowed = c.inv.Allowed
	}
	return q
}

func (c *Case) cited(ids []string) []agent.CaseRecord {
	out := []agent.CaseRecord{}
	for _, id := range ids {
		for _, r := range c.Records {
			if r.ID == id {
				out = append(out, r)
			}
		}
	}
	return out
}

// Ask has the AI answer the case's question.
func (c *Case) Ask(ctx context.Context, st *store.Store, p ai.Provider, redact bool) (*CaseAnswer, error) {
	history, err := CaseAnswers(ctx, st, c.Scope)
	if err != nil {
		return nil, err
	}
	var earlier []agent.Exchange
	for _, a := range history[:min(len(history), 2)] {
		earlier = append([]agent.Exchange{{Question: a.Question, Answer: a.Text}}, earlier...)
	}
	r, err := agent.AskCase(ctx, p, c.question(earlier, redact))
	if err != nil {
		return nil, err
	}
	out := &CaseAnswer{Question: c.Question, Text: r.Text, Model: p.Name(), Warning: r.Warning, At: time.Now().UTC(), Sources: c.cited(r.Sources), NotChecked: c.NotChecked}
	if c.inv != nil {
		// Only what the propose step would take is offered.
		have, err := LoadInvestigation(ctx, st, "", c.Scope)
		if err != nil {
			return nil, err
		}
		if have != nil {
			c.inv.Rounds, c.inv.Status = have.Rounds, have.Status
		}
		out.Checks, _ = c.inv.acceptWhy(r.Checks)
	}
	return out, nil
}

// CheckAnswer turns an assistant's answer into one that can be saved.
func (c *Case) CheckAnswer(text string, sources []string, by string) (*CaseAnswer, error) {
	known, err := agent.CheckCaseAnswer(text, sources, c.question(nil, false))
	if err != nil {
		return nil, fmt.Errorf("not saved: %w", err)
	}
	return &CaseAnswer{Question: c.Question, Text: text, Model: by, At: time.Now().UTC(), Sources: c.cited(known), NotChecked: c.NotChecked}, nil
}

// caseLog is what the activity log keeps as the input of an answer.
type caseLog struct {
	Scope    string `json:"scope"`
	Question string `json:"question"`
	Answer   string `json:"answer"`
}

// Logged returns the input and result to log for an answer.
func (c *Case) Logged(a *CaseAnswer) (input any, result any) {
	return caseLog{Scope: c.Scope, Question: a.Question, Answer: a.Text}, a
}

// Topic titles the questions on a case. An incident's own title can hold text
// from a host, so it is not used.
func (c *Case) Topic() string {
	if c.incidentID != "" {
		return "Incident " + c.incidentID[:min(len(c.incidentID), 8)]
	}
	return "Host " + c.target
}

// Record saves a built-in answer, or the error it ended in, to the activity
// log.
func (c *Case) Record(ctx context.Context, st *store.Store, a *CaseAnswer, askErr error, l AskLog) error {
	rec := store.Activity{Who: l.Who, Client: l.Client, Session: l.Session, Thread: c.Topic(), Question: c.Question, Tool: CaseAskTool}
	if askErr != nil {
		rec.Error = clipText(askErr.Error(), 500)
		rec.Input, _ = json.Marshal(caseLog{Scope: c.Scope, Question: c.Question})
	} else {
		in, res := c.Logged(a)
		rec.Input, _ = json.Marshal(in)
		rec.Result, _ = json.Marshal(res)
		rec.Summary = clipText(a.Text, 300)
	}
	_, err := st.LogActivity(context.WithoutCancel(ctx), rec)
	return err
}

// CaseAnswers lists the latest answers on a case, newest first.
func CaseAnswers(ctx context.Context, st *store.Store, scope string) ([]*CaseAnswer, error) {
	list, err := st.ActivityOf(ctx, []string{CaseAskTool, CaseSaveTool}, scope, maxCaseHistory)
	if err != nil {
		return nil, err
	}
	out := []*CaseAnswer{}
	for _, a := range list {
		full, err := st.ActivityByID(ctx, a.ID)
		if err != nil {
			return nil, err
		}
		var ans CaseAnswer
		if full == nil || json.Unmarshal(full.Result, &ans) != nil || ans.Text == "" {
			continue
		}
		out = append(out, &ans)
	}
	return out, nil
}
