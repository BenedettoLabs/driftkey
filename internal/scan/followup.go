package scan

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/incident"
	"github.com/BenedettoLabs/driftkey/internal/store"
	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// An investigation looks closer at an incident, or at one host's alerts,
// with follow-up checks. Each round, the checks are proposed (by the AI, or
// by fixed rules without one), a person approves some, Driftkey runs those
// over SSH, and the AI reads the results and may propose more.

// Investigation statuses.
const (
	InvProposing = "proposing" // asking for checks
	InvProposed  = "proposed"  // waiting for a person to approve checks
	InvRunning   = "running"
	InvAnalyzing = "analyzing"
	InvDone      = "done"
	InvFailed    = "failed"
)

// Limits.
const (
	MaxRounds        = 3
	MaxChecksAtOnce  = 8
	maxCheckOutput   = 16 << 10
	checkTimeout     = 45 * time.Second
	maxAllowedValues = 40
)

// FollowCheck is one proposed follow-up check.
type FollowCheck struct {
	Host  string `json:"host"`
	Check string `json:"check"`
	Arg   string `json:"arg,omitempty"`
	Title string `json:"title"`
	Why   string `json:"why"`
	// Command is the command line that will run, for the person approving.
	Command string `json:"command"`
	// By names the assistant that proposed it, when one did.
	By string `json:"by,omitempty"`
}

// FollowResult is a check that ran: an audit record of the command and its
// output.
type FollowResult struct {
	FollowCheck
	Output    string    `json:"output"`
	ExitCode  int       `json:"exit_code"`
	Error     string    `json:"error,omitempty"`
	Truncated bool      `json:"truncated,omitempty"`
	RanAt     time.Time `json:"ran_at"`
}

// Round is one cycle of propose, approve, run and read.
type Round struct {
	Proposed   []FollowCheck `json:"proposed"`
	ProposedBy string        `json:"proposed_by"` // a model name, or "rules"
	// Dropped counts proposals refused because they named something
	// Driftkey had not seen on the host, or a check that does not exist.
	Dropped int `json:"dropped,omitempty"`
	// ApprovedBy is who let these checks run.
	ApprovedBy string                `json:"approved_by,omitempty"`
	Results    []FollowResult        `json:"results"`
	Analysis   *agent.FollowAnalysis `json:"analysis,omitempty"`
}

// Investigation is a saved follow-up investigation.
type Investigation struct {
	ID       string            `json:"id"`
	Scope    string            `json:"scope"`
	Title    string            `json:"title"`
	Incident incident.Incident `json:"incident"`
	Rounds   []Round           `json:"rounds"`
	Status   string            `json:"status"`
	Error    string            `json:"error,omitempty"`
	// Allowed lists the argument values checks may take, per host and kind.
	Allowed map[string]map[string][]string `json:"allowed"`
	// Windows holds the hosts that run Windows, which get other commands.
	Windows   map[string]bool `json:"windows,omitempty"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
}

// IncidentScope and HostScope name what an investigation is about.
func IncidentScope(id string) string { return "incident:" + id }
func HostScope(target string) string { return "host:" + target }

// NewInvestigation starts an investigation of an incident, or of one host's
// alerts when target is set.
func NewInvestigation(ctx context.Context, st *store.Store, incidentID, target string) (*Investigation, error) {
	var inc incident.Incident
	var scope string
	switch {
	case incidentID != "":
		found, err := FindIncident(ctx, st, incidentID)
		if err != nil {
			return nil, err
		}
		inc, scope = found, IncidentScope(found.ID)
	case transport.IsImported(target):
		return nil, fmt.Errorf("%w, so no follow-up check can run on it", ErrImported)
	case target != "":
		sigs, _, err := Signals(ctx, st)
		if err != nil {
			return nil, err
		}
		// A host's own case: its detections, and changes since the
		// baseline or that matter on their own.
		var keep []incident.Signal
		for _, s := range sigs {
			if s.Target == target && (s.Source == "finding" || !s.Baseline || incident.Rank(s.Severity) >= incident.Rank("high")) {
				keep = append(keep, s)
			}
		}
		sort.SliceStable(keep, func(a, b int) bool { return keep[a].Seen.Before(keep[b].Seen) })
		inc, scope = incident.ForHost(target, keep), HostScope(target)
		if len(inc.Events) == 0 {
			return nil, errors.New("this host has no alerts or new changes to look into")
		}
	default:
		return nil, errors.New("name an incident or a host")
	}
	// Nothing can run on an imported host, so none is offered for it.
	windows := windowsHosts(ctx, st, inc.Hosts)
	allowed := allowedArgs(inc, windows)
	for _, h := range inc.Hosts {
		if transport.IsImported(h) {
			delete(allowed, h)
		}
	}
	if !slices.ContainsFunc(inc.Hosts, func(h string) bool { return !transport.IsImported(h) }) {
		return nil, fmt.Errorf("%w, so no follow-up check can run on it", ErrImported)
	}
	var b [12]byte
	_, _ = rand.Read(b[:])
	now := time.Now().UTC()
	return &Investigation{
		ID: hex.EncodeToString(b[:]), Scope: scope, Title: inc.Title, Incident: inc,
		Rounds: []Round{}, Status: InvProposing, Allowed: allowed, Windows: windows, CreatedAt: now, UpdatedAt: now,
	}, nil
}

// Save stores the investigation.
func (inv *Investigation) Save(ctx context.Context, st *store.Store) error {
	inv.UpdatedAt = time.Now().UTC()
	data, err := json.Marshal(inv)
	if err != nil {
		return err
	}
	return st.SaveInvestigation(ctx, inv.ID, inv.Scope, data)
}

// LoadInvestigation reads a saved investigation by ID, or the newest of a
// scope when id is empty. It returns nil when there is none.
func LoadInvestigation(ctx context.Context, st *store.Store, id, scope string) (*Investigation, error) {
	var data json.RawMessage
	var err error
	if id != "" {
		data, err = st.Investigation(ctx, id)
	} else {
		data, err = st.LatestInvestigation(ctx, scope)
	}
	if err != nil || data == nil {
		return nil, err
	}
	var inv Investigation
	if err := json.Unmarshal(data, &inv); err != nil {
		return nil, errors.New("the saved investigation could not be read")
	}
	return &inv, nil
}

func (inv *Investigation) input(ctx context.Context, st *store.Store, redact bool, maxChecks int) agent.FollowInput {
	// A failed read leaves the gaps out rather than stopping the step.
	gaps, _ := GapsOn(ctx, st, inv.Incident.Hosts, time.Now())
	return agent.FollowInput{Incident: inv.Incident, Allowed: inv.Allowed, Roles: hostRoles(ctx, st, inv.Incident.Hosts), Redact: redact, MaxChecks: maxChecks, NotChecked: gaps}
}

// Propose asks for the first round of checks: from the AI when p is set,
// otherwise from fixed rules.
func (inv *Investigation) Propose(ctx context.Context, st *store.Store, p ai.Provider, redact bool) error {
	var props []agent.CheckProposal
	by := "rules"
	if p != nil {
		var err error
		props, err = agent.ProposeChecks(ctx, p, inv.input(ctx, st, redact, MaxChecksAtOnce))
		if err != nil {
			return err
		}
		by = p.Name()
	} else {
		props = ruleProposals(inv.Incident, inv.Allowed, inv.Windows)
	}
	checks, dropped := inv.accept(props)
	inv.Rounds = append(inv.Rounds, Round{Proposed: checks, ProposedBy: by, Dropped: dropped, Results: []FollowResult{}})
	inv.Status = InvProposed
	if len(checks) == 0 {
		inv.Status = InvDone
		inv.Error = "No useful follow-up checks were found for this case."
	}
	return nil
}

// accept keeps the proposals that name a real check, a host of the case and
// an argument Driftkey saw on that host, and that have not run before.
func (inv *Investigation) accept(props []agent.CheckProposal) ([]FollowCheck, int) {
	out, rej := inv.acceptWhy(props)
	return out, len(rej)
}

// Rejected is a proposed check Driftkey would not offer, and why.
type Rejected struct {
	Check  string `json:"check"`
	Host   string `json:"host"`
	Arg    string `json:"arg,omitempty"`
	Reason string `json:"reason"`
}

func (inv *Investigation) acceptWhy(props []agent.CheckProposal) ([]FollowCheck, []Rejected) {
	done := map[string]bool{}
	for _, r := range inv.Rounds {
		for _, x := range r.Results {
			done[x.Host+"\x00"+x.Check+"\x00"+x.Arg] = true
		}
	}
	hosts := map[string]bool{}
	for _, h := range inv.Incident.Hosts {
		hosts[h] = true
	}
	// Checks already waiting count toward the limit and are not repeated.
	room := MaxChecksAtOnce
	if w := inv.waiting(); w != nil {
		for _, x := range w.Proposed {
			done[x.Host+"\x00"+x.Check+"\x00"+x.Arg] = true
		}
		room -= len(w.Proposed)
	}
	out := []FollowCheck{}
	var rej []Rejected
	for _, p := range props {
		k := p.Host + "\x00" + p.Check + "\x00" + p.Arg
		spec, ok := transport.FollowUpSpecByID(p.Check)
		reason := ""
		switch {
		case !ok:
			reason = "no such check"
		case !hosts[p.Host]:
			reason = "that host is not part of this case"
		case transport.IsImported(p.Host):
			reason = ErrImported.Error() + ", so no check can run on it"
		case done[k]:
			reason = "already proposed or run"
		case len(out) >= room:
			reason = fmt.Sprintf("at most %d checks can wait at once", MaxChecksAtOnce)
		case spec.Arg != transport.ArgNone && !contains(inv.Allowed[p.Host][spec.Arg], p.Arg):
			reason = "Driftkey has not seen that " + spec.Arg + " on this host in the case"
		}
		var cmd transport.Command
		if reason == "" {
			var err error
			if cmd, err = transport.FollowUpOn(inv.Windows[p.Host], p.Check, p.Arg); err != nil {
				reason = err.Error()
			}
		}
		if reason != "" {
			rej = append(rej, Rejected{Check: p.Check, Host: p.Host, Arg: p.Arg, Reason: reason})
			continue
		}
		done[k] = true
		out = append(out, FollowCheck{Host: p.Host, Check: p.Check, Arg: p.Arg, Title: spec.Title, Why: p.Why, Command: cmd.String()})
	}
	return out, rej
}

// ErrCaseBusy means the case is in the middle of a step.
var ErrCaseBusy = errors.New("this case has checks being chosen, run or read right now; try again in a minute")

// maxKeptRounds bounds how long one investigation grows before an assistant's
// next proposal starts a fresh one.
const maxKeptRounds = 10

// ProposeForAssistant adds checks an AI assistant proposed to a case. Checks
// already waiting are joined; after a finished round they form the next one,
// so earlier results stay in view. Otherwise a new investigation starts.
// Nothing runs: a person approves them in the dashboard, and only checks
// Driftkey would offer are kept. It returns the checks it added.
func ProposeForAssistant(ctx context.Context, st *store.Store, incidentID, target string, props []agent.CheckProposal, by string) (*Investigation, []FollowCheck, []Rejected, error) {
	inv, err := NewInvestigation(ctx, st, incidentID, target)
	if err != nil {
		return nil, nil, nil, err
	}
	prev, err := LoadInvestigation(ctx, st, "", inv.Scope)
	if err != nil {
		return nil, nil, nil, err
	}
	if prev != nil {
		switch prev.Status {
		case InvProposed, InvDone:
			if prev.Status == InvProposed || len(prev.Rounds) < maxKeptRounds {
				prev.addAllowed(inv.Allowed)
				prev.Incident, prev.Title, prev.Windows = inv.Incident, inv.Title, inv.Windows
				inv = prev
			}
		case InvFailed:
		default:
			return nil, nil, nil, ErrCaseBusy
		}
	}
	checks, rej := inv.acceptWhy(props)
	if len(checks) == 0 {
		return nil, nil, rej, errors.New("none of the proposed checks can be offered")
	}
	for i := range checks {
		checks[i].By = by
	}
	if w := inv.waiting(); w != nil {
		w.Proposed = append(w.Proposed, checks...)
		w.Dropped += len(rej)
	} else {
		inv.Rounds = append(inv.Rounds, Round{Proposed: checks, ProposedBy: by, Dropped: len(rej), Results: []FollowResult{}})
	}
	inv.Status, inv.Error = InvProposed, ""
	if err := inv.Save(ctx, st); err != nil {
		return nil, nil, nil, err
	}
	return inv, checks, rej, nil
}

// waiting is the round whose checks nobody has run yet, if there is one.
func (inv *Investigation) waiting() *Round {
	if inv.Status != InvProposed || len(inv.Rounds) == 0 {
		return nil
	}
	if r := &inv.Rounds[len(inv.Rounds)-1]; len(r.Results) == 0 {
		return r
	}
	return nil
}

// addAllowed keeps what earlier results revealed and adds what the case
// shows now.
func (inv *Investigation) addAllowed(now map[string]map[string][]string) {
	if inv.Allowed == nil {
		inv.Allowed = map[string]map[string][]string{}
	}
	for host, kinds := range now {
		if inv.Allowed[host] == nil {
			inv.Allowed[host] = map[string][]string{}
		}
		for kind, values := range kinds {
			for _, v := range values {
				if !contains(inv.Allowed[host][kind], v) {
					inv.Allowed[host][kind] = append(inv.Allowed[host][kind], v)
				}
			}
		}
	}
}

// CheckOptions lists, per host of a case, the arguments a follow-up check
// may take: the values Driftkey saw there.
func CheckOptions(ctx context.Context, st *store.Store, incidentID, target string) (*Investigation, error) {
	return NewInvestigation(ctx, st, incidentID, target)
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// Runner runs follow-up commands on one host.
type Runner func(ctx context.Context, host string, cmds []transport.Command) ([]transport.Result, []error)

// SSHRunner runs follow-up commands over SSH, or directly when the host is
// this computer. It trusts only host keys that
// are already pinned: a follow-up never meets a host for the first time.
func SSHRunner(cfg *config.Config, st *store.Store, sshConfigs []string) Runner {
	return func(ctx context.Context, host string, cmds []transport.Command) ([]transport.Result, []error) {
		res := make([]transport.Result, len(cmds))
		errs := make([]error, len(cmds))
		fail := func(err error) ([]transport.Result, []error) {
			for i := range errs {
				errs[i] = err
			}
			return res, errs
		}
		t, _, err := Open(ctx, cfg, st, host, sshConfigs, transport.SSHOptions{
			Approve: func(string, ssh.PublicKey) bool { return false },
		})
		if err != nil {
			return fail(err)
		}
		defer t.Close()
		for i, c := range cmds {
			cctx, cancel := context.WithTimeout(ctx, checkTimeout)
			res[i], errs[i] = t.Run(cctx, c)
			cancel()
		}
		return res, errs
	}
}

// Run runs the approved checks of the current round. approve holds indexes
// into its proposals.
func (inv *Investigation) Run(ctx context.Context, run Runner, approve []int) error {
	if inv.Status != InvProposed || len(inv.Rounds) == 0 {
		return errors.New("this investigation has no checks waiting for approval")
	}
	r := &inv.Rounds[len(inv.Rounds)-1]
	picked := map[int]bool{}
	for _, i := range approve {
		if i >= 0 && i < len(r.Proposed) {
			picked[i] = true
		}
	}
	if len(picked) == 0 {
		return errors.New("approve at least one check")
	}
	r.ApprovedBy = store.Actor(ctx)
	byHost := map[string][]int{}
	var order []string
	for i := range r.Proposed {
		if !picked[i] {
			continue
		}
		h := r.Proposed[i].Host
		if byHost[h] == nil {
			order = append(order, h)
		}
		byHost[h] = append(byHost[h], i)
	}
	for _, h := range order {
		var cmds []transport.Command
		var which []int
		for _, i := range byHost[h] {
			c, err := transport.FollowUpOn(inv.Windows[h], r.Proposed[i].Check, r.Proposed[i].Arg)
			if err != nil {
				r.Results = append(r.Results, FollowResult{FollowCheck: r.Proposed[i], Error: err.Error(), RanAt: time.Now().UTC()})
				continue
			}
			cmds = append(cmds, c)
			which = append(which, i)
		}
		res, errs := run(ctx, h, cmds)
		for j, i := range which {
			fr := FollowResult{FollowCheck: r.Proposed[i], RanAt: time.Now().UTC()}
			if j < len(res) {
				out := res[j].Stdout
				if len(res[j].Stderr) > 0 {
					out = append(append(out, '\n'), res[j].Stderr...)
				}
				fr.Output, fr.Truncated = cleanOutput(out)
				fr.Truncated = fr.Truncated || res[j].Truncated
				fr.ExitCode = res[j].ExitCode
			}
			if j < len(errs) && errs[j] != nil {
				fr.Error = errs[j].Error()
			}
			r.Results = append(r.Results, fr)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	inv.Status = InvAnalyzing
	inv.learn(r.Results)
	return nil
}

// cleanOutput keeps output readable and bounded: valid UTF-8, no control
// characters but newlines and tabs.
func cleanOutput(b []byte) (string, bool) {
	cut := len(b) > maxCheckOutput
	if cut {
		b = b[:maxCheckOutput]
	}
	s := strings.ToValidUTF8(string(b), "?")
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return ' '
		}
		return r
	}, s)
	for cut && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return strings.TrimRight(s, "\n "), cut
}

// Analyze asks the AI what the latest results show. Without AI the
// investigation ends with the results alone.
func (inv *Investigation) Analyze(ctx context.Context, st *store.Store, p ai.Provider, redact bool) error {
	if p == nil {
		inv.Status = InvDone
		return nil
	}
	var results []agent.CheckResult
	for _, r := range inv.Rounds {
		for _, x := range r.Results {
			results = append(results, agent.CheckResult{Check: x.Check, Host: x.Host, Arg: x.Arg, Output: x.Output, ExitCode: x.ExitCode, Error: x.Error})
		}
	}
	more := 4
	if len(inv.Rounds) >= MaxRounds {
		more = 0
	}
	a, err := agent.AnalyzeChecks(ctx, p, inv.input(ctx, st, redact, more), results)
	if err != nil {
		return err
	}
	// Notes index all results; keep each with the round it belongs to.
	cur := &inv.Rounds[len(inv.Rounds)-1]
	first := len(results) - len(cur.Results)
	var notes []agent.ResultNote
	for _, n := range a.Notes {
		if n.Result >= first {
			notes = append(notes, agent.ResultNote{Result: n.Result - first, Meaning: n.Meaning})
		}
	}
	a.Notes = notes
	checks, dropped := inv.accept(a.More)
	a.More = nil
	cur.Analysis = a
	inv.Status = InvDone
	if len(checks) > 0 && more > 0 {
		inv.Rounds = append(inv.Rounds, Round{Proposed: checks, ProposedBy: p.Name(), Dropped: dropped, Results: []FollowResult{}})
		inv.Status = InvProposed
	}
	return nil
}

// allowedArgs collects, per host, the values follow-up checks may take:
// paths, directories, processes, accounts and units that Driftkey itself
// saw in the case's evidence.
func allowedArgs(inc incident.Incident, windows map[string]bool) map[string]map[string][]string {
	out := map[string]map[string][]string{}
	for _, e := range inc.Events {
		add := addFor(out, e.Target, windows[e.Target])
		if windows[e.Target] {
			winAllowed(add, e)
			continue
		}
		ev := e.Evidence
		// A path inside a container is another file on the host.
		inside := ev["container"] != "" || ev["image"] != "" && ev["exe"] != ""
		for _, k := range []string{"exe", "script", "parent_exe", "file", "path", "source", "home"} {
			if inside {
				break
			}
			p := strings.TrimSuffix(ev[k], " (deleted)")
			add(transport.ArgPath, p)
			add(transport.ArgDir, parentDir(p))
		}
		if !inside {
			add(transport.ArgDir, ev["cwd"])
		}
		add(transport.ArgDir, ev["home"])
		for _, k := range []string{"cmdline", "parent_cmdline", "command", "exec_start", "entries"} {
			if inside {
				break
			}
			for _, m := range absPathRe.FindAllStringSubmatch(ev[k], 10) {
				add(transport.ArgPath, m[1])
				add(transport.ArgDir, parentDir(m[1]))
			}
		}
		for _, k := range []string{"pid", "ppid", "parent_pid"} {
			if ev[k] != "1" && ev[k] != "0" {
				add(transport.ArgPID, ev[k])
			}
		}
		add(transport.ArgUser, ev["user"])
		if e.ItemKind == "user" || e.Source == "change" && e.Kind == "user" {
			add(transport.ArgUser, ev["name"])
		}
		if e.ItemKind == "unit" || e.Source == "change" && e.Kind == "unit" {
			add(transport.ArgUnit, ev["name"])
		}
		for _, k := range []string{"path", "file"} {
			if strings.Contains(ev[k], "/systemd/") {
				add(transport.ArgUnit, path.Base(ev[k]))
			}
		}
	}
	return out
}

var absPathRe = regexp.MustCompile(`(?:^|[\s'"=:;|&(<>])(/[^\s'";|&<>()]{1,500})`)

func parentDir(p string) string {
	if !strings.HasPrefix(p, "/") {
		return ""
	}
	d := path.Dir(p)
	if d == "/" {
		return ""
	}
	return d
}

// addFor returns a function that adds a valid, new value of a kind for a
// host, up to maxAllowedValues per kind.
func addFor(out map[string]map[string][]string, host string, windows bool) func(kind, v string) {
	if out[host] == nil {
		out[host] = map[string][]string{}
	}
	m := out[host]
	return func(kind, v string) {
		if v == "" || len(m[kind]) >= maxAllowedValues || contains(m[kind], v) {
			return
		}
		probe := transport.FollowUpSpec{ID: "probe", Arg: kind}
		if transport.ValidArgOn(windows, probe, v) != nil {
			return
		}
		m[kind] = append(m[kind], v)
	}
}

// learn adds values the results revealed (a parent process, a file in a
// listed directory, a link's target), so a later round can follow them.
func (inv *Investigation) learn(results []FollowResult) {
	for _, r := range results {
		add := addFor(inv.Allowed, r.Host, inv.Windows[r.Host])
		if inv.Windows[r.Host] {
			winLearn(add, r)
			continue
		}
		inside := strings.Contains(r.Output, "\n"+transport.OtherRoot)
		for _, line := range strings.Split(r.Output, "\n") {
			switch r.Check {
			case "process_detail":
				if v, ok := strings.CutPrefix(line, "parent: "); ok {
					f := strings.Fields(v)
					if len(f) > 0 && f[0] != "1" {
						add(transport.ArgPID, f[0])
					}
					if len(f) > 2 {
						add(transport.ArgPath, f[len(f)-1])
					}
				}
				if v, ok := strings.CutPrefix(line, "exe: "); ok && !inside {
					add(transport.ArgPath, strings.TrimSuffix(v, " (deleted)"))
				}
				if v, ok := strings.CutPrefix(line, "cwd: "); ok && !inside {
					add(transport.ArgDir, v)
				}
			case "dir_list":
				f := strings.Fields(line)
				if len(f) < 8 || strings.HasPrefix(line, "total") {
					continue
				}
				name := f[len(f)-1]
				if i := strings.Index(line, " -> "); i >= 0 {
					rest := strings.Fields(line[:i])
					name = rest[len(rest)-1]
				}
				if name == "." || name == ".." || strings.Contains(name, "/") {
					continue
				}
				p := strings.TrimSuffix(r.Arg, "/") + "/" + name
				if strings.HasPrefix(line, "d") {
					add(transport.ArgDir, p)
				} else {
					add(transport.ArgPath, p)
				}
			case "file_info":
				if v, ok := strings.CutPrefix(line, "link to: "); ok && strings.HasPrefix(v, "/") {
					add(transport.ArgPath, v)
				}
			case "user_info":
				if v, ok := strings.CutPrefix(line, "home: "); ok {
					add(transport.ArgDir, v)
				}
			}
		}
	}
}

// ruleProposals picks checks without AI: the obvious closer look at each
// kind of event.
func ruleProposals(inc incident.Incident, allowed map[string]map[string][]string, windows map[string]bool) []agent.CheckProposal {
	var out []agent.CheckProposal
	seen := map[string]bool{}
	add := func(host, check, arg, why string) {
		k := host + "\x00" + check + "\x00" + arg
		if seen[k] || len(out) >= MaxChecksAtOnce {
			return
		}
		spec, _ := transport.FollowUpSpecByID(check)
		if spec.Arg != transport.ArgNone && !contains(allowed[host][spec.Arg], arg) {
			return
		}
		if _, err := transport.FollowUpOn(windows[host], check, arg); err != nil {
			return
		}
		seen[k] = true
		out = append(out, agent.CheckProposal{Check: check, Host: host, Arg: arg, Why: why})
	}
	rows := inc.Rows()
	sort.SliceStable(rows, func(a, b int) bool { return incident.Rank(rows[a].Severity) > incident.Rank(rows[b].Severity) })
	for _, r := range rows {
		ev := r.Evidence
		h := r.Target
		if windows[h] {
			winRules(r, add)
			continue
		}
		exe := strings.TrimSuffix(ev["exe"], " (deleted)")
		switch {
		case r.Source == "finding" && ev["pid"] != "":
			add(h, "process_detail", ev["pid"], "Shows what started this process and what it has open.")
			if ev["connection"] != "" || strings.HasPrefix(r.Kind, "P5") {
				add(h, "process_connections", ev["pid"], "Shows who the process is talking to.")
			}
			if script := ev["script"]; script != "" {
				add(h, "file_info", script, "Shows when the script changed and who owns it.")
				add(h, "file_head", script, "Shows what the script does.")
				break // the program is an ordinary interpreter
			}
			add(h, "file_info", exe, "Shows whether the program file is still there, its hash, and who owns it.")
			add(h, "package_owner", exe, "A program no package owns was put there by hand.")
		case r.Source == "change" && r.Kind == "sshkey":
			add(h, "user_logins", ev["user"], "Shows whether someone has logged in as this account, and from where.")
			add(h, "ssh_log", "", "Shows recent SSH logins and which keys they used.")
		case r.Source == "change" && r.Kind == "user":
			add(h, "user_info", ev["name"], "Shows the new account's groups and home directory.")
			add(h, "user_logins", ev["name"], "Shows whether the new account has been used.")
		case r.Source == "change" && r.Kind == "unit":
			add(h, "unit_status", ev["name"], "Shows whether the service runs, and what it starts.")
		case r.Source == "change" && r.Kind == "cron":
			add(h, "file_head", ev["source"], "Shows the whole file the scheduled job is in.")
		case ev["file"] != "" || ev["path"] != "":
			p := ev["file"]
			if p == "" {
				p = ev["path"]
			}
			add(h, "file_info", p, "Shows when the file changed and who owns it.")
			add(h, "file_head", p, "Shows what the file contains.")
		}
	}
	return out
}

// String names an investigation for logs.
func (inv *Investigation) String() string {
	return fmt.Sprintf("investigation %s of %s (%s, %d rounds)", inv.ID, inv.Scope, inv.Status, len(inv.Rounds))
}
