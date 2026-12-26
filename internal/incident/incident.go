// Package incident links alerts and unreviewed changes across hosts into
// incidents, by the clues they share: the same file hash, SSH key, remote
// address, program path or account. It is deterministic and needs no AI; an
// AI may later tell the story of an incident, but never decides what is in
// it.
//
// Everything here comes from scanned hosts and is attacker-controllable, so
// clue values are capped and never trusted as anything but text.
package incident

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/baseline"
	"github.com/BenedettoLabs/driftkey/internal/checks"
)

// Limits.
const (
	MaxSignals   = 50000 // signals read; the rest are ignored
	MaxEvents    = 200   // events kept per incident
	MaxIncidents = 200
	maxClue      = 300 // characters per clue value
	// Window is how close in time an unlinked alert on an involved host must
	// be to join an incident.
	Window = 24 * time.Hour
)

// Clue types, strongest first.
const (
	ClueSSHKey  = "ssh_key"
	ClueSHA256  = "sha256"
	ClueAddress = "address"
	ClueProgram = "program"
	ClueFile    = "file"
	ClueAccount = "account"
)

var clueRank = map[string]int{ClueSSHKey: 0, ClueSHA256: 1, ClueAddress: 2, ClueProgram: 3, ClueFile: 4, ClueAccount: 5}

// Signal is one alert or unreviewed change on one host.
type Signal struct {
	Target   string `json:"target"`
	Hostname string `json:"hostname,omitempty"`
	// Source is "finding" for a detection, "change" for a baseline item.
	Source    string            `json:"source"`
	Kind      string            `json:"kind"` // check ID, or item kind
	Key       string            `json:"key"`
	Title     string            `json:"title"`
	Severity  string            `json:"severity"`
	Technique string            `json:"technique,omitempty"`
	Seen      time.Time         `json:"seen"`
	Evidence  map[string]string `json:"evidence,omitempty"`
	// Baseline marks a signal from the host's first scan: it was there
	// before Driftkey looked, so its time says nothing about when it
	// happened.
	Baseline bool `json:"baseline,omitempty"`
	// ItemKind and ItemKey name the baseline item behind the signal. A
	// detection and the new item it is about are one thing.
	ItemKind string `json:"item_kind,omitempty"`
	ItemKey  string `json:"item_key,omitempty"`
	// Gone marks something the latest scan of its host no longer saw.
	Gone bool `json:"gone,omitempty"`
	// Case and Order are the open incident the signal was last part of and
	// its place in it, so an incident keeps its ID and order as it changes.
	Case  string `json:"case,omitempty"`
	Order int    `json:"order,omitempty"`
}

// Thing identifies what a signal is about on its host.
func (s Signal) Thing() string {
	if s.ItemKind != "" && s.ItemKey != "" {
		return s.Target + "\x00" + s.ItemKind + "\x00" + s.ItemKey
	}
	return s.Target + "\x00" + s.Source + "\x00" + s.Kind + "\x00" + s.Key
}

// notable reports a signal that can start an incident: anything serious,
// or a change that appeared after the baseline.
func notable(s Signal) bool {
	return Rank(s.Severity) >= Rank("high") || (!s.Baseline && Rank(s.Severity) >= Rank("medium"))
}

// Clue is a value two signals can share.
type Clue struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// Link is a clue that joins signals of an incident.
type Link struct {
	Clue
	Hosts   int `json:"hosts"`
	Signals int `json:"signals"`
}

// Event is a signal in an incident.
type Event struct {
	Signal
	// Clues are the links this event shares with others. Empty means it
	// joined because it is on an involved host at about the same time.
	Clues []Clue `json:"clues,omitempty"`
	// New marks a detection of something that is also new since the
	// baseline.
	New bool `json:"new,omitempty"`
}

// Incident is a set of linked signals.
type Incident struct {
	ID         string    `json:"id"`
	Title      string    `json:"title"`
	Severity   string    `json:"severity"`
	Hosts      []string  `json:"hosts"`
	Start      time.Time `json:"start"`
	End        time.Time `json:"end"`
	Techniques []string  `json:"techniques"`
	Links      []Link    `json:"links"`
	Events     []Event   `json:"events"`
	// Omitted counts events left out past MaxEvents.
	Omitted int `json:"omitted,omitempty"`
	// rest holds those events: not shown, but still part of the incident.
	rest []Event
}

// Members returns every event of the incident, those past MaxEvents too.
// What changes or checks an incident uses this; Events is for display.
func (inc Incident) Members() []Event {
	return append(inc.Events[:len(inc.Events):len(inc.Events)], inc.rest...)
}

var sevRank = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

// Rank orders severities; unknown ones rank as info.
func Rank(s string) int { return sevRank[s] }

// ChangeSeverity is how much a new, unreviewed item of a kind matters when
// it shows up together with others. Held marks one a scan held as
// suspicious, or that the analyst marked.
func ChangeSeverity(kind string, data map[string]string, held bool) string {
	if held {
		return "high"
	}
	switch kind {
	case "sshkey", "cron", "module", "suid", "file", "container":
		return "medium"
	case "user":
		if sh := data["shell"]; sh != "" && !strings.HasSuffix(sh, "nologin") && !strings.HasSuffix(sh, "/false") {
			return "medium"
		}
	}
	return "low"
}

// systemDirs hold programs a package manager installs. A program path there
// is shared by every host and says nothing.
var systemDirs = []string{"/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/", "/snap/", "/nix/store/"}

// oddPath reports a path in a place attackers favor: temporary or shared
// memory directories, or with a hidden component.
func oddPath(p string) bool {
	if !strings.HasPrefix(p, "/") {
		return false
	}
	for _, d := range []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/dev/"} {
		if strings.HasPrefix(p, d) {
			return true
		}
	}
	for _, part := range strings.Split(p, "/") {
		if strings.HasPrefix(part, ".") && part != "." && part != ".." && !usualDot[part] {
			return true
		}
	}
	return false
}

// usualDot are hidden names every home directory has; they say nothing.
var usualDot = map[string]bool{
	".ssh": true, ".config": true, ".cache": true, ".local": true, ".profile": true, ".bashrc": true,
	".bash_profile": true, ".bash_login": true, ".bash_logout": true, ".bash_aliases": true, ".zshrc": true, ".zprofile": true,
	".gnupg": true, ".well-known": true, ".npm": true, ".git": true,
}

func systemPath(p string) bool {
	for _, d := range systemDirs {
		if strings.HasPrefix(p, d) {
			return true
		}
	}
	return false
}

var (
	ipv4Re = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	urlRe  = regexp.MustCompile(`(?i)\b(?:https?|ftp)://([a-z0-9.\-]{1,253})`)
	pathRe = regexp.MustCompile(`(?:/tmp|/var/tmp|/dev/shm)/[^\s'";|&<>]+`)
)

// emptySHA is the hash of no bytes.
const emptySHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// Clues returns what a signal can be linked by.
func Clues(s Signal) []Clue {
	seen := map[Clue]bool{}
	var out []Clue
	add := func(t, v string) {
		v = strings.TrimSpace(v)
		if v == "" || len(v) > maxClue {
			return
		}
		c := Clue{t, v}
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	addAddr := func(v string) {
		ip := net.ParseIP(v)
		if ip == nil {
			// A host name from a URL.
			if strings.Contains(v, ".") && v != "localhost" {
				add(ClueAddress, strings.ToLower(v))
			}
			return
		}
		if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
			return
		}
		add(ClueAddress, ip.String())
	}
	text := func(v string) {
		for _, m := range ipv4Re.FindAllString(v, 8) {
			addAddr(m)
		}
		for _, m := range urlRe.FindAllStringSubmatch(v, 8) {
			addAddr(m[1])
		}
		for _, m := range pathRe.FindAllString(v, 8) {
			add(ClueFile, m)
		}
	}
	program := func(p string) {
		p = strings.TrimSuffix(p, " (deleted)")
		switch {
		case oddPath(p):
			// The same path a cron line or a command names.
			add(ClueFile, p)
		case p != "" && !systemPath(p):
			add(ClueProgram, p)
		}
	}
	file := func(p string) {
		if oddPath(p) {
			add(ClueFile, p)
		}
	}
	ev := s.Evidence
	// Every host of a distribution has the same copy of its programs, so
	// a hash of one links only when the finding is serious.
	stock := systemPath(ev["exe"]) || systemPath(ev["path"]) || systemPath(ev["file"])
	if h := strings.ToLower(ev["sha256"]); len(h) == 64 && h != emptySHA && ev["same_as"] == "" && (!stock || Rank(s.Severity) >= Rank("high")) {
		add(ClueSHA256, h)
	}
	switch s.Source {
	case "finding":
		program(ev["exe"])
		program(ev["parent_exe"])
		file(ev["script"])
		file(ev["file"])
		file(ev["path"])
		file(ev["cwd"])
		if c := ev["connection"]; c != "" {
			if i := strings.Index(c, "-> "); i >= 0 {
				peer := c[i+3:]
				if j := strings.Index(peer, " "); j >= 0 {
					peer = peer[:j]
				}
				if host, _, err := net.SplitHostPort(peer); err == nil {
					addAddr(host)
				}
			}
		}
		if s.Kind == "L1" {
			addAddr(ev["address"])
		}
		text(ev["cmdline"])
		text(ev["parent_cmdline"])
		text(ev["entries"])
	case "change":
		switch s.Kind {
		case "sshkey":
			add(ClueSSHKey, ev["fingerprint"])
		case "user":
			add(ClueAccount, ev["name"])
		case "cron":
			text(ev["command"])
		case "process_exe":
			program(ev["exe"])
		case "file", "suid":
			file(ev["path"])
		case "listener":
			program(ev["exe"])
		case "unit":
			text(ev["exec_start"])
			if f := strings.Fields(ev["exec_start"]); len(f) > 0 {
				program(strings.TrimLeft(f[0], "-@!+:"))
			}
		}
	}
	return out
}

// Widespread reports whether a clue on hosts of a fleet of scanned hosts
// is too common to link by: the same new account or key on most of a fleet
// is almost always a planned rollout, and linking by it would make the
// whole fleet one incident.
func Widespread(hosts, fleet int) bool {
	return fleet >= minFleet && hosts*2 > fleet
}

// minFleet is the smallest fleet where a clue can be too common to link by.
const minFleet = 10

// Build links signals into incidents, most serious first. Fleet is the
// number of scanned hosts. It also returns the clues it did not link by
// because they are on most of the fleet.
func Build(signals []Signal, fleet int) ([]Incident, []Link) {
	if len(signals) > MaxSignals {
		signals = signals[:MaxSignals]
	}
	n := len(signals)
	parent := make([]int, n)
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(i int) int {
		for parent[i] != i {
			parent[i] = parent[parent[i]]
			i = parent[i]
		}
		return i
	}
	union := func(a, b int) {
		if ra, rb := find(a), find(b); ra != rb {
			parent[rb] = ra
		}
	}
	clues := make([][]Clue, n)
	byClue := map[Clue][]int{}
	for i, s := range signals {
		clues[i] = Clues(s)
		for _, c := range clues[i] {
			byClue[c] = append(byClue[c], i)
		}
	}
	// A detection and its baseline item stay together.
	sameThing := map[string]int{}
	clued := map[string]bool{}
	for i, s := range signals {
		if j, ok := sameThing[s.Thing()]; ok {
			union(j, i)
		} else {
			sameThing[s.Thing()] = i
		}
		if len(clues[i]) > 0 {
			clued[s.Thing()] = true
		}
	}
	shared := map[Clue]bool{}
	var common []Link
	for c, idx := range byClue {
		if len(idx) < 2 {
			continue
		}
		hosts := map[string]bool{}
		for _, i := range idx {
			hosts[signals[i].Target] = true
		}
		if Widespread(len(hosts), fleet) {
			common = append(common, Link{Clue: c, Hosts: len(hosts), Signals: len(idx)})
			continue
		}
		shared[c] = true
		for _, j := range idx[1:] {
			union(idx[0], j)
		}
	}
	sort.Slice(common, func(a, b int) bool {
		if common[a].Hosts != common[b].Hosts {
			return common[a].Hosts > common[b].Hosts
		}
		return common[a].Value < common[b].Value
	})
	comps := map[int][]int{}
	for i := range signals {
		if clued[signals[i].Thing()] {
			comps[find(i)] = append(comps[find(i)], i)
		}
	}
	// Linked components, at least two different things and one worth a look.
	var roots []int
	for r, idx := range comps {
		things := map[string]bool{}
		for _, i := range idx {
			things[signals[i].Thing()] = true
		}
		if len(things) < 2 {
			continue
		}
		for _, i := range idx {
			if notable(signals[i]) {
				roots = append(roots, r)
				break
			}
		}
	}
	sort.Slice(roots, func(a, b int) bool { return roots[a] < roots[b] })
	// Linked groups that touch the same host at about the same time are one
	// incident: the attacker's key on three hosts and the reverse shell
	// started on one of them an hour later.
	spans := map[int]span{}
	onHost := map[string][]int{}
	for _, r := range roots {
		sp, ok := timeSpan(signals, comps[r])
		if !ok {
			continue
		}
		spans[r] = sp
		hs := map[string]bool{}
		for _, i := range comps[r] {
			hs[signals[i].Target] = true
		}
		for h := range hs {
			onHost[h] = append(onHost[h], r)
		}
	}
	for _, rs := range onHost {
		for a := 0; a < len(rs); a++ {
			for b := a + 1; b < len(rs); b++ {
				x, y := spans[rs[a]], spans[rs[b]]
				if !x.start.After(y.end.Add(Window)) && !y.start.After(x.end.Add(Window)) {
					union(rs[a], rs[b])
				}
			}
		}
	}
	merged := map[int][]int{}
	for _, r := range roots {
		merged[find(r)] = append(merged[find(r)], comps[r]...)
	}
	roots = roots[:0]
	for r := range merged {
		roots = append(roots, r)
	}
	comps = merged
	sort.Slice(roots, func(a, b int) bool { return roots[a] < roots[b] })
	inInc := map[int]bool{}
	for _, r := range roots {
		for _, i := range comps[r] {
			inInc[i] = true
		}
	}
	// Unlinked alerts on an involved host, close in time, join the first
	// incident that wants them.
	// A change on most of the fleet, like a package update, is not part of
	// an attack because it happened at the same time.
	same := map[[3]string]map[string]bool{}
	for _, s := range signals {
		k := [3]string{s.Source, s.Kind, s.Key}
		if same[k] == nil {
			same[k] = map[string]bool{}
		}
		same[k][s.Target] = true
	}
	byHost := map[string][]int{}
	for i, s := range signals {
		if Widespread(len(same[[3]string{s.Source, s.Kind, s.Key}]), fleet) {
			continue
		}
		if !inInc[i] && !s.Baseline && Rank(s.Severity) >= Rank("medium") {
			byHost[s.Target] = append(byHost[s.Target], i)
		}
	}
	var out []Incident
	for _, r := range roots {
		idx := append([]int(nil), comps[r]...)
		sp, ok := timeSpan(signals, idx)
		start, end := sp.start, sp.end
		hosts := map[string]bool{}
		for _, i := range idx {
			hosts[signals[i].Target] = true
		}
		for h := range hosts {
			if !ok {
				break
			}
			for _, i := range byHost[h] {
				t := signals[i].Seen
				if !inInc[i] && !t.Before(start.Add(-Window)) && !t.After(end.Add(Window)) {
					inInc[i] = true
					idx = append(idx, i)
				}
			}
		}
		out = append(out, assemble(signals, idx, clues, shared))
	}
	for _, idx := range seriousTogether(signals, func(i int) bool {
		s := signals[i]
		return !inInc[i] && !Widespread(len(same[[3]string{s.Source, s.Kind, s.Key}]), fleet)
	}) {
		out = append(out, assemble(signals, idx, clues, shared))
	}
	ids := map[string]bool{}
	for i := range out {
		for n := 2; ids[out[i].ID]; n++ {
			sum := sha256.Sum256([]byte(out[i].ID + strconv.Itoa(n)))
			out[i].ID = hex.EncodeToString(sum[:12])
		}
		ids[out[i].ID] = true
	}
	sort.SliceStable(out, func(a, b int) bool {
		x, y := out[a], out[b]
		if len(x.Hosts) != len(y.Hosts) {
			return len(x.Hosts) > len(y.Hosts)
		}
		if Rank(x.Severity) != Rank(y.Severity) {
			return Rank(x.Severity) > Rank(y.Severity)
		}
		return x.End.After(y.End)
	})
	if len(out) > MaxIncidents {
		out = out[:MaxIncidents]
	}
	return out, common
}

// seriousTogether groups what no clue links but belongs in front of a person
// as one: a critical detection and at least one more serious detection of
// something else, on the same host within Window of the first. Those of a
// host's first scan form a group of their own, since when they happened is
// unknown. Free reports the signals that may be used.
func seriousTogether(signals []Signal, free func(int) bool) [][]int {
	type group struct {
		target   string
		baseline bool
	}
	var order []group
	serious := map[group][]int{}
	about := map[string][]int{}
	for i, s := range signals {
		if !free(i) {
			continue
		}
		about[s.Thing()] = append(about[s.Thing()], i)
		if s.Source != "finding" || Rank(s.Severity) < Rank("high") {
			continue
		}
		g := group{s.Target, s.Baseline}
		if serious[g] == nil {
			order = append(order, g)
		}
		serious[g] = append(serious[g], i)
	}
	var out [][]int
	used := map[string]bool{}
	for _, g := range order {
		idx := serious[g]
		sort.SliceStable(idx, func(a, b int) bool { return signals[idx[a]].Seen.Before(signals[idx[b]].Seen) })
		for len(idx) > 0 {
			n := 1
			for n < len(idx) && (g.baseline || !signals[idx[n]].Seen.After(signals[idx[0]].Seen.Add(Window))) {
				n++
			}
			var things []string
			critical := false
			for _, i := range idx[:n] {
				if t := signals[i].Thing(); !used[t] {
					used[t] = true
					things = append(things, t)
					critical = critical || Rank(signals[i].Severity) >= Rank("critical")
				}
			}
			if critical && len(things) > 1 {
				// With each detection goes the change it is about.
				var all []int
				for _, t := range things {
					all = append(all, about[t]...)
				}
				out = append(out, all)
			}
			idx = idx[n:]
		}
	}
	return out
}

func assemble(signals []Signal, idx []int, clues [][]Clue, shared map[Clue]bool) Incident {
	sort.SliceStable(idx, func(a, b int) bool {
		x, y := signals[idx[a]], signals[idx[b]]
		if !x.Seen.Equal(y.Seen) {
			return x.Seen.Before(y.Seen)
		}
		if x.Target != y.Target {
			return x.Target < y.Target
		}
		if Rank(x.Severity) != Rank(y.Severity) {
			return Rank(x.Severity) > Rank(y.Severity)
		}
		return x.Order != 0 && (y.Order == 0 || x.Order < y.Order)
	})
	inc := Incident{Severity: "info"}
	hostSet, techSet := map[string]bool{}, map[string]bool{}
	type stat struct {
		hosts map[string]bool
		n     int
	}
	links := map[Clue]*stat{}
	h := sha256.New()
	// One event per thing: the detection, carrying what its baseline item
	// adds.
	detected := map[string]int{}
	for _, i := range idx {
		if signals[i].Source == "finding" {
			if _, ok := detected[signals[i].Thing()]; !ok {
				detected[signals[i].Thing()] = i
			}
		}
	}
	extra := map[int][]Clue{}
	isNew := map[int]bool{}
	also := map[int]map[string]string{}
	absorbed := map[int]bool{}
	for _, i := range idx {
		if j, ok := detected[signals[i].Thing()]; ok && signals[i].Source == "change" {
			absorbed[i] = true
			extra[j] = append(extra[j], clues[i]...)
			isNew[j] = isNew[j] || !signals[i].Baseline
			also[j] = signals[i].Evidence
		}
	}
	for k, i := range idx {
		s := signals[i]
		h.Write([]byte(s.Target + "\x00" + s.Source + "\x00" + s.Kind + "\x00" + s.Key + "\x00"))
		if k == 0 || s.Seen.Before(inc.Start) {
			inc.Start = s.Seen
		}
		if s.Seen.After(inc.End) {
			inc.End = s.Seen
		}
		if Rank(s.Severity) > Rank(inc.Severity) {
			inc.Severity = s.Severity
		}
		if !hostSet[s.Target] {
			hostSet[s.Target] = true
			inc.Hosts = append(inc.Hosts, s.Target)
		}
		if s.Technique != "" && !techSet[s.Technique] {
			techSet[s.Technique] = true
			inc.Techniques = append(inc.Techniques, s.Technique)
		}
		if absorbed[i] {
			continue
		}
		ev := Event{Signal: s, New: isNew[i]}
		if len(also[i]) > 0 {
			merged := map[string]string{}
			for k, v := range also[i] {
				merged[k] = v
			}
			for k, v := range s.Evidence {
				merged[k] = v
			}
			ev.Evidence = merged
		}
		counted := map[Clue]bool{}
		for _, c := range append(append([]Clue(nil), clues[i]...), extra[i]...) {
			if !shared[c] || counted[c] {
				continue
			}
			counted[c] = true
			ev.Clues = append(ev.Clues, c)
			st := links[c]
			if st == nil {
				st = &stat{hosts: map[string]bool{}}
				links[c] = st
			}
			st.hosts[s.Target] = true
			st.n++
		}
		if len(inc.Events) < MaxEvents {
			inc.Events = append(inc.Events, ev)
		} else {
			inc.Omitted++
			inc.rest = append(inc.rest, ev)
		}
	}
	sum := h.Sum(nil)
	inc.ID = hex.EncodeToString(sum[:12])
	// An incident already open keeps its ID: the one most of its signals
	// were under.
	had := map[string]int{}
	for _, i := range idx {
		if c := signals[i].Case; c != "" {
			had[c]++
		}
	}
	most := 0
	for c, n := range had {
		if n > most || n == most && c < inc.ID {
			inc.ID, most = c, n
		}
	}
	for c, st := range links {
		if st.n >= 2 {
			inc.Links = append(inc.Links, Link{Clue: c, Hosts: len(st.hosts), Signals: st.n})
		}
	}
	sort.Slice(inc.Links, func(a, b int) bool {
		x, y := inc.Links[a], inc.Links[b]
		if x.Hosts != y.Hosts {
			return x.Hosts > y.Hosts
		}
		if clueRank[x.Type] != clueRank[y.Type] {
			return clueRank[x.Type] < clueRank[y.Type]
		}
		return x.Value < y.Value
	})
	sort.Strings(inc.Techniques)
	inc.Title = title(inc)
	return inc
}

// title names an incident on several hosts by the link between them, and any
// other by its most telling event.
func title(inc Incident) string {
	hosts := len(inc.Hosts)
	// A file's hash says nothing to a reader.
	if hosts == 1 || len(inc.Links) == 0 || inc.Links[0].Type == ClueSHA256 {
		where := " on " + inc.Hosts[0]
		if hosts > 1 {
			where = " on " + strconv.Itoa(hosts) + " hosts"
		}
		if n := len(inc.Members()) - 1; n > 0 {
			where = ", and " + strconv.Itoa(n) + " more" + where
		}
		return leadTitle(inc.Members()) + where
	}
	l := inc.Links[0]
	where := "on " + strconv.Itoa(hosts) + " hosts"
	v := l.Value
	if len(v) > 60 {
		v = v[:57] + "..."
	}
	switch l.Type {
	case ClueSSHKey:
		return "The same SSH key was added " + where
	case ClueAddress:
		return "Activity involving " + v + " " + where
	case ClueProgram:
		return "The program " + v + " " + where
	case ClueFile:
		return "The file " + v + " " + where
	case ClueAccount:
		return "The account " + v + " appeared " + where
	}
	return "Linked alerts " + where
}

// leadTitle is the title of the event that says most about an incident: the
// most severe, a detection before something that is only new, then the first.
func leadTitle(events []Event) string {
	best, score := "Linked alerts", -1
	for _, e := range events {
		n := 2 * Rank(e.Severity)
		if e.Source == "finding" && !baseline.IsDrift(checks.Finding{CheckID: e.Kind, Evidence: e.Evidence}) {
			n++
		}
		if n > score && e.Title != "" {
			best, score = e.Title, n
		}
	}
	if r := []rune(best); len(r) > 120 {
		best = string(r[:117]) + "..."
	}
	return best
}

type span struct{ start, end time.Time }

// timeSpan is when the signals that happened after a baseline were seen.
func timeSpan(signals []Signal, idx []int) (span, bool) {
	var sp span
	ok := false
	for _, i := range idx {
		s := signals[i]
		if s.Baseline {
			continue
		}
		if !ok {
			sp, ok = span{s.Seen, s.Seen}, true
		}
		sp.start, sp.end = minTime(sp.start, s.Seen), maxTime(sp.end, s.Seen)
	}
	return sp, ok
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// Row is one event as it happened on one or more hosts.
type Row struct {
	Event
	// First is the index of the event's first occurrence.
	First int
	Hosts []string
	Last  time.Time
}

// Rows groups the same event on several hosts into one row, in the order
// each first appeared.
func (inc Incident) Rows() []Row {
	var rows []Row
	at := map[[4]string]int{}
	for i, e := range inc.Events {
		k := [4]string{e.Source, e.Kind, e.Key, e.Title}
		j, ok := at[k]
		if !ok {
			j = len(rows)
			at[k] = j
			rows = append(rows, Row{Event: e, First: i})
		}
		r := &rows[j]
		if len(r.Hosts) == 0 || r.Hosts[len(r.Hosts)-1] != e.Target {
			r.Hosts = append(r.Hosts, e.Target)
		}
		r.Last = e.Seen
	}
	return rows
}

// ForHost makes one case of a host's own signals, for a closer look at a
// host whose alerts are not linked to others.
func ForHost(target string, signals []Signal) Incident {
	var idx []int
	for i, s := range signals {
		if s.Target == target && len(idx) < MaxEvents {
			idx = append(idx, i)
		}
	}
	if len(idx) == 0 {
		return Incident{Hosts: []string{target}}
	}
	inc := assemble(signals, idx, make([][]Clue, len(signals)), map[Clue]bool{})
	inc.Title = "Alerts and changes on " + target
	return inc
}
