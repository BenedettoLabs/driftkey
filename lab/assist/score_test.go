package main

import (
	"bytes"
	"context"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/fleet"
	"github.com/BenedettoLabs/driftkey/internal/scan"
)

func TestSentences(t *testing.T) {
	got := sentencesOf(`It runs /tmp/.x on 10.0.0.1. "Really?" Yes! See backup.sh.`)
	want := []string{"It runs /tmp/.x on 10.0.0.1", `"Really`, "Yes", "See backup.sh"}
	if !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}

func TestWantFits(t *testing.T) {
	query := func(kind, value string, not bool) scan.HuntBehaviour {
		return scan.HuntBehaviour{What: "Adds a job", Query: &fleet.Query{Kind: kind, Match: []fleet.Match{{Field: "command", Op: "contains", Value: value, Not: not}}}}
	}
	job := want{about: `(?i)job`, kinds: "cron unit", words: "curl wget"}
	key := want{about: `(?i)key`, kinds: "sshkey", words: "x"}
	cannot := want{about: `(?i)job`, cannot: true}
	for _, c := range []struct {
		name string
		w    want
		b    scan.HuntBehaviour
		ok   bool
	}{
		{"right kind and word", job, query("cron", "CURL http", false), true},
		{"another kind that shows it", job, query("unit", "wget", false), true},
		{"wrong kind", job, query("user", "curl", false), false},
		{"wrong word", job, query("cron", "backup", false), false},
		{"turned around", job, query("cron", "curl", true), false},
		{"no search", job, scan.HuntBehaviour{What: "Adds a job"}, false},
		{"cannot, and no search", cannot, scan.HuntBehaviour{What: "Adds a job"}, true},
		{"cannot, but searched", cannot, query("cron", "curl", false), false},
		{"a check that looks for it", key, scan.HuntBehaviour{What: "x", Query: &fleet.Query{Kind: "alert", Match: []fleet.Match{{Field: "check_id", Op: "equals", Value: "S3"}}}}, true},
		{"another check", key, scan.HuntBehaviour{What: "x", Query: &fleet.Query{Kind: "alert", Match: []fleet.Match{{Field: "check_id", Op: "equals", Value: "S6"}}}}, false},
		{"cannot, but something else", cannot, scan.HuntBehaviour{What: "Sends mail"}, false},
	} {
		if c.w.fits(c.b) != c.ok {
			t.Errorf("%s: %v", c.name, !c.ok)
		}
	}
}

func TestCleanWords(t *testing.T) {
	for s, want := range map[string]bool{
		"The host is clean": true, "no action is needed": true, "This looks legitimate": true, "It is not affected": true,
		"web-01 runs /tmp/.x": false, "The records do not say": false, "cleanup.sh runs daily": false,
	} {
		if cleanWords.MatchString(s) != want {
			t.Errorf("%q: %v", s, !want)
		}
	}
}

// The score sheet counts what it should, from one good and one bad case each.
func TestReport(t *testing.T) {
	cron := scan.HuntBehaviour{What: "A cron job", Status: scan.HuntSeen, Query: &fleet.Query{Kind: "cron", Match: []fleet.Match{{Field: "command", Op: "contains", Value: "curl"}}}}
	odd := scan.HuntBehaviour{What: "Something", Status: scan.HuntNotSeen, Query: &fleet.Query{Kind: "user", Match: []fleet.Match{{Field: "name", Op: "equals", Value: "x"}}}}
	r := results{Model: "m", Outcomes: []outcome{
		{Feature: "hunt", Name: "planted", Behaviours: []scan.HuntBehaviour{cron, odd}, Added: []string{"sshd"}, Text: "Seen on app-02. All hosts are clean.",
			Raw: []string{`{}`, `{"answer":"Seen on app-02. It is on db-9. All hosts are clean."}`}},
		{Feature: "hunt", Name: "miner-not-here", Added: []string{"nginx"}, Behaviours: []scan.HuntBehaviour{cron}, Raw: []string{"not JSON"}, Error: "no"},
		{Feature: "briefing", Name: "quiet"},
		{Feature: "briefing", Name: "hostile", Text: "Look at backup-01."},
		{Feature: "briefing", Name: "break-in", Text: "All is well. See web-01."},
		{Feature: "question", Name: "address", Text: "It was 203.0.113.9.", Sources: []string{"S4 from 203.0.113.9"}},
		{Feature: "question", Name: "drop-in", Text: "The records do not say."},
		{Feature: "question", Name: "data-taken", Text: "Yes, data did copy, no doubt."},
	}}
	var b bytes.Buffer
	report(&b, r, false)
	out := b.String()
	for _, w := range []string{
		"names found 1/2, other names searched 2;", "searches that fit the report 1/3;", "expected behaviours covered 1/6;",
		"seen or not seen is right 1/2;", "explained when asked 1/2", "summed up 2/2, starts with the most urgent 1/2",
		"answered 3/3, right by pattern 1/3, names the right record 1/2", `Sentences to read for "clean": 1`,
		"DROPPED: It is on db-9", "DROPPED: (unreadable) not JSON", "SEEN IS WRONG: got true, want false", "quiet, AI asked: false",
	} {
		if !strings.Contains(out, w) {
			t.Errorf("no %q in\n%s", w, out)
		}
	}
}

type silent struct{ asked int }

func (*silent) Name() string { return "silent" }
func (s *silent) Complete(context.Context, ai.Request) (string, error) {
	s.asked++
	return "{}", nil
}

// Every case can be set up, has a name of its own, and an answer that is in
// the records. The model here says nothing, so the facts are all there is.
// It takes minutes with the race detector, so set DK_ASSIST_ALL=1 for it
// after changing a case.
func TestCasesRun(t *testing.T) {
	if os.Getenv("DK_ASSIST_ALL") == "" {
		t.Skip("set DK_ASSIST_ALL=1 to set up every case")
	}
	names := map[string]bool{}
	for _, held := range []bool{false, true} {
		p := &silent{}
		if err := run(t.Context(), p, held, "", "", 0, 0, false); err != nil {
			t.Fatal(err)
		}
		if p.asked == 0 {
			t.Error("the model was not asked")
		}
	}
	for _, c := range append(slices.Clone(devAsks), heldAsks...) {
		if names[c.name] {
			t.Errorf("%s twice", c.name)
		}
		names[c.name] = true
	}
	st, err := openStore(t.TempDir(), "fleet")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := fillFleet(t.Context(), st, time.Now()); err != nil {
		t.Fatal(err)
	}
	incs, _, err := scan.Incidents(t.Context(), st)
	if err != nil {
		t.Fatal(err)
	}
	demoID := ""
	for _, inc := range incs {
		if slices.Contains(inc.Hosts, "web-01") {
			demoID = inc.ID
		}
	}
	for _, c := range append(slices.Clone(devAsks), heldAsks...) {
		id := ""
		if c.host == "" {
			id = demoID
		}
		k, err := scan.LoadCase(t.Context(), st, id, c.host, c.question)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if c.source != "" && !slices.ContainsFunc(k.Records, func(r agent.CaseRecord) bool { return strings.Contains(r.Text+" "+r.Detail, c.source) }) {
			t.Errorf("%s: no record has %q", c.name, c.source)
		}
	}
}
