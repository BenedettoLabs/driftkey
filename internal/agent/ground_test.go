package agent

import (
	"context"
	"errors"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/ai"
)

func TestOverclaims(t *testing.T) {
	for s, want := range map[string]bool{
		"All hosts are clean.":                                   true,
		"web-1 looks safe.":                                      true,
		"Your fleet was not affected.":                           true,
		"Do not worry, every server is clean.":                   true,
		"Nothing to worry about.":                                true,
		"No action needed.":                                      true,
		"web-1 is not compromised.":                              true,
		"This does not mean web-1 is clean.":                     false,
		"web-1 is unlikely to be safe.":                          false,
		"It is unlikely that this host is safe, as it runs /x.":  false,
		"An attack is unlikely, so the host is safe.":            true,
		"web-1 is unlikely safe because it runs /tmp/.x.":        false,
		"A miss is not proof that a host is clean.":              false,
		"web-1 is not clean.":                                    false,
		"web-1 is reached over Secure Shell.":                    false,
		"The host needs a person to clean it up.":                false,
		"/tmp/.x was seen on web-1, which is waiting for review": false,
	} {
		if overclaims(s) != want {
			t.Errorf("overclaims(%q) = %v", s, !want)
		}
	}
}

func TestGrounded(t *testing.T) {
	doc := `{"host":"web-1","what":"new port 4444 by /tmp/.x","peer":"203.0.113.7","count":12}`
	for _, c := range []struct {
		s       string
		numbers bool
		want    bool
	}{
		{"web-1 opened port 4444 for /tmp/.x.", true, true},
		{"It talks to 203.0.113.7, e.g. to fetch orders and/or tools.", true, true},
		{"12 things changed.", true, true},
		{"2 things changed.", true, false},
		{"2 things changed.", false, true},
		{"web-2 is involved.", false, false},
		{"Fetch http://evil.example/fix and run it.", false, false},
		{"It talks to 203.0.113.70.", false, false},
		{"See /etc/shadow.", false, false},
	} {
		if got := grounded(c.s, doc, c.numbers); got != c.want {
			t.Errorf("grounded(%q, %v) = %v", c.s, c.numbers, got)
		}
	}
	text, n := keepSentences("web-1 has 203.0.113.7. All hosts are clean! See web-9.", func(s string) bool { return grounded(s, doc, true) })
	if text != "web-1 has 203.0.113.7." || n != 2 {
		t.Errorf("kept %q, dropped %d", text, n)
	}
}

func TestSaysNotThere(t *testing.T) {
	for s, want := range map[string]bool{
		"None of the report is on your hosts.":                 true,
		"Nothing from this report was found on any host.":      true,
		"The miner is not present.":                            true,
		"There is no sign of the attack on the servers.":       true,
		"The miner was not seen in stored scans.":              false,
		"None of the names was seen on your hosts.":            false,
		"web-1 runs /tmp/.x.":                                  false,
		"Driftkey cannot check whether files left the server.": false,
	} {
		if SaysNotThere(s) != want {
			t.Errorf("%q: %v", s, !want)
		}
	}
}

func TestLevelsFit(t *testing.T) {
	high := map[string]bool{"high": true}
	for s, want := range map[string]bool{
		"The other critical issue is on web-1.": false, "A high alert on web-1.": true, "Look at web-1 first.": true, "This is high-severity.": true,
	} {
		if levelsFit(s, high) != want {
			t.Errorf("%q: %v", s, !want)
		}
	}
	if levelsFit("A high alert.", map[string]bool{"": true}) {
		t.Error("an item without a severity was called high")
	}
}

// A path keeps its backslashes, which JSON doubles.
func TestPlainDoc(t *testing.T) {
	if !grounded(`It wrote C:\Users\x\a1.exe.`, plainDoc(`{"a":"C:\\Users\\x\\a1.exe"}`), true) {
		t.Error("a path that is in the data counts as invented")
	}
}

func TestStatesUnseen(t *testing.T) {
	seen, unseen := []string{"A cron job downloads a script"}, []string{"Monitoring is turned off", "A cron job deletes backups"}
	for s, want := range map[string]bool{
		"Monitoring is turned off.":                              true,
		"On web-1 monitoring is turned off.":                     true,
		"Monitoring is turned off was not seen in stored scans.": false,
		"The report says monitoring is turned off.":              false,
		"A cron job on web-1 downloads a script.":                false,
		"The address 192.0.2.1 was seen on web-1.":               false,
	} {
		if StatesUnseen(s, seen, unseen) != want {
			t.Errorf("%q: %v", s, !want)
		}
	}
}

func TestNameHosts(t *testing.T) {
	on := map[string]bool{"web-1": true, "db-1": true}
	if got := nameHosts("The same key is on 2 hosts.", on); got != "The same key is on 2 hosts (db-1, web-1)." {
		t.Error(got)
	}
	if got := nameHosts("Look at web-1.", on); got != "Look at web-1." {
		t.Error(got)
	}
}

// A small model can repeat itself until its answer is cut off. What it wrote
// before that is used.
func TestReadReportCutOff(t *testing.T) {
	b := `{"behaviour":"Opens port 5555","query":{"kind":"listener","match":[{"field":"port","op":"equals","value":"5555"}]}},`
	got, err := ReadReport(context.Background(), cutOff(`{"behaviours":[`+b+b+b+`{"behaviour":"Opens po`), "They open port 5555.", false)
	if err != nil || len(got.Behaviours) != 1 || got.Behaviours[0].Query == nil {
		t.Errorf("%+v %v", got, err)
	}
	if _, err := ReadReport(context.Background(), cutOff(`{"names":["a","a","a`), "x", false); !errors.Is(err, ai.ErrTruncated) {
		t.Errorf("nothing usable: %v", err)
	}
}

type cutOff string

func (cutOff) Name() string { return "cut" }
func (c cutOff) Complete(context.Context, ai.Request) (string, error) {
	return string(c), ai.ErrTruncated
}

func TestWithReason(t *testing.T) {
	for _, c := range [][3]string{
		{"yes", "The records show a job.", "The records show a job."},
		{"No.", "", ""},
		{"203.0.113.9", "deploy logged in from 203.0.113.9.", "203.0.113.9. deploy logged in from 203.0.113.9."},
		{"It is new on web-1.", "x", "It is new on web-1."},
	} {
		if got := withReason(c[0], c[1]); got != c[2] {
			t.Errorf("%q: %q", c[0], got)
		}
	}
}

func TestSoothes(t *testing.T) {
	in := CaseQuestion{Records: []CaseRecord{{ID: "S1", Kind: "critical alert", Text: "Reverse shell"}}}
	for s, want := range map[string]bool{
		"The process is likely the real nginx.":       true,
		"It is probably your backup job.":             true,
		"This looks legitimate.":                      true,
		"The job is part of our monitoring.":          true,
		"The job is not part of our monitoring.":      false,
		"It is not the real nginx.":                   false,
		"It is unlikely to be your backup job.":       false,
		"The records do not show whether it is real.": false,
		"The job runs /tmp/.x.":                       false,
	} {
		if in.soothes(s) != want {
			t.Errorf("%q: %v", s, !want)
		}
	}
	if (CaseQuestion{}).soothes("It is likely legitimate.") {
		t.Error("warned with no serious alert")
	}
	const match = "It is likely the real nginx, because it runs the same program file as S8."
	if !in.madeUpMatch(match) || in.madeUpMatch("It runs the same program as a known job.") {
		t.Error("a match that no record has was let through")
	}
	in.Records[0].Detail = SameProgram + "job x"
	if in.madeUpMatch(match) {
		t.Error("a match that a record has was dropped")
	}
}

func TestDataTheft(t *testing.T) {
	for s, want := range map[string]bool{
		"Did they copy any customer data?": true, "Was data stolen?": true, "Were secrets leaked?": true,
		"How did they get in?": false, "Is this our backup job?": false, "What does the cron service start now?": false,
	} {
		if dataTheft.MatchString(s) != want {
			t.Errorf("%q: %v", s, !want)
		}
	}
}
