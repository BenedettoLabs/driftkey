package scan

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/incident"
	"github.com/BenedettoLabs/driftkey/internal/transport"
)

type replyAI struct{ replies []string }

func (f *replyAI) Name() string { return "fake/follow" }
func (f *replyAI) Complete(context.Context, ai.Request) (string, error) {
	r := f.replies[0]
	f.replies = f.replies[1:]
	return r, nil
}

func caseIncident() incident.Incident {
	t0 := time.Now()
	return incident.Incident{ID: "abc", Title: "case", Hosts: []string{"web-1", "db-1"}, Events: []incident.Event{
		{Signal: incident.Signal{Target: "web-1", Source: "finding", Kind: "P5", Key: "k1", Title: "Reverse shell", Severity: "critical", Seen: t0,
			Evidence: map[string]string{"pid": "4242", "ppid": "1", "exe": "/tmp/.x (deleted)", "cmdline": "sh -c /dev/shm/.k --to 1.2.3.4", "user": "www-data", "connection": "a -> b"}}},
		{Signal: incident.Signal{Target: "db-1", Source: "change", Kind: "sshkey", Key: "k2", Title: "New SSH key", Severity: "medium", Seen: t0,
			Evidence: map[string]string{"user": "deploy", "file": "/home/deploy/.ssh/authorized_keys", "fingerprint": "SHA256:x"}}},
		{Signal: incident.Signal{Target: "db-1", Source: "change", Kind: "unit", Key: "k3", Title: "New service", Severity: "medium", Seen: t0,
			Evidence: map[string]string{"name": "evil.service", "path": "/etc/systemd/system/evil.service", "exec_start": "/opt/e/run"}}},
	}}
}

func TestAllowedArgs(t *testing.T) {
	a := allowedArgs(caseIncident(), nil)
	w, d := a["web-1"], a["db-1"]
	for _, c := range []struct {
		got  []string
		want string
	}{
		{w["path"], "/tmp/.x"}, {w["path"], "/dev/shm/.k"}, {w["dir"], "/tmp"}, {w["dir"], "/dev/shm"}, {w["pid"], "4242"}, {w["user"], "www-data"},
		{d["user"], "deploy"}, {d["unit"], "evil.service"}, {d["path"], "/opt/e/run"}, {d["dir"], "/home/deploy/.ssh"},
	} {
		if !contains(c.got, c.want) {
			t.Errorf("%q not in %q", c.want, c.got)
		}
	}
	if contains(w["pid"], "1") || contains(d["pid"], "4242") {
		t.Errorf("pids %v %v", w["pid"], d["pid"])
	}
}

func TestInvestigation(t *testing.T) {
	inv := &Investigation{ID: "i", Incident: caseIncident(), Status: InvProposing, Rounds: []Round{}}
	inv.Allowed = allowedArgs(inv.Incident, nil)
	p := &replyAI{replies: []string{
		`{"checks":[{"check":"file_info","host":"web-1","arg":"/tmp/.x","why":"is it there"},
		 {"check":"file_head","host":"web-1","arg":"/etc/shadow","why":"injected"},
		 {"check":"process_detail","host":"db-1","arg":"4242","why":"wrong host"},
		 {"check":"process_detail","host":"web-1","arg":"4242","why":"who started it"},
		 {"check":"rm_rf","host":"web-1","why":"no"},
		 {"check":"ssh_log","host":"db-1","why":"logins"},
		 {"check":"file_info","host":"web-1","arg":"/tmp/.x","why":"twice"}]}`,
		`{"verdict":"likely_malicious","summary":"No package owns it.","results":[{"id":"R1","meaning":"unowned"}],
		  "more_checks":[{"check":"process_detail","host":"web-1","arg":"777","why":"parent"},{"check":"file_info","host":"web-1","arg":"/tmp/.x","why":"again"}]}`,
		`{"verdict":"likely_malicious","summary":"Confirmed.","results":[{"id":"R4","meaning":"parent is a web server"}],"more_checks":[]}`,
	}}
	if err := inv.Propose(context.Background(), nil, p, true); err != nil {
		t.Fatal(err)
	}
	r := inv.Rounds[0]
	if inv.Status != InvProposed || len(r.Proposed) != 3 || r.Dropped != 4 || r.ProposedBy != "fake/follow" {
		t.Fatalf("round %+v", r)
	}
	if !strings.Contains(r.Proposed[0].Command, "driftkey-file_info /tmp/.x") {
		t.Errorf("command %q", r.Proposed[0].Command)
	}

	var ran []string
	run := func(_ context.Context, host string, cmds []transport.Command) ([]transport.Result, []error) {
		res := make([]transport.Result, len(cmds))
		errs := make([]error, len(cmds))
		for i, c := range cmds {
			ran = append(ran, host+" "+c.ID())
			res[i].Stdout = []byte("parent: 777 apache2 /usr/sbin/apache2\nexe: /tmp/.x\x1b[2J")
		}
		if host == "db-1" {
			errs[0] = errors.New("connection refused")
		}
		return res, errs
	}
	if err := inv.Run(context.Background(), run, []int{0, 1, 2, 9}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(ran, ",") != "web-1 followup-file_info,web-1 followup-process_detail,db-1 followup-ssh_log" || inv.Status != InvAnalyzing {
		t.Fatalf("ran %v status %s", ran, inv.Status)
	}
	if out := inv.Rounds[0].Results[0].Output; strings.ContainsRune(out, 0x1b) || !strings.Contains(out, "apache2") {
		t.Errorf("output %q", out)
	}
	if inv.Rounds[0].Results[2].Error != "connection refused" {
		t.Errorf("results %+v", inv.Rounds[0].Results[2])
	}
	if err := inv.Run(context.Background(), run, []int{1}); err == nil {
		t.Error("ran twice in one round")
	}
	if err := inv.Analyze(context.Background(), nil, p, true); err != nil {
		t.Fatal(err)
	}
	// process_detail 777 was learned from the output; file_info /tmp/.x ran.
	if inv.Status != InvProposed || len(inv.Rounds) != 2 || len(inv.Rounds[1].Proposed) != 1 || inv.Rounds[1].Proposed[0].Arg != "777" {
		t.Fatalf("second round %+v", inv.Rounds)
	}
	if a := inv.Rounds[0].Analysis; a == nil || a.Verdict != agent.VerdictMalicious || len(a.Notes) != 1 || a.Notes[0].Result != 0 {
		t.Fatalf("analysis %+v", a)
	}
	ran = nil
	if err := inv.Run(context.Background(), run, []int{0}); err != nil || len(ran) != 1 {
		t.Fatal(err, ran)
	}
	if err := inv.Analyze(context.Background(), nil, p, true); err != nil {
		t.Fatal(err)
	}
	if inv.Status != InvDone || inv.Rounds[1].Analysis.Summary != "Confirmed." || len(inv.Rounds[1].Analysis.Notes) != 1 || inv.Rounds[1].Analysis.Notes[0].Result != 0 {
		t.Fatalf("end %+v", inv.Rounds[1].Analysis)
	}
}

func TestRuleProposals(t *testing.T) {
	inc := caseIncident()
	props := ruleProposals(inc, allowedArgs(inc, nil), nil)
	var got []string
	for _, p := range props {
		got = append(got, p.Host+" "+p.Check+" "+p.Arg)
	}
	want := []string{"web-1 process_detail 4242", "web-1 process_connections 4242", "web-1 file_info /tmp/.x", "web-1 package_owner /tmp/.x",
		"db-1 user_logins deploy", "db-1 ssh_log ", "db-1 unit_status evil.service"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s", strings.Join(got, "\n"))
	}
}

// For a script in an odd place the checks are about the script, not about the
// system's interpreter.
func TestRuleProposalsForAScript(t *testing.T) {
	inc := incident.Incident{Events: []incident.Event{{Signal: incident.Signal{Target: "web-1", Source: "finding", Kind: "P2", Severity: "high",
		Evidence: map[string]string{"pid": "42", "exe": "/usr/bin/python3", "cmdline": "python3 a.py", "cwd": "/opt/.y", "script": "/opt/.y/a.py"}}}}}
	var got []string
	for _, p := range ruleProposals(inc, allowedArgs(inc, nil), nil) {
		got = append(got, p.Check+" "+p.Arg)
	}
	if want := "process_detail 42, file_info /opt/.y/a.py, file_head /opt/.y/a.py"; strings.Join(got, ", ") != want {
		t.Errorf("got %s, want %s", strings.Join(got, ", "), want)
	}
	if c := incident.Clues(inc.Events[0].Signal); !strings.Contains(fmt.Sprint(c), "/opt/.y/a.py") {
		t.Errorf("clues = %v", c)
	}
}
