package scan

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/fleet"
)

// Hunts, the briefing and case questions know the containers of a Kubernetes
// node, also on a host that was imported from a file.
func TestContainersInHuntBriefingAndQuestions(t *testing.T) {
	ctx := context.Background()
	st := caseStore(t)
	const host = "file:node-1"
	f := collect.Facts{Host: collect.Host{Hostname: "node-1", Kernel: "Linux"}, Users: []collect.User{{Name: "root", Shell: "/bin/bash"}}, Kube: &collect.Kube{}}
	if _, err := Process(ctx, st, Meta{Target: host, StartedAt: time.Now().Add(-48 * time.Hour)}, f, nil); err != nil {
		t.Fatal(err)
	}
	f.Kube = &collect.Kube{Containers: []collect.Container{{ID: "c1", Namespace: "default", Pod: "metrics-x", Workload: "metrics", Name: "shell",
		Image: "registry.example/tools:1", Flags: []string{"privileged", "hostpid"}, Mounts: []collect.HostPath{{Source: "/", Target: "/host"}}}}}
	if _, err := Process(ctx, st, Meta{Target: host, StartedAt: time.Now().Add(-time.Hour)}, f, nil); err != nil {
		t.Fatal(err)
	}

	p := &puppet{replies: []string{
		`{"indicators":[],"behaviours":[{"behaviour":"Starts a container that controls the node","query":{"kind":"container","match":[{"field":"power","op":"contains","value":"privileged"}]}}]}`,
		`{"answer":"A container that controls its host is on file:node-1. It is also on file:node-2."}`,
	}}
	h, err := RunHunt(ctx, st, p, HuntRequest{Report: "They start a privileged pod named metrics to take over the node.", Redact: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(p.reqs[0].System, "- container: ") {
		t.Error("the hunt prompt does not name containers")
	}
	if b := h.Behaviours[0]; b.Status != HuntSeen || len(b.Hosts) != 1 || b.Hosts[0] != host {
		t.Errorf("%+v", b)
	}
	if h.Text != "A container that controls its host is on file:node-1." {
		t.Errorf("%q", h.Text)
	}
	h, err = RunHunt(ctx, st, nil, HuntRequest{Report: "No pods.", By: "x", Behaviours: []agent.Behaviour{{What: "x", Query: &fleet.Query{Kind: "container", Match: []fleet.Match{{Field: "namespace", Op: "equals", Value: "kube-system"}}}}}})
	if err != nil || h.Behaviours[0].Status != HuntNotSeen {
		t.Errorf("%v %+v", err, h)
	}

	b := brief(t, st, 0)
	found := false
	for _, x := range b.Items {
		found = found || strings.Contains(strings.Join(x.Hosts, " "), host) && (x.Kind == BriefAlert || x.Kind == BriefIncident)
	}
	if !found {
		t.Errorf("the briefing does not have the container: %+v", b.Items)
	}

	c, err := LoadCase(ctx, st, "", host, "Is this pod ours?")
	if err != nil {
		t.Fatal(err)
	}
	if find(c, "default/metrics") == "" {
		t.Errorf("%+v", c.Records)
	}
	p = &puppet{replies: []string{`{"answer":"The container of default/metrics on file:node-1 is new, and the records do not say who made it.","sources":["` + find(c, "default/metrics") + `"],"checks":[{"check":"file_info","host":"file:node-1","arg":"/host","why":"x"}]}`}}
	a, err := c.Ask(ctx, st, p, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(a.Text, "file:node-1 is new") || len(a.Checks) != 0 || !strings.Contains(p.reqs[0].User, "imported from a file") {
		t.Errorf("%+v\n%s", a, p.reqs[0].User)
	}
}
