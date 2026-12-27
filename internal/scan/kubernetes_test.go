package scan

import (
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/baseline"
	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/incident"
	"github.com/BenedettoLabs/driftkey/internal/store"
	"github.com/BenedettoLabs/driftkey/internal/transport"
)

const v03Labels = `{"covered":["listener","user","cron","unit","sshkey","file","suid","module","process_exe","finding"]}`

func nodeFacts(pod, image string, named bool) collect.Facts {
	id := strings.Repeat("a", 60) + pod
	p := collect.Process{PID: 7, PPID: 1, Comm: "agent", Exe: "/agent", Cmdline: "/agent", In: &collect.InContainer{ID: id, Kube: true}}
	f := collect.Facts{Kube: &collect.Kube{}, Files: []collect.WatchedFile{
		{Path: "/etc/kubernetes/manifests/etcd.yaml", SHA256: "1", Size: 1, Owner: "root:600", Lines: []string{"image: etcd:1", "hostPath: /etc/kubernetes/pki/etcd"}},
		{Path: "/opt/cni/bin/", SHA256: "1", Size: 1, Lines: []string{"bridge 1"}},
	}}
	if named {
		p.In.Namespace, p.In.Pod, p.In.Workload, p.In.Image = "kube-system", "agent-"+pod, "agent", image
		f.Kube.Containers = []collect.Container{{ID: id, Namespace: "kube-system", Pod: "agent-" + pod, Workload: "agent", Name: "a", Image: image, Flags: []string{"privileged", "hostpid"}}}
	}
	f.Processes = []collect.Process{p}
	return f
}

func derive(f collect.Facts) []baseline.Item { return baseline.Derive(f, nil) }

func kept(items []baseline.Item) []store.Item {
	var out []store.Item
	for _, it := range items {
		out = append(out, stored(it, store.StatusAccepted))
	}
	return out
}

func TestUpgradeOnANodeIsQuiet(t *testing.T) {
	ssh := unitItem("/lib/systemd/system/ssh.service")
	layer := func(n, status string, decided bool) store.Item {
		p := "/var/lib/rancher/k3s/agent/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/" + n + "/fs/usr/bin/su"
		s := stored(baseline.Item{Kind: baseline.KindSUID, Key: p, Label: p, Data: map[string]string{"path": p}}, status)
		if decided {
			s.DecidedAt = time.Unix(1, 0)
		}
		return s
	}
	base := []store.Item{stored(ssh, store.StatusAccepted), layer("1", store.StatusSuspicious, false), layer("2", store.StatusAccepted, true), layer("3", store.StatusSuspicious, true)}
	p := planScan(base, append(derive(nodeFacts("1", "agent:1", true)), ssh), nil, true, coveredBefore(json.RawMessage(v03Labels), base), scanView{})
	if len(p.findings) != 0 {
		t.Errorf("findings after an update of Driftkey: %+v", p.findings)
	}
	deleted := 0
	for _, op := range p.ops {
		if op.Op == store.OpDelete {
			deleted++
			if strings.Contains(op.Key, "/3/") {
				t.Error("deleted an item a person called suspicious")
			}
		}
	}
	if deleted != 2 {
		t.Errorf("%d image layer items deleted", deleted)
	}
	for _, it := range p.removed {
		if !strings.Contains(it.Key, "/3/") {
			t.Errorf("reported as removed: %s", it.Key)
		}
	}
	// The container with power over the host waits for a person.
	if waiting := p.added - p.autoAccepted; waiting != 1 {
		t.Errorf("%d items wait", waiting)
	}
}

func TestPodChurnIsNoNews(t *testing.T) {
	covered := map[string]bool{}
	for _, l := range coveredNow(nil, nil, nil) {
		covered[l] = true
	}
	base := kept(derive(nodeFacts("1", "agent:1", true)))
	for name, f := range map[string]collect.Facts{
		"new pod":                   nodeFacts("2", "agent:1", true),
		"new version":               nodeFacts("3", "agent:2", true),
		"pod gone":                  {Kube: &collect.Kube{}, Files: nodeFacts("1", "agent:1", true).Files},
		"pod ended during the scan": nodeFacts("4", "", false),
	} {
		p := planScan(base, derive(f), nil, true, covered, scanView{})
		if len(p.findings) != 0 || p.added != 0 || len(p.removed) != 0 {
			t.Errorf("%s: %d new, removed %v, findings %+v", name, p.added, p.removed, p.findings)
		}
	}
	// A program no pod ran before is news, with or without a name.
	for _, named := range []bool{true, false} {
		f := nodeFacts("6", "agent:1", named)
		f.Processes[0].Exe = "/bin/other"
		if p := planScan(base, derive(f), nil, true, covered, scanView{}); len(p.findings) != 1 || p.findings[0].CheckID != "X1" {
			t.Errorf("named %v: %+v", named, p.findings)
		}
	}
	// What waits for a person is not dropped and then new again.
	waiting := kept(derive(nodeFacts("1", "agent:1", true)))
	for i := range waiting {
		waiting[i].Status = store.StatusPending
	}
	gone := collect.Facts{Kube: &collect.Kube{}, Files: nodeFacts("1", "agent:1", true).Files}
	if p := planScan(append(waiting, stored(unitItem("/x"), store.StatusAccepted)), append(derive(gone), unitItem("/x")), nil, true, covered, scanView{}); len(p.ops) != 0 {
		t.Errorf("waiting items: %+v", p.ops)
	}
	// Not when the names could not be read at all.
	f := nodeFacts("7", "", false)
	f.Processes[0].Exe = "/bin/other"
	f.Files = nil
	view := scanView{failed: map[string]bool{"kubernetes": true}}
	if p := planScan(base, derive(f), nil, true, covered, view); len(p.findings) != 0 || len(p.removed) != 0 {
		t.Errorf("names not read: %+v, removed %v", p.findings, p.removed)
	}
}

func TestFailedNodeStepIsNotCovered(t *testing.T) {
	got := coveredNow(nil, nil, []error{errors.New("kubernetes: cut off")})
	for _, l := range []string{"container", "file:manifest", "file:cni", "process_exe:container"} {
		if slices.Contains(got, l) {
			t.Errorf("covered %s", l)
		}
		if !slices.Contains(coveredNow(nil, nil, nil), l) {
			t.Errorf("a full scan does not cover %s", l)
		}
	}
}

func TestFollowUpsKeepOutOfContainers(t *testing.T) {
	var inc incident.Incident
	b, err := json.Marshal(map[string]any{"hosts": []string{"h"}, "events": []map[string]any{
		{"host": "h", "evidence": map[string]string{"container": "abc", "pid": "44", "exe": "/app/x", "cwd": "/app", "cmdline": "/app/x /etc/passwd"}},
	}})
	if err != nil || json.Unmarshal(b, &inc) != nil {
		t.Fatal(err)
	}
	inv := &Investigation{Allowed: allowedArgs(inc, nil)}
	inv.learn([]FollowResult{{FollowCheck: FollowCheck{Host: "h", Check: "process_detail"}, Output: "Name: x\n" + transport.OtherRoot + "another\nexe: /app/x\ncwd: /app\n"}})
	for kind, args := range inv.Allowed["h"] {
		for _, a := range args {
			if strings.HasPrefix(a, "/app") {
				t.Errorf("may look at the host's %s (%s)", a, kind)
			}
		}
	}
}

// A host can claim any number of programs in containers without a name.
func TestManyNamelessPrograms(t *testing.T) {
	facts := func(dir string) collect.Facts {
		f := collect.Facts{Kube: &collect.Kube{}}
		for i := range 20_000 {
			name := strings.Map(func(r rune) rune { return r + 'a' - '0' }, strconv.Itoa(i)) // numbers do not count in a key
			f.Processes = append(f.Processes, collect.Process{PID: i + 2, Exe: dir + name, In: &collect.InContainer{ID: strings.Repeat("a", 64), Kube: true}})
		}
		return f
	}
	covered := map[string]bool{}
	for _, l := range coveredNow(nil, nil, nil) {
		covered[l] = true
	}
	base := kept(derive(facts("/a/")))
	start := time.Now()
	if p := planScan(base, derive(facts("/b/")), nil, true, covered, scanView{}); p.added != 20_000 {
		t.Errorf("%d added", p.added)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("took %v", d)
	}
}
