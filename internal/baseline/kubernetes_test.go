package baseline

import (
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/checks"
	"github.com/BenedettoLabs/driftkey/internal/collect"
)

func podProc(pod, workload, image, exe string) collect.Process {
	return collect.Process{PID: 9, PPID: 1, Comm: "x", Exe: exe, Cmdline: exe,
		In: &collect.InContainer{ID: strings.Repeat("a", 64), Kube: true, Namespace: "shop", Pod: pod, Workload: workload, Image: image}}
}

func only(t *testing.T, items []Item, kind string) Item {
	t.Helper()
	got := byKind(items)[kind]
	if len(got) != 1 {
		t.Fatalf("%d items of kind %s: %+v", len(got), kind, got)
	}
	return got[0]
}

func TestPodProgramsAreKnownByImage(t *testing.T) {
	item := func(procs ...collect.Process) Item {
		return only(t, Derive(collect.Facts{Processes: procs}, nil), KindProcessExe)
	}
	first := item(podProc("web-7d-abcde", "web", "docker.io/library/nginx:1.28", "/usr/lib/v1.28/nginx"))
	for name, p := range map[string]collect.Process{
		"a new pod":      podProc("web-7d-zzzzz", "web", "nginx:1.28", "/usr/lib/v1.28/nginx"),
		"a new version":  podProc("web-8c-abcde", "web", "nginx:1.29", "/usr/lib/v1.29/nginx"),
		"another set-up": podProc("api-1", "api", "nginx:1.28", "/usr/lib/v1.28/nginx"),
	} {
		if it := item(p); it.Key != first.Key {
			t.Errorf("%s: %q, want %q", name, it.Key, first.Key)
		}
	}
	host := podProc("", "", "", "/usr/lib/v1.28/nginx")
	host.In = nil
	docker := podProc("", "", "", "/usr/lib/v1.28/nginx")
	docker.In.Kube = false
	for name, p := range map[string]collect.Process{
		"another program": podProc("web-1", "web", "nginx:1", "/bin/sh"),
		"another image":   podProc("web-1", "web", "evil/nginx:1", "/usr/lib/v1.28/nginx"),
		"no name":         podProc("", "", "", "/usr/lib/v1.28/nginx"),
		"the host's":      host,
	} {
		if it := item(p); it.Key == first.Key {
			t.Errorf("%s has the same key", name)
		}
	}
	// Docker's containers keep the keys they had before.
	if item(host).Key != item(docker).Key {
		t.Error("the key of a Docker program changed")
	}
	// One that ended during the scan is not a program of its own.
	item(podProc("", "", "", "/usr/lib/v1.28/nginx"), podProc("web-1", "web", "nginx:1", "/usr/lib/v1.28/nginx"))
	f, ok := DriftFinding(first, nil)
	if !ok || f.Severity != checks.Low || !strings.Contains(f.Title, "containers of nginx") || f.Evidence["workload"] != "shop/web" {
		t.Errorf("%+v", f)
	}
	// Hostile names cannot forge another key or grow without limit.
	a := item(podProc("p", "w", "a:b:/bin/sh", "/x"))
	b := item(podProc("p", "w", "a", "b:/bin/sh:/x"))
	if a.Key == b.Key {
		t.Error("forged key")
	}
	if it := item(podProc("p", "w", strings.Repeat("i", 5000), strings.Repeat("/e", 5000))); len(it.Key) > 1000 {
		t.Errorf("key of %d bytes", len(it.Key))
	}
}

func box(flags string, mounts ...collect.HostPath) collect.Container {
	c := collect.Container{ID: strings.Repeat("b", 64), Namespace: "kube-system", Pod: "agent-x", Workload: "agent", Name: "main", Image: "agent:1", Mounts: mounts}
	if flags != "" {
		c.Flags = strings.Split(flags, ",")
	}
	return c
}

func TestContainersWithPower(t *testing.T) {
	at := func(p string, ro bool) collect.HostPath {
		return collect.HostPath{Source: p, Target: "/x", ReadOnly: ro}
	}
	for _, c := range []struct {
		name string
		box  collect.Container
		sev  checks.Severity // "" for no item
	}{
		{"plain", box(""), ""},
		{"host network", box("hostnet"), ""},
		{"host processes", box("hostpid"), checks.Medium},
		{"logs", box("", at("/var/log", true), at("/var/lib/kubelet/pods/x/volumes/y", false)), ""},
		{"certificates", box("", at("/etc", true), at("/etc/ssl/certs", true)), ""},
		{"time zone", box("", at("/etc/localtime", false)), ""},
		{"privileged", box("privileged"), checks.Medium},
		{"admin right", box("sysadmin"), checks.Medium},
		{"privileged, host processes", box("privileged,hostpid"), checks.High},
		{"disk", box("", at("/", false)), checks.High},
		{"disk, reading", box("", at("/", true)), checks.Medium},
		{"socket, read-only", box("", at("/run/k3s/containerd/containerd.sock", true)), checks.High},
		{"folder of the socket", box("", at("/var/run", true)), checks.High},
		{"docker", box("", at("/var/run/docker.sock", false)), checks.High},
		{"cron", box("", at("/etc/cron.d", false)), checks.Medium},
		{"plugins", box("", at("/opt/cni/bin", false)), checks.Medium},
	} {
		got := byKind(Derive(collect.Facts{Kube: &collect.Kube{Containers: []collect.Container{c.box}}}, nil))[KindContainer]
		if c.sev == "" {
			if len(got) != 0 {
				t.Errorf("%s: %+v", c.name, got)
			}
			continue
		}
		if len(got) != 1 || LowRisk(got[0]) || Question(got[0]) == "" {
			t.Errorf("%s: %+v", c.name, got)
			continue
		}
		if f, ok := DriftFinding(got[0], nil); !ok || f.Severity != c.sev || f.CheckID != CheckContainer {
			t.Errorf("%s: %+v", c.name, f)
		}
	}
}

func TestContainerGainsPower(t *testing.T) {
	item := func(c collect.Container) Item { it, _ := containerItem(c); return it }
	old := item(box("privileged"))
	next := box("privileged", collect.HostPath{Source: "/", Target: "/host"})
	next.Pod, next.Image, next.ID = "agent-y", "agent:2", strings.Repeat("c", 64)
	cur := item(next)
	if old.Key != cur.Key || !Changed(old, cur) || Changed(cur, old) || Changed(cur, cur) {
		t.Errorf("%+v to %+v", old, cur)
	}
	f, ok := DriftFinding(cur, &old)
	if !ok || f.Severity != checks.High || !strings.Contains(f.Title, "more power") || f.Evidence["previous_power"] != "is privileged" {
		t.Errorf("%+v", f)
	}
}

// Two containers can share a key. The one that can do less must not hide the
// other, whichever is read first.
func TestContainersOfOneKeyAddUp(t *testing.T) {
	small, big := box("privileged"), box("", collect.HostPath{Source: "/", Target: "/host"})
	for _, l := range [][]collect.Container{{small, big}, {big, small}} {
		it := only(t, Derive(collect.Facts{Kube: &collect.Kube{Containers: l}}, nil), KindContainer)
		if it.Data["power"] != "can write to the host's whole disk\nis privileged" || it.Data["direct"] != "yes" || !strings.Contains(it.Label, "whole disk, is privileged") {
			t.Errorf("%+v", it)
		}
	}
}

func fileItem(t *testing.T, path, sha string, lines ...string) Item {
	t.Helper()
	f := collect.WatchedFile{Path: path, SHA256: sha, Size: 3, Owner: "root:600", Lines: lines}
	return only(t, Derive(collect.Facts{Files: []collect.WatchedFile{f}}, nil), KindFile)
}

func TestManifestAndPluginFindings(t *testing.T) {
	const own, mine = "/var/lib/rancher/k3s/server/manifests/coredns.yaml", "/etc/kubernetes/manifests/web.yaml"
	for _, c := range []struct {
		name  string
		path  string
		old   []string // nil for a new file
		cur   []string
		check string
		sev   checks.Severity
	}{
		{"new", mine, nil, []string{"image: a:1"}, "K3", checks.High},
		{"new version", mine, []string{"image: a:1"}, []string{"image: a:2"}, "K3", checks.Medium},
		{"gains rights", mine, []string{"image: a:1"}, []string{"image: a:1", "privileged: true"}, "K3", checks.High},
		{"gains the disk", own, []string{"image: a:1"}, []string{"image: a:1", "hostPath: /"}, "K3", checks.High},
		{"gains rights, k3s's file", own, []string{"image: a:1", "privileged: false"}, []string{"image: a:1", "privileged: True"}, "K3", checks.High},
		{"gains processes, k3s's file", own, []string{"image: a:1"}, []string{"image: a:1", "hostPID: yes"}, "K3", checks.High},
		{"says no, k3s's file", own, []string{"image: a:1"}, []string{"image: a:2", "privileged: False"}, "K3", checks.Low},
		{"update of k3s", own, []string{"image: a:1", "hostPath: /run/x"}, []string{"image: a:2"}, "K3", checks.Low},
		{"k3s's file, other image", own, []string{"image: a:1"}, []string{"image: b:1"}, "K3", checks.Medium},
		{"plugins", "/opt/cni/bin/", []string{"bridge 1", "loopback 2"}, []string{"bridge 9", "loopback 2"}, "K6", checks.Medium},
		{"first plugins", "/opt/cni/bin/", nil, []string{"bridge 1"}, "K6", checks.Medium},
	} {
		cur := fileItem(t, c.path, "new", c.cur...)
		var old *Item
		if c.old != nil {
			o := fileItem(t, c.path, "old", c.old...)
			old = &o
		}
		f, ok := DriftFinding(cur, old)
		if !ok || f.CheckID != c.check || f.Severity != c.sev || Question(cur) == "" {
			t.Errorf("%s: %+v", c.name, f)
		}
		if c.name == "plugins" && f.Evidence["changed"] != "bridge" {
			t.Errorf("changed = %q", f.Evidence["changed"])
		}
	}
}

func TestImageLayer(t *testing.T) {
	for p, want := range map[string]bool{
		"/var/lib/rancher/k3s/agent/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/108/fs/usr/bin/su": true,
		"/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/1/fs/bin/su":                         true,
		"/tmp/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/su":                                        false,
		"/usr/bin/su": false,
	} {
		if got := ImageLayer(Item{Kind: KindSUID, Data: map[string]string{"path": p}}); got != want {
			t.Errorf("%s: %v", p, got)
		}
	}
}
