package checks

import (
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

func inPod(p collect.Process, onHost bool) collect.Process {
	p.In = &collect.InContainer{ID: strings.Repeat("a", 64), Kube: true, HostRoot: onHost, Namespace: "shop", Pod: "web-1", Workload: "web", Name: "main", Image: "web:1"}
	return p
}

func TestK1PodOnHost(t *testing.T) {
	for _, c := range []struct {
		name string
		p    collect.Process
		sev  Severity // "" for no finding
	}{
		{"in its container", inPod(proc(9, 1, "sh", "/bin/sh", "sh"), false), ""},
		{"host's own", proc(9, 1, "sh", "/bin/sh", "sh"), ""},
		{"shell", inPod(proc(9, 1, "sh", "/usr/bin/dash", "sh -i"), true), High},
		{"shell seen through the mount", inPod(proc(9, 1, "sh", "/host/usr/bin/dash", "/bin/sh"), true), High},
		{"python", inPod(proc(9, 1, "python3", "/usr/bin/python3.12", "python3 x.py"), true), High},
		{"dropped program", inPod(proc(9, 1, "x", "/tmp/usr/bin/x", "x"), true), High},
		{"storage add-on", inPod(proc(9, 1, "iscsid", "/usr/sbin/iscsid", "iscsid"), true), Medium},
		{"starting", inPod(proc(9, 1, "runc", "/usr/sbin/runc", "runc init"), true), ""},
		{"starting, k3s", inPod(proc(9, 1, "runc", "/var/lib/rancher/k3s/data/ab/bin/runc", "runc init"), true), ""},
		{"starting, copied", inPod(proc(9, 1, "runc:[2:INIT]", "/memfd:runc_cloned:/proc/self/exe (deleted)", "runc init"), true), ""},
		{"called runc", inPod(proc(9, 1, "runc", "/tmp/runc", "runc"), true), High},
	} {
		got := runCheck(t, "K1", facts(c.p))
		if c.sev == "" {
			if len(got) != 0 {
				t.Errorf("%s: %+v", c.name, got)
			}
			continue
		}
		if len(got) != 1 || got[0].Severity != c.sev || got[0].Key != "K1:shop/web:main" || got[0].Evidence["pod"] != "shop/web-1" {
			t.Errorf("%s: %+v", c.name, got)
		}
	}
	// One tool is often several processes: one finding, about the worst.
	got := runCheck(t, "K1", facts(inPod(proc(9, 1, "iscsid", "/usr/sbin/iscsid", ""), true), inPod(proc(12, 9, "sh", "/usr/bin/dash", "sh"), true)))
	if len(got) != 1 || got[0].Severity != High || got[0].Evidence["pid"] != "12" {
		t.Errorf("%+v", got)
	}
}

func TestDetectionsInContainersSayWhere(t *testing.T) {
	p := inPod(proc(9, 1, "x", "/tmp/x", "/tmp/x"), false)
	got := RunAll(facts(p))
	if len(got) != 1 || got[0].CheckID != "P2" || !strings.HasSuffix(got[0].Title, "(in a container of shop/web)") || got[0].Evidence["image"] != "web:1" {
		t.Errorf("%+v", got)
	}
	// The pod's name is not part of the key, or every new pod would be news.
	q := p
	in := *p.In
	in.Pod, in.ID = "web-2", strings.Repeat("b", 64)
	q.In = &in
	if again := RunAll(facts(q)); again[0].Key != got[0].Key {
		t.Errorf("%q, then %q", got[0].Key, again[0].Key)
	}
}

func TestK4OpenKubelet(t *testing.T) {
	listen := func(name, addr string, port int) collect.Facts {
		return collect.Facts{Sockets: []collect.Socket{{Proto: "tcp", State: "LISTEN", LocalAddr: addr, LocalPort: port, Procs: []collect.SocketProc{{Name: name, PID: 5}}}}}
	}
	settings := func(v ...string) collect.Facts {
		k := &collect.Kube{}
		for i := 0; i+1 < len(v); i += 2 {
			k.Settings = append(k.Settings, collect.KubeSetting{Path: "/var/lib/kubelet/config.yaml", Name: v[i], Value: v[i+1]})
		}
		return collect.Facts{Kube: k}
	}
	flags := func(f collect.Facts, comm, cmd string) collect.Facts {
		f.Processes = append(f.Processes, proc(5, 1, comm, "/usr/bin/"+comm, cmd))
		return f
	}
	for _, c := range []struct {
		name string
		f    collect.Facts
		key  string
	}{
		{"nothing", collect.Facts{}, ""},
		{"open", settings("anonymous-auth", "true", "authorization-mode", "AlwaysAllow"), "K4:open"},
		{"asks the cluster", settings("anonymous-auth", "true", "authorization-mode", "Webhook"), ""},
		{"needs a login", settings("anonymous-auth", "false", "authorization-mode", "AlwaysAllow"), ""},
		{"flags win", flags(settings("anonymous-auth", "true", "authorization-mode", "AlwaysAllow"), "kubelet", "kubelet --anonymous-auth=false"), ""},
		{"flags open it", flags(collect.Facts{}, "kubelet", "kubelet --anonymous-auth=true --authorization-mode=AlwaysAllow"), "K4:open"},
		{"k3s", flags(collect.Facts{}, "k3s-server", "k3s server --kubelet-arg=anonymous-auth=true --kubelet-arg=authorization-mode=AlwaysAllow"), "K4:open"},
		{"the server's flag, not the kubelet's", flags(collect.Facts{}, "k3s-server", "k3s server --anonymous-auth=true --authorization-mode=AlwaysAllow"), ""},
		{"read-only port", listen("kubelet", "0.0.0.0", 10255), "K4:readonly"},
		{"read-only port inside", listen("kubelet", "127.0.0.1", 10255), ""},
		{"another program there", listen("nginx", "0.0.0.0", 10255), ""},
	} {
		got := runCheck(t, "K4", c.f)
		if c.key == "" && len(got) != 0 || c.key != "" && (len(got) != 1 || got[0].Key != c.key) {
			t.Errorf("%s: %+v", c.name, got)
		}
	}
}

func TestK5OpenCredentials(t *testing.T) {
	got := runCheck(t, "K5", collect.Facts{Kube: &collect.Kube{Open: []collect.OpenFile{{Path: "/etc/rancher/k3s/k3s.yaml", Owner: "root:root", Mode: "644"}}}})
	if len(got) != 1 || got[0].Severity != Medium || got[0].Key != "K5:/etc/rancher/k3s/k3s.yaml" {
		t.Errorf("%+v", got)
	}
}

func TestP10InAPodKeepsTheContainersID(t *testing.T) {
	f := facts(inPod(proc(9, 1, "x", "/tmp/x", "/tmp/x"), false))
	f.PacketSocks = []collect.PacketSocket{{Kind: "packet", Proto: "0003", PID: 9, Comm: "x", Exe: "/tmp/x", OtherRoot: true}}
	if got := runCheck(t, "P10", f); len(got) != 1 || got[0].Evidence["container"] != strings.Repeat("a", 12) {
		t.Errorf("%+v", got)
	}
}
