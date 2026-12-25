package collect

import (
	"os"
	"strings"
	"testing"
)

func TestParseKubernetesOfAK3sNode(t *testing.T) {
	out, err := os.ReadFile("../../testdata/facts/kubernetes_k3s.txt")
	if err != nil {
		t.Fatal(err)
	}
	k, files, err := ParseKubernetes(out, "lima-dk-busy")
	if err != nil || k == nil {
		t.Fatal(k, err)
	}
	got := map[string]Container{}
	for _, c := range k.Containers {
		got[c.Workload+"/"+c.Name] = c
	}
	agent := got["node-agent/agent"]
	if agent.Namespace != "kube-system" || agent.Image != "busybox:1.36" || strings.Join(agent.Flags, ",") != "privileged,hostpid,hostnet" ||
		len(agent.Mounts) != 1 || agent.Mounts[0] != (HostPath{Source: "/", Target: "/host", ReadOnly: true}) {
		t.Errorf("agent = %+v", agent)
	}
	for _, w := range []string{"web/nginx", "coredns/coredns", "svclb-traefik-d22b63e4/lb-tcp-80", "legacy/legacy"} {
		if got[w].ID == "" {
			t.Errorf("no %s in %v", w, got)
		}
	}
	n, plugins := 0, 0
	for _, f := range files {
		if strings.HasSuffix(f.Path, ".yaml") {
			n++
		} else if f.Path == "/var/lib/rancher/k3s/data/cni/" && len(f.Lines) == 8 {
			plugins++
		}
	}
	if n != 14 || plugins != 1 {
		t.Errorf("%d manifests, %d plugin folders", n, plugins)
	}
}

func TestParseKubernetesHostile(t *testing.T) {
	id := strings.Repeat("a", 64)
	box := "box\t" + id + "\tcontainer\tns\tpod\tc\timg\t\tprivileged,evil,privileged\n"
	for _, c := range []struct {
		name, in string
		boxes    int
		files    int
		bad      bool
	}{
		{"nothing", "#END\n", 0, 0, false},
		{"empty", "", 0, 0, true},
		{"cut off", box, 1, 0, true},
		{"twice", box + box + "#END\n", 1, 0, false},
		{"bad id", strings.Replace(box, "aaa", "a/.", 1) + "#END\n", 0, 0, false},
		{"few fields", "box\t" + id + "\nmount\t" + id + "\tro\nmanifest\t/x\nplugins\t/x/\nline\nsetting\nopen\n#END\n", 0, 0, false},
		{"mount of another", "mount\t" + strings.Repeat("b", 64) + "\tro\t/\t/host\n#END\n", 0, 0, false},
		{"line of nothing", "line\tprivileged: true\n#END\n", 0, 0, false},
		{"odd size", "manifest\t/etc/x\t" + id + "\t-5\troot:600\n#END\n", 0, 0, false},
		{"relative", "manifest\tetc/x\t" + id + "\t5\troot:600\n#END\n", 0, 0, false},
		{"limit", box + "#CAP pwned by me 123\n#END\n", 1, 0, true},
		{"many", strings.Repeat("manifest\t/etc/x\t"+id+"\t5\troot:600\n", 5000) + "#END\n", 0, 400, false},
	} {
		k, files, err := ParseKubernetes([]byte(c.in), "h")
		n := 0
		if k != nil {
			n = len(k.Containers)
		}
		if n != c.boxes || len(files) != c.files || (err != nil) != c.bad {
			t.Errorf("%s: %d containers, %d files, %v", c.name, n, len(files), err)
		}
	}
	k, _, _ := ParseKubernetes([]byte("box\t"+id+"\tcontainer\tn\x1b[2Js\tp\u202eod\tc\t"+strings.Repeat("i", 9000)+"\t\tprivileged,evil\n#END\n"), "h")
	if c := k.Containers[0]; strings.ContainsAny(c.Namespace+c.Pod, "\x1b\u202e") || len(c.Image) != 512 || len(c.Flags) != 1 {
		t.Errorf("%+v", c)
	}
}

func TestWorkloadOf(t *testing.T) {
	for pod, want := range map[string]string{
		"web-747955b46d-dxws8": "web", "report-29970328-n65hm": "report", "node-agent-8mbr5": "node-agent", "db-0": "db",
		"kube-apiserver-node1.example": "kube-apiserver", "helm-install-traefik-hwct6": "helm-install-traefik",
		"svclb-traefik-d22b63e4-s8knt": "svclb-traefik-d22b63e4", "my-nginx": "my-nginx", "": "", "-bcdfg": "-bcdfg",
	} {
		if got := workloadOf(pod, "Node1.example"); got != want {
			t.Errorf("%q: %q, want %q", pod, got, want)
		}
	}
}

func TestImageRepo(t *testing.T) {
	for image, want := range map[string]string{
		"docker.io/library/nginx:alpine": "nginx", "nginx@sha256:abc": "nginx", "reg:5000/a/b": "reg:5000/a/b", "reg:5000/a/b:1@sha256:x": "reg:5000/a/b",
		"sha256:abcdef": "", "": "", "docker.io/rancher/pause:3": "rancher/pause",
	} {
		if got := ImageRepo(image); got != want {
			t.Errorf("%q: %q, want %q", image, got, want)
		}
	}
}

func TestProcessesInContainers(t *testing.T) {
	id := strings.Repeat("a", 64)
	row := func(pid string) string { return pid + "\t1\t0\tsh\t/bin/sh\t/\t\t\t\tsh\n" }
	scope := "/kubepods.slice/kubepods-pod1.slice/cri-containerd-" + id + ".scope"
	procs, err := ParseProcesses([]byte(row("10") + "#BOX\t10\t" + scope + "\thost\n" +
		row("11") + "#BOX\t11\t/system.slice/docker-" + id + ".scope\thost\n" +
		row("12") + "#BOX\t10\t" + scope + "\t\n" + // not the process above
		row("13") + "#BOX\t13\t/kubepods/pod1/short\t\n" + row("14") + "#BOX\tx\n#END\n"))
	if err != nil || len(procs) != 5 {
		t.Fatal(procs, err)
	}
	if in := procs[0].In; in == nil || !in.Kube || !in.HostRoot || in.ID != id {
		t.Errorf("pod process: %+v", in)
	}
	if in := procs[1].In; in == nil || in.Kube || in.HostRoot {
		t.Errorf("docker process: %+v", in)
	}
	for _, p := range procs[2:] {
		if p.In != nil {
			t.Errorf("%d: %+v", p.PID, p.In)
		}
	}
	labelProcesses(procs, &Kube{Containers: []Container{{ID: id, Namespace: "shop", Pod: "web-1", Workload: "web", Image: "nginx"}}})
	if procs[0].In.Where() != "shop/web" || procs[1].In.Where() != "" {
		t.Error(procs[0].In, procs[1].In)
	}
}

// Any account can make a group with this name below its own.
func TestBoxNamedByAnAccount(t *testing.T) {
	id := strings.Repeat("ab", 32)
	for group, want := range map[string]bool{
		"/kubepods.slice/kubepods-pod1.slice/cri-containerd-" + id + ".scope":                          true,
		"/kubepods/besteffort/pod1/" + id:                                                              true,
		"/user.slice/user-1000.slice/user@1000.service/kubepods.slice/cri-containerd-" + id + ".scope": false,
		"/user.slice/user-1000.slice/user@1000.service/app.slice/docker-" + id + ".scope":              false,
		"0::/user.slice/user-1000.slice/user@1000.service/kubepods/" + id:                              false,
	} {
		if pid, in := parseBox("#BOX\t7\t" + group + "\thost"); (in != nil) != want || (pid == 7) != want {
			t.Errorf("%s: %d %+v", group, pid, in)
		}
	}
}
