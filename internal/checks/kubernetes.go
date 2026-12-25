package checks

import (
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

// containerEvidence names the container of a process. Its short ID and the
// pod's name change with every new pod, so they are never part of a key.
func containerEvidence(ev map[string]string, in *collect.InContainer) {
	if in == nil {
		return
	}
	ev["container"] = in.ID[:min(len(in.ID), 12)]
	for k, v := range map[string]string{"workload": in.Where(), "container_name": in.Name, "image": in.Image} {
		if v != "" {
			ev[k] = v
		}
	}
	if in.Pod != "" {
		ev["pod"] = in.Namespace + "/" + in.Pod
	}
}

// inTitle adds to a finding about a process in a container where that is. The
// paths it shows are the container's own.
func inTitle(f *Finding) {
	if f.Evidence["container"] == "" || f.CheckID == "K1" {
		return
	}
	where := "a container"
	if w := f.Evidence["workload"]; w != "" {
		where += " of " + short(w)
	}
	f.Title += " (in " + where + ")"
	f.Detail += " It runs in " + where + ", so its paths are inside the container, not on the host."
}

// ---- K1: a pod's process works in the host's own file system ----

type podOnHost struct{}

func (podOnHost) ID() string        { return "K1" }
func (podOnHost) Technique() string { return "T1611" }

// starters are the programs of container runtimes that run on the host but are
// counted as part of a pod, some only for a moment while it starts.
var starters = set("runc", "crun", "youki", "conmon", "conmonrs", "runsc", "kata-runtime", "virtiofsd", "cloud-hypervisor", "firecracker")

func podStarter(p collect.Process) bool {
	exe := trimDeleted(p.Exe)
	if strings.HasPrefix(exe, "/memfd:runc_cloned:") {
		return strings.HasPrefix(p.Comm, "runc")
	}
	b := path.Base(exe)
	known := starters[b] || strings.HasPrefix(b, "containerd-shim") || strings.HasPrefix(b, "qemu-system-")
	return known && underAny(exe, "/usr/", "/opt/kata/", "/snap/", "/var/lib/rancher/", "/var/lib/k0s/")
}

// Run reports one finding per container: a tool run through a pod is often
// several processes at once.
func (c podOnHost) Run(f collect.Facts) []Finding {
	type group struct {
		worst collect.Process
		sev   Severity
		progs []string
	}
	groups := map[string]*group{}
	for _, p := range f.Processes {
		if p.In == nil || !p.In.HostRoot || p.Exe == "" || podStarter(p) {
			continue
		}
		sev := Medium
		if identify(p).name() != "" || identify(p).applet || !hostProgram(p) {
			sev = High
		}
		key := "K1:" + p.In.Where() + ":" + p.In.Name
		g := groups[key]
		if g == nil {
			g = &group{}
			groups[key] = g
		}
		if g.sev == "" || sev.Rank() > g.sev.Rank() || sev == g.sev && p.PID < g.worst.PID {
			g.worst, g.sev = p, sev
		}
		if len(g.progs) < 10 && !slices.Contains(g.progs, p.Exe) {
			g.progs = append(g.progs, p.Exe)
		}
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var out []Finding
	for _, k := range keys {
		g := groups[k]
		ev := evidence(g.worst)
		slices.Sort(g.progs)
		ev["programs"] = strings.Join(g.progs, " | ")
		who := g.worst.In.Where()
		if who == "" {
			who = "a pod Driftkey could not name"
		}
		out = append(out, Finding{
			CheckID: c.ID(), Technique: c.Technique(), Severity: g.sev,
			Title: "A pod works directly on the host: " + short(who) + " runs " + short(shownName(g.worst)),
			Detail: "This process was started by a Kubernetes pod, but its root folder is the host's own, so it has left its container and " +
				"can read and change the host like any program on it. Attackers do this with a privileged pod to take over a node. Administrators do it with " +
				"kubectl debug, and some storage, update and driver add-ons run a system tool this way (rated medium unless it is a shell or a network tool).",
			Evidence: ev,
			Key:      k,
		})
	}
	return out
}

func shownName(p collect.Process) string {
	if n := path.Base(trimDeleted(p.Exe)); n != "." && n != "/" {
		return n
	}
	return p.Comm
}

// hostProgram reports a program in one of the host's system folders. Seen from
// outside, a process that only changed its root folder shows the folder the
// host is mounted on first.
var systemProgram = regexp.MustCompile(`^(/[A-Za-z0-9_-]+){0,2}/(usr/|usr/local/)?s?bin/[^/]+$|^(/[A-Za-z0-9_-]+){0,2}/usr/lib(exec)?/[^.]`)

func hostProgram(p collect.Process) bool {
	exe := p.Exe
	return systemProgram.MatchString(exe) && !strings.HasSuffix(exe, deletedSuffix) && unusualPlace(exe) == "" &&
		!strings.Contains(exe, "/tmp/") && !strings.Contains(exe, "/dev/shm/")
}

// ---- K4: the kubelet lets anyone in ----

type openKubelet struct{}

func (openKubelet) ID() string        { return "K4" }
func (openKubelet) Technique() string { return "T1133" }

var kubeletArg = regexp.MustCompile(`(?:^|\s)--(kubelet-arg[= ]+"?-{0,2})?(anonymous-auth|authorization-mode|read-only-port)[= ]+([A-Za-z0-9,]+)`)

// isKubelet reports a process that is a kubelet, or has one built in.
func isKubelet(name string) (kubelet, builtIn bool) {
	switch name {
	case "kubelet", "kubelite":
		return true, false
	case "k3s", "k3s-server", "k3s-agent", "rke2", "k0s":
		return true, true
	}
	return false, false
}

func (c openKubelet) Run(f collect.Facts) []Finding {
	set := map[string]collect.KubeSetting{}
	if f.Kube != nil {
		for _, s := range f.Kube.Settings {
			set[s.Name] = s
		}
	}
	for _, p := range f.Processes {
		is, builtIn := isKubelet(p.Comm)
		if !is || p.In != nil {
			continue
		}
		for _, m := range kubeletArg.FindAllStringSubmatch(p.Cmdline, 20) {
			// Beside a server built in, a plain flag belongs to that server.
			if builtIn == (m[1] != "") {
				set[m[2]] = collect.KubeSetting{Path: "command line of " + p.Comm, Name: m[2], Value: m[3]}
			}
		}
	}
	var out []Finding
	if a, z := set["anonymous-auth"], set["authorization-mode"]; strings.EqualFold(a.Value, "true") && z.Value == "AlwaysAllow" {
		out = append(out, Finding{
			CheckID: c.ID(), Technique: c.Technique(), Severity: High,
			Title: "The kubelet accepts commands from anyone who can reach it",
			Detail: "It allows requests without a login (anonymous-auth) and lets every request do anything (AlwaysAllow). Whoever can reach " +
				"its port, usually 10250, can run commands in every pod on this node. Attackers scan the internet for this.",
			Evidence: map[string]string{"anonymous_auth": a.Value, "authorization_mode": z.Value, "path": z.Path, "anonymous_auth_set_in": a.Path},
			Key:      "K4:open",
		})
	}
	port := 10255
	if n, err := strconv.Atoi(set["read-only-port"].Value); err == nil && n > 0 && n < 65536 {
		port = n
	}
	for _, s := range f.Sockets {
		if s.Proto != "tcp" || s.State != "LISTEN" || s.LocalPort != port || strings.HasPrefix(s.LocalAddr, "127.") || s.LocalAddr == "::1" || s.LocalAddr == "[::1]" {
			continue
		}
		if !slices.ContainsFunc(s.Procs, func(p collect.SocketProc) bool { is, _ := isKubelet(p.Name); return is }) {
			continue
		}
		out = append(out, Finding{
			CheckID: c.ID(), Technique: c.Technique(), Severity: Medium,
			Title: "The kubelet's read-only port is open: " + strconv.Itoa(port),
			Detail: "Anyone who can reach this port can list the pods on this node with their settings, without a login. " +
				"It changes nothing by itself, but it shows an attacker where to go next. Kubernetes has it turned off unless someone turns it on.",
			Evidence: map[string]string{"addr": s.LocalAddr, "port": strconv.Itoa(port), "path": set["read-only-port"].Path},
			Key:      "K4:readonly",
		})
		break
	}
	return out
}

// ---- K5: credentials for the cluster that every account can read ----

type openCredentials struct{}

func (openCredentials) ID() string        { return "K5" }
func (openCredentials) Technique() string { return "T1552.001" }

func (c openCredentials) Run(f collect.Facts) []Finding {
	if f.Kube == nil {
		return nil
	}
	var out []Finding
	for _, o := range f.Kube.Open {
		out = append(out, Finding{
			CheckID: c.ID(), Technique: c.Technique(), Severity: Medium,
			Title: "Every account on this host can read the cluster's credentials in " + o.Path,
			Detail: "This file lets its reader act in the Kubernetes cluster, often as its administrator. Any account or hacked service on this " +
				"host that is not in a container can read it and take over the cluster. Setup guides often open it on purpose to make kubectl work without sudo.",
			Evidence: map[string]string{"path": o.Path, "owner": o.Owner, "mode": o.Mode},
			Key:      "K5:" + o.Path,
		})
	}
	return out
}
