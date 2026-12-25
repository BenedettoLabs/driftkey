package remedy

import (
	"regexp"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/checks"
)

const kubectlNote = "Run the kubectl commands where you normally manage the cluster, with your own access: Driftkey has none and needs none. " + evidenceNote

// savePod keeps a pod's description and log in the home folder of whoever
// manages the cluster. A pod can log without end.
func savePod(args, name string) Step {
	f := strings.TrimPrefix(saved("pod", name), saveDir+"/")
	return Step{Text: "Save the pod's description and log to driftkey-evidence in your home folder. The pod wrote the log, so read it with less or cat -v.",
		Command: "(umask 077; mkdir -p ~/driftkey-evidence && cd ~/driftkey-evidence && { kubectl get " + args + " -o yaml > " + f + ".yaml; kubectl logs --all-containers --limit-bytes=50000000 " + args + " > " + f + ".log; })"}
}

// madeBy shows what will start a pod again.
func madeBy(args string) Step {
	return Step{Text: "See what made the pod. With no answer, nothing starts it again, unless its description says it is from a file on the node.",
		Command: show("kubectl get " + args + " -o jsonpath='{range .metadata.ownerReferences[*]}{.kind}{\" \"}{.name}{\"\\n\"}{end}'")}
}

// copyFromContainer saves a file of a container. Seen from the host, a link in
// it that starts with / leads to the host's files, so a path with a link in it
// is refused.
func copyFromContainer(pid, p, dest string) string {
	return makeDir + "sudo sh -c 'cd \"/proc/$1/root\" || exit 1; set -f; IFS=/; f=.; for part in ${2#/}; do f=$f/$part; " +
		"if [ -L \"$f\" ]; then echo \"Nothing copied: ${f#.} is a link inside the container.\"; exit 0; fi; done; " +
		"if [ -f \"$f\" ]; then cp \"$f\" \"$3\"; else echo \"Nothing copied: there is no plain file at this path now.\"; fi' sh " + pid + " " + Quote(p) + " " + dest + " | cat -v"
}

// podOf splits the evidence's "namespace/pod" for a command.
func podOf(e map[string]string) (args string, ok bool) {
	ns, pod, ok := strings.Cut(e["pod"], "/")
	if !ok || ns == "" || pod == "" || strings.HasPrefix(ns, "-") || strings.HasPrefix(pod, "-") {
		return "", false
	}
	return "-n " + Quote(ns) + " pod/" + Quote(pod), true
}

// inContainer rewrites the guide of a process that runs in a container. Its
// paths are the container's own: the same path on the host is another file,
// which the ordinary guide would have moved away.
func inContainer(f checks.Finding) *Guide {
	e := f.Evidence
	if e["container"] == "" {
		return nil
	}
	switch f.CheckID {
	case "P1", "P2", "P3", "P4", "P5", "P7", "P8", "P10", "P11":
	default:
		return nil
	}
	pid := digits(e["pid"])
	g := &Guide{
		Investigate: []Step{
			{Text: "See the process and what started it.", Command: showAll(psOne(pid) + "; pstree -sp " + pid)},
			{Text: "See its connections. They are in the container's own network.", Command: show("{ sudo nsenter -t " + pid + " -n ss -tunap 2>/dev/null || sudo nsenter -t " + pid + " -n netstat -tunap; }")},
			{Text: "Save a copy of the running program before the container goes away.", Command: copyProgram(pid)},
			{Text: "Save the list of its open files.", Command: record(pid)},
		},
		Verify: "Rescan the host: the finding should be gone. If it comes back in a new pod, it is part of the image or its settings, or the way in is still open.",
		Note:   evidenceNote,
	}
	switch f.CheckID {
	case "P10":
		g.Investigate = append(g.Investigate, Step{Text: "See the sockets that read other programs' traffic, and ask whether the image is meant to do that.",
			Command: show("{ sudo nsenter -t " + pid + " -n ss -0 -n -e -b -p 2>/dev/null || sudo cat /proc/" + pid + "/net/packet; }")})
	case "P11":
		g.Investigate = append(g.Investigate, Step{Text: "Save the code from memory: it is nowhere else, and is gone when the process ends.", Command: saveCode(pid)})
	}
	for _, k := range []string{"script", "library"} {
		p := strings.TrimSuffix(e[k], " (deleted)")
		if strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "/memfd:") && !strings.Contains(p, "/../") {
			g.Investigate = append(g.Investigate, Step{Text: "Save the " + k + " it uses, from inside the container.", Command: copyFromContainer(pid, p, saved(k, p))})
			break
		}
	}
	args, ok := podOf(e)
	if !ok {
		find := Step{Text: "Find the container in your container tool by the start of its ID: " + safe(e["container"]) + "."}
		if e["container"] == "yes" { // only its other root folder is known
			find = Step{Text: "Find what started it: a container tool, or a service with a root folder of its own.", Command: show("sudo cat /proc/" + pid + "/cgroup")}
		}
		g.Contain = []Step{
			find,
			{Text: "Once you have the evidence, stop that container with the same tool. A service that watches it may start it again: turn that off first."},
		}
		return g
	}
	ns, _, _ := strings.Cut(e["pod"], "/")
	g.Note = kubectlNote
	g.Investigate = append(g.Investigate, savePod(args, e["pod"]), madeBy(args))
	g.Contain = []Step{
		{Text: "Keep new pods off this node while you look (the ones that run stay). Use the node's name for NODE.", Command: "kubectl cordon NODE"},
		{Text: "Once you have the evidence, stop the pod. What made it (a Deployment or DaemonSet, say) starts a clean copy, so scale that to zero or delete it instead if the image or the way in is bad.", Command: "kubectl delete " + args},
		{Text: "Treat the pod's service account and the secrets it could read as known to the attacker: replace them.", Command: show("kubectl get secrets -n " + Quote(ns))},
		{Text: "When you are done, let pods start on the node again.", Command: "kubectl uncordon NODE"},
	}
	return g
}

// kubeGuide is the response guide of a K check.
func kubeGuide(f checks.Finding, see Step) *Guide {
	e := f.Evidence
	pid := digits(e["pid"])
	path := e["path"]
	switch f.CheckID {
	case "K1":
		g := &Guide{
			Investigate: []Step{
				{Text: "Ask whether someone is using kubectl debug on this node, or whether a storage, update or driver add-on does this."},
				see,
				{Text: "See what started it.", Command: showAll("pstree -sp " + pid + "; sudo cat /proc/" + pid + "/cgroup")},
				{Text: "Save a copy of the running program.", Command: copyProgram(pid)},
				{Text: "Save the list of its open files and network connections.", Command: record(pid)},
			},
			Contain: []Step{
				{Text: "Keep new pods off the node (the ones that run stay). Use the node's name for NODE.", Command: "kubectl cordon NODE"},
			},
			Verify: "Rescan the host and go through every other change on it: this process could change anything there, and those changes stay when the pod is gone.",
			Note:   kubectlNote,
		}
		if args, ok := podOf(e); ok {
			g.Investigate = append(g.Investigate, savePod(args, e["pod"]), madeBy(args))
			g.Contain = append(g.Contain, Step{Text: "If nobody can explain it, stop the pod. If a Deployment or DaemonSet made it, delete that instead, or it comes back.", Command: "kubectl delete " + args})
		}
		// Outside its container, a process can leave the pod's group and
		// outlive it.
		g.Contain = append(g.Contain,
			stop(pid, "If nobody can explain it and it still runs, stop the process."),
			Step{Text: "If it was an attack, move the workloads to other nodes, build this node again, and replace the cluster credentials that were on it."},
			Step{Text: "Otherwise, when you are done, let pods start on the node again.", Command: "kubectl uncordon NODE"})
		return g
	case "K2":
		ns := e["namespace"]
		where := "-n " + Quote(ns)
		if ns == "" || strings.HasPrefix(ns, "-") {
			where = "-n NAMESPACE"
		}
		get := "kubectl get pods " + where + " -o wide"
		if strings.HasSuffix(where, " NAMESPACE") {
			get = "kubectl get pods -A -o wide"
		}
		save := savePod(where+" pod/POD", e["workload"])
		save.Text += " Use the pod's name for POD."
		return &Guide{
			Investigate: []Step{
				{Text: "Ask whether you or an add-on you installed made this workload: " + safe(strings.ReplaceAll(e["workload"], "/", "-")) + "."},
				{Text: "Find its pods.", Command: show(get)},
				save,
				madeBy(where + " pod/POD"),
				{Text: "See who made pods lately, if the cluster keeps an audit log. Recent events help too.", Command: show("kubectl get events -A --sort-by=.lastTimestamp")},
			},
			Contain: []Step{
				{Text: "If nobody can explain it, delete what made it (its Deployment, DaemonSet or Job), not only the pod. Do not delete network or storage add-ons: the node's pods stop working without them."},
				{Text: "Find out whose access was used to make it, and withdraw that."},
			},
			Verify: "Rescan the host. If the container was not yours, go through every other change on the host too.",
			Note:   kubectlNote,
		}
	case "K3":
		g := &Guide{
			Investigate: []Step{
				{Text: "Read the file. It can hold passwords, so do not paste it elsewhere.", Command: show("sudo cat " + file(path))},
				{Text: "See when it changed, and compare with when Kubernetes was last updated.", Command: showAll("sudo stat " + file(path) + "; stat /usr/bin/kubelet /usr/local/bin/k3s /usr/local/bin/rke2")},
			},
			Contain: []Step{
				move(path, "If nobody can explain it, move it out of the folder. The kubelet stops the pod of a file in its own manifests folder by itself. What k3s made from a file stays, so delete that with kubectl too."),
			},
			Verify: "Rescan the host: the finding should be gone.",
			Note:   "Never move etcd, kube-apiserver, kube-controller-manager or kube-scheduler away: the cluster stops without them. Compare those with a node you trust. " + evidenceNote,
		}
		if controlPlane[strings.TrimSuffix(base(path), ".yaml")] {
			copied := keep(path)
			copied.Text = "The cluster cannot run without this pod, so leave the file in place. Keep a copy outside the folder: the kubelet would start a copy inside it too."
			g.Contain = []Step{
				copied,
				{Text: "Compare it with another control plane node, or with what kubeadm would write, and correct only the lines that differ. A mistake stops the cluster, so work on one node at a time."},
			}
		}
		return g
	case "K4":
		return &Guide{
			Investigate: []Step{
				{Text: "See which addresses can reach the kubelet's ports.", Command: show(sockets("-tlnp") + " | grep -E ':(10250|10255) '")},
				{Text: "Find where it is set. Flags on the command line win over the file.", Command: show("sudo grep -rnE 'anonymous|readOnlyPort|read-only-port|AlwaysAllow' /var/lib/kubelet/config.yaml /etc/rancher /etc/default/kubelet /etc/sysconfig/kubelet /var/lib/kubelet/kubeadm-flags.env /etc/systemd/system 2>/dev/null")},
				{Text: "Ask what uses it: some old monitoring tools read the read-only port."},
			},
			Contain: []Step{
				{Text: "Block the ports 10250 and 10255 at your firewall for everything but the cluster's own machines."},
				{Text: "Turn it off where it is set: authentication.anonymous.enabled: false, authorization.mode: Webhook and readOnlyPort: 0. Keep a copy of the file, and restart the kubelet on one node first. Pods keep running meanwhile."},
			},
			Verify: "Check that the node is Ready (kubectl get nodes), then rescan the host.",
			Note:   "If it was open to the internet, look for pods and programs you do not know: attackers look for this port all the time.",
		}
	case "K5":
		return &Guide{
			Investigate: []Step{
				{Text: "See the file's rights and when they changed.", Command: show("sudo stat " + file(path))},
				{Text: "Ask which accounts need it. People who use kubectl can have their own copy."},
			},
			Contain: []Step{
				closeFile(path),
				{Text: "For k3s, also remove write-kubeconfig-mode from /etc/rancher/k3s/config.yaml or the service, or the next start opens the file again."},
				{Text: "If accounts you do not trust were on this host, replace the credentials."},
			},
			Verify: "Rescan the host: the finding should be gone.",
		}
	case "K6":
		dir := strings.TrimRight(path, "/")
		g := &Guide{
			Investigate: []Step{
				{Text: "See which files changed and when. Compare with your last update of Kubernetes or the network add-on.", Command: show("sudo ls -lac " + file(dir) + "/")},
				{Text: "See whether a package owns the folder. Network add-ons and k3s write files here without one.", Command: showAll(owners(dir))},
				{Text: "See which plugins the network settings use.", Command: show("sudo grep -rhoE '\"type\" *: *\"[^\"]*\"' /etc/cni/net.d /var/lib/rancher/k3s/agent/etc/cni/net.d 2>/dev/null | sort -u")},
			},
			Contain: []Step{
				{Text: "Save a copy of the folder.", Command: makeDir + "sudo tar -czf " + saved("folder", dir) + ".tar.gz -C " + file(dir) + " ."},
				{Text: "If a file is not the right one, install the package or the network add-on again. Do not delete plugins that the settings use: new pods cannot start without them."},
			},
			Verify: "Check that new pods still start, then rescan the host.",
			Note:   evidenceNote,
		}
		if strings.HasSuffix(dir, "/bin") || strings.HasSuffix(dir, "/cni") {
			g.Contain = append(g.Contain, Step{Text: "Only if no setting uses a file and nobody can explain it: move it away. Use its name for FILE.",
				Command: makeDir + "sudo mv -T " + file(dir) + "/FILE " + saveDir + "/removed-plugin-FILE"})
		}
		return g
	}
	return nil
}

// clusterFile matches the places where only root and Kubernetes write.
var clusterFile = regexp.MustCompile(`^(/etc|/root|/var/lib/rancher/(k3s|rke2)/(server|agent)|/var/lib/k0s/pki|/var/lib/kubelet/pki|/var/snap/microk8s)/`)

// closeFile takes a file away from other accounts. chmod follows links, so in
// somebody's home folder it runs with that account's rights.
func closeFile(p string) Step {
	st := Step{Text: "Take the right to read it from other accounts. Kubernetes itself runs as root and is not affected; kubectl then needs sudo or a copy of your own."}
	if clusterFile.MatchString(p) && !strings.Contains(p, "/../") {
		st.Command = "sudo chmod o-rwx " + file(p)
		return st
	}
	st.Text = "Take the right to read it from other accounts. This runs with the rights of the account it belongs to, so a link it left cannot make root change another file. If the file is not its own, this closes the folder instead."
	m := homeDir.FindStringSubmatch(p)
	if m == nil || !plainUser(m[1]) {
		st.Text = "Take the right to read it from other accounts (chmod o-rwx), with the rights of the account it belongs to, not as root: the account could swap the file for a link."
		return st
	}
	as := "sudo -u " + Quote(m[1]) + " chmod o-rwx "
	st.Command = as + file(p) + " || " + as + file(p[:strings.LastIndexByte(p, '/')])
	return st
}

var controlPlane = map[string]bool{"etcd": true, "kube-apiserver": true, "kube-controller-manager": true, "kube-scheduler": true, "kube-proxy": true, "cloud-controller-manager": true}
