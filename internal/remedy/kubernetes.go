package remedy

import (
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/checks"
)

const kubectlNote = "Run the kubectl commands where you normally manage the cluster, with your own access: Driftkey has none and needs none. " + evidenceNote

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
	case "P1", "P2", "P3", "P4", "P5", "P7", "P8":
	default:
		return nil
	}
	pid := digits(e["pid"])
	g := &Guide{
		Investigate: []Step{
			{Text: "See the process and what started it.", Command: "ps -o pid,ppid,user,lstart,cmd -p " + pid + "; pstree -sp " + pid},
			{Text: "See its connections. They are in the container's own network.", Command: "sudo nsenter -t " + pid + " -n ss -tunap"},
			{Text: "Save a copy of the running program before the container goes away.", Command: "sudo cp /proc/" + pid + "/exe /root/evidence-" + pid + ".bin"},
		},
		Verify: "Rescan the host: the finding should be gone. If it comes back in a new pod, it is part of the image or its settings, or the way in is still open.",
		Note:   evidenceNote,
	}
	for _, k := range []string{"script", "library"} {
		if p := e[k]; strings.HasPrefix(p, "/") {
			g.Investigate = append(g.Investigate, Step{Text: "Save the " + k + " it uses, from inside the container.", Command: "sudo cp " + Quote("/proc/"+pid+"/root"+p) + " /root/evidence-" + pid + "-" + k})
			break
		}
	}
	args, ok := podOf(e)
	if !ok {
		g.Contain = []Step{
			{Text: "Find the container in your container tool by the start of its ID: " + safe(e["container"]) + "."},
			{Text: "Once you have the evidence, stop that container with the same tool. A service that watches it may start it again: turn that off first."},
		}
		return g
	}
	ns, _, _ := strings.Cut(e["pod"], "/")
	g.Note = kubectlNote
	g.Investigate = append(g.Investigate,
		Step{Text: "Check what the pod is meant to run, and save its description and log.", Command: "kubectl get " + args + " -o yaml > evidence-pod.yaml; kubectl logs --all-containers " + args + " > evidence-pod.log"})
	g.Contain = []Step{
		{Text: "Keep new pods off this node while you look (the ones that run stay). Use the node's name for NODE.", Command: "kubectl cordon NODE"},
		{Text: "Once you have the evidence, stop the pod. Its Deployment or DaemonSet starts a clean copy, so scale that to zero instead if the image or the way in is bad.", Command: "kubectl delete " + args},
		{Text: "Treat the pod's service account and the secrets it could read as known to the attacker: replace them.", Command: "kubectl get secrets -n " + Quote(ns)},
		{Text: "When you are done, let pods start on the node again.", Command: "kubectl uncordon NODE"},
	}
	return g
}

// kubeGuide is the response guide of a K check.
func kubeGuide(f checks.Finding) *Guide {
	e := f.Evidence
	q := Quote
	pid := digits(e["pid"])
	path := e["path"]
	switch f.CheckID {
	case "K1":
		g := &Guide{
			Investigate: []Step{
				{Text: "Ask whether someone is using kubectl debug on this node, or whether a storage, update or driver add-on does this."},
				{Text: "See the process, what started it and when.", Command: "ps -o pid,ppid,user,lstart,cmd -p " + pid + "; pstree -sp " + pid},
				{Text: "Save the program, its open files and its connections.", Command: "sudo cp /proc/" + pid + "/exe /root/evidence-" + pid + ".bin; (sudo ls -l /proc/" + pid + "/fd; sudo ss -tunap) | sudo tee /root/evidence-" + pid + ".txt"},
			},
			Contain: []Step{
				{Text: "Keep new pods off the node (the ones that run stay). Use the node's name for NODE.", Command: "kubectl cordon NODE"},
			},
			Verify: "Rescan the host and go through every other change on it: this process could change anything there, and those changes stay when the pod is gone.",
			Note:   kubectlNote,
		}
		if args, ok := podOf(e); ok {
			g.Investigate = append(g.Investigate, Step{Text: "See who made the pod and what it may do, and keep a copy.", Command: "kubectl get " + args + " -o yaml > evidence-pod.yaml"})
			g.Contain = append(g.Contain, Step{Text: "If nobody can explain it, stop the pod. If a Deployment or DaemonSet made it, remove that, or it comes back.", Command: "kubectl delete " + args})
		} else {
			g.Contain = append(g.Contain, Step{Text: "If nobody can explain it, stop the process.", Command: "sudo kill " + pid})
		}
		g.Contain = append(g.Contain, Step{Text: "If it was an attack, move the workloads to other nodes, build this node again, and replace the cluster credentials that were on it."})
		return g
	case "K2":
		ns := e["namespace"]
		get := "kubectl get pods -n " + q(ns) + " -o wide"
		if ns == "" || strings.HasPrefix(ns, "-") {
			get = "kubectl get pods -A -o wide"
		}
		return &Guide{
			Investigate: []Step{
				{Text: "Ask whether you or an add-on you installed made this workload: " + safe(strings.ReplaceAll(e["workload"], "/", "-")) + "."},
				{Text: "Find its pods, then look at who made them and what they run.", Command: get},
				{Text: "See who made pods lately, if the cluster keeps an audit log. Recent events help too.", Command: "kubectl get events -A --sort-by=.lastTimestamp"},
			},
			Contain: []Step{
				{Text: "If nobody can explain it, save its description, then delete what made it (its Deployment, DaemonSet or Job), not only the pod. Do not delete network or storage add-ons: the node's pods stop working without them."},
				{Text: "Find out whose access was used to make it, and withdraw that."},
			},
			Verify: "Rescan the host. If the container was not yours, go through every other change on the host too.",
			Note:   kubectlNote,
		}
	case "K3":
		g := &Guide{
			Investigate: []Step{
				{Text: "Read the file. It can hold passwords, so do not paste it elsewhere.", Command: "sudo cat " + q(path)},
				{Text: "See when it changed, and compare with when Kubernetes was last updated.", Command: "sudo stat " + q(path) + "; ls -l --time-style=full-iso /usr/bin/kubelet /usr/local/bin/k3s 2>/dev/null"},
			},
			Contain: []Step{
				{Text: "If nobody can explain it, move it out of the folder. The kubelet stops the pod of a file in its own manifests folder by itself. What k3s made from a file stays, so delete that with kubectl too.", Command: "sudo mv " + q(path) + " /root/quarantine-" + base(path)},
			},
			Verify: "Rescan the host: the finding should be gone.",
			Note:   "Never move etcd, kube-apiserver, kube-controller-manager or kube-scheduler away: the cluster stops without them. Compare those with a node you trust. " + evidenceNote,
		}
		if controlPlane[strings.TrimSuffix(base(path), ".yaml")] {
			g.Contain = []Step{
				{Text: "The cluster cannot run without this pod, so leave the file in place. Keep a copy outside the folder.", Command: "sudo cp -p " + q(path) + " /root/evidence-" + base(path)},
				{Text: "Compare it with another control plane node, or with what kubeadm would write, and correct only the lines that differ. A mistake stops the cluster, so work on one node at a time."},
			}
		}
		return g
	case "K4":
		g := &Guide{
			Investigate: []Step{
				{Text: "See which addresses can reach the kubelet's ports.", Command: "sudo ss -tlnp | grep -E ':(10250|10255) '"},
				{Text: "Find where it is set. Flags on the command line win over the file.", Command: "sudo grep -rnE 'anonymous|readOnlyPort|read-only-port|AlwaysAllow' /var/lib/kubelet/config.yaml /etc/rancher /etc/default/kubelet /var/lib/kubelet/kubeadm-flags.env 2>/dev/null"},
				{Text: "Ask what uses it: some old monitoring tools read the read-only port."},
			},
			Contain: []Step{
				{Text: "Block the ports 10250 and 10255 at your firewall for everything but the cluster's own machines."},
				{Text: "Turn it off where it is set: authentication.anonymous.enabled: false, authorization.mode: Webhook and readOnlyPort: 0. Keep a copy of the file, and restart the kubelet on one node first. Pods keep running meanwhile."},
			},
			Verify: "Check that the node is Ready (kubectl get nodes), then rescan the host.",
			Note:   "If it was open to the internet, look for pods and programs you do not know: attackers look for this port all the time.",
		}
		return g
	case "K5":
		return &Guide{
			Investigate: []Step{
				{Text: "See the file's rights and when they changed.", Command: "sudo stat " + q(path)},
				{Text: "Ask which accounts need it. People who use kubectl can have their own copy."},
			},
			Contain: []Step{
				{Text: "Take the right to read it from other accounts. Kubernetes itself runs as root and is not affected; kubectl then needs sudo or a copy of your own.", Command: "sudo chmod o-rwx " + q(path)},
				{Text: "For k3s, also remove write-kubeconfig-mode from /etc/rancher/k3s/config.yaml or the service, or the next start opens the file again."},
				{Text: "If accounts you do not trust were on this host, replace the credentials."},
			},
			Verify: "Rescan the host: the finding should be gone.",
		}
	case "K6":
		return &Guide{
			Investigate: []Step{
				{Text: "See which files changed and when. Compare with your last update of Kubernetes or the network add-on.", Command: "sudo ls -la --time-style=full-iso " + q(path)},
				{Text: "See whether packages own the files, and whether they still match.", Command: "dpkg -S " + q(path) + " 2>/dev/null || rpm -qf " + q(path)},
			},
			Contain: []Step{
				{Text: "Save a copy of the folder.", Command: "sudo tar -czf /root/evidence-cni.tar.gz -C " + q(path) + " ."},
				{Text: "If a file is not the right one, install the package or the network add-on again. Do not delete plugins: new pods cannot start without them."},
			},
			Verify: "Check that new pods still start, then rescan the host.",
			Note:   evidenceNote,
		}
	}
	return nil
}

var controlPlane = map[string]bool{"etcd": true, "kube-apiserver": true, "kube-controller-manager": true, "kube-scheduler": true, "kube-proxy": true, "cloud-controller-manager": true}
