package baseline

// Items of a Kubernetes node. Pods come and go all day, so nothing here is
// keyed by a pod: programs are keyed by their image, and containers with power
// over the host by their workload.

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/checks"
	"github.com/BenedettoLabs/driftkey/internal/collect"
)

// Checks that compare a node with its baseline.
const (
	CheckContainer = "K2"
	CheckManifest  = "K3"
	CheckPlugins   = "K6"
)

// Groups of the node's files, and of programs in containers.
const (
	GroupManifest  = "manifest"
	GroupCNI       = "cni"
	GroupContainer = "container"
)

// KubeGroups lists the groups of files that the Kubernetes collector reads.
var KubeGroups = []string{GroupManifest, GroupCNI}

var digitRuns = regexp.MustCompile(`[0-9]+`)

// steady is a name without its numbers: builds, versions and copies of the
// same thing count as one.
func steady(s string) string { return digitRuns.ReplaceAllString(s, "#") }

// field is one part of a key made of several: it cannot hold the ':' between.
func field(s string) string {
	return part(strings.NewReplacer("%", "%25", ":", "%3A").Replace(s))
}

func imageName(image string) string {
	if r := collect.ImageRepo(image); r != "" {
		return r
	}
	return "an image without a name"
}

// containerProgram is the item of a program that runs in a pod. It is apart
// from the host's program of the same path, and known by image. When the node's
// files did not name the container, that is said instead.
func containerProgram(p collect.Process) Item {
	image, shown := "?", "a container Driftkey could not name"
	if p.In.Workload != "" {
		image = imageName(p.In.Image)
		shown = "containers of " + image
	}
	return Item{
		Kind:  KindProcessExe,
		Key:   "container:" + field(image) + ":" + part(steady(p.Exe)),
		Label: p.Exe + " in " + shown,
		Data:  map[string]string{"exe": p.Exe, "image": image, "workload": p.In.Where()},
	}
}

// programPlace names where a container's program runs.
func programPlace(d map[string]string) string {
	if d["image"] == "?" {
		return "a container Driftkey could not name"
	}
	return "containers of " + d["image"]
}

// podPrograms are the programs of the pods that have a name.
func podPrograms(procs []collect.Process) map[string]bool {
	out := map[string]bool{}
	for _, p := range procs {
		if inPod(p) && p.In.Workload != "" {
			out[p.Exe] = true
		}
	}
	return out
}

// inPod reports a process of a Kubernetes pod.
func inPod(p collect.Process) bool { return p.In != nil && p.In.Kube }

var socketName = regexp.MustCompile(`(^|/)(containerd|docker|crio|podman|cri-dockerd)\.sock(\.ttrpc)?$`)

// socketFolders hold the runtime's socket on the usual kinds of node.
var socketFolders = []string{"/run", "/var/run", "/run/containerd", "/var/run/containerd", "/run/k3s", "/run/k3s/containerd", "/var/run/k3s",
	"/var/run/k3s/containerd", "/run/crio", "/var/run/crio", "/run/k0s", "/run/k0s/containerd", "/var/snap/microk8s/common/run"}

// hostFolders are places where writing one file is enough to run a program as
// root on the host.
var hostFolders = []string{"/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/root", "/home", "/var", "/var/lib", "/opt", "/proc", "/dev", "/sys",
	"/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/systemd", "/etc/systemd/system", "/etc/ssh", "/etc/sudoers.d", "/etc/pam.d", "/var/spool/cron",
	"/usr/bin", "/usr/sbin", "/usr/local", "/usr/local/bin", "/usr/lib", "/usr/lib/systemd", "/lib/systemd", "/var/lib/kubelet",
	"/etc/kubernetes", "/etc/kubernetes/manifests", "/var/lib/rancher", "/var/lib/rancher/k3s", "/var/lib/rancher/k3s/server", "/var/lib/rancher/k3s/server/manifests",
	"/etc/cni", "/etc/cni/net.d", "/opt/cni", "/opt/cni/bin"}

// powers says how a container could take over its host, worst first, and
// whether that needs no more than using what it was given.
func powers(c collect.Container) (list []string, direct bool) {
	has := func(f string) bool { return slices.Contains(c.Flags, f) }
	for _, m := range c.Mounts {
		switch {
		case m.Source == "/" && !m.ReadOnly:
			list, direct = append(list, "can write to the host's whole disk"), true
		case m.Source == "/":
			list = append(list, "can read the host's whole disk")
		case socketName.MatchString(m.Source) || slices.Contains(socketFolders, m.Source):
			// A read-only mount does not limit what goes through a socket.
			list, direct = append(list, "can reach the container runtime ("+m.Source+")"), true
		case !m.ReadOnly && slices.Contains(hostFolders, m.Source):
			list = append(list, "can write to the host's "+m.Source)
		}
	}
	switch {
	case has("privileged"):
		list = append(list, "is privileged")
	case has("sysadmin"):
		list = append(list, "has the CAP_SYS_ADMIN right")
	}
	if has("hostpid") {
		list = append(list, "sees the host's processes")
		direct = direct || has("privileged")
	}
	slices.Sort(list)
	return slices.Compact(list), direct
}

// containerItem is the item of a container with power over its host; ok is
// false for all others. Sharing the host's network alone does not count.
func containerItem(c collect.Container) (it Item, ok bool) {
	list, direct := powers(c)
	if len(list) == 0 {
		return it, false
	}
	image, where := imageName(c.Image), c.Namespace+"/"+c.Workload
	d := map[string]string{"workload": where, "namespace": c.Namespace, "name": c.Name, "image": image, "power": strings.Join(list, "\n")}
	if direct {
		d["direct"] = "yes"
	}
	return Item{
		Kind:  KindContainer,
		Key:   field(steady(where)) + ":" + field(steady(c.Name)) + ":" + part(image),
		Label: containerLabel(d),
		Data:  d,
	}, true
}

func containerLabel(d map[string]string) string {
	return fmt.Sprintf("%s (container %s, image %s) %s", d["workload"], d["name"], d["image"], strings.ReplaceAll(d["power"], "\n", ", "))
}

// joinPower is the item of two containers with one key: what either can do
// counts, or the first one read would hide the other.
func joinPower(a, b Item) Item {
	list := append(strings.Split(a.Data["power"], "\n"), strings.Split(b.Data["power"], "\n")...)
	slices.Sort(list)
	a.Data["power"] = strings.Join(slices.Compact(list), "\n")
	if b.Data["direct"] != "" {
		a.Data["direct"] = b.Data["direct"]
	}
	a.Label = containerLabel(a.Data)
	return a
}

// morePower reports a container that can now do something it could not before.
func morePower(old, cur map[string]string) bool {
	had := strings.Split(old["power"], "\n")
	return slices.ContainsFunc(strings.Split(cur["power"], "\n"), func(p string) bool { return p != "" && !slices.Contains(had, p) })
}

func containerFinding(f *checks.Finding, it Item, old *Item) {
	d := it.Data
	list := strings.ReplaceAll(d["power"], "\n", ", ")
	delete(f.Evidence, "direct")
	f.Technique, f.Severity = "T1610", checks.Medium
	f.Title = fmt.Sprintf("New container with power over the host: %s (%s)", d["workload"], d["image"])
	if old != nil {
		f.Title = fmt.Sprintf("Container has more power over the host than before: %s (%s)", d["workload"], d["image"])
		f.Evidence["previous_power"] = old.Data["power"]
	}
	f.Detail = "The container " + d["name"] + " " + list + ". Whoever controls it can take over this node, and from there often the cluster. " +
		"Network, storage and monitoring add-ons need such rights; attackers who can create pods use the same rights to get out of a container. " +
		"If you or an add-on you installed made this workload, mark it as expected."
	if d["direct"] == "yes" {
		f.Severity = checks.High
	}
}

// manifestData adds what stands out in a pod the node starts by itself.
func manifestData(f collect.WatchedFile, d map[string]string) {
	var runs, images []string
	for _, l := range f.Lines {
		k, v, _ := strings.Cut(l, ": ")
		switch k {
		case "image":
			if r := collect.ImageRepo(v); r != "" && !slices.Contains(images, r) {
				images = append(images, r)
			}
		case "privileged", "hostPID":
			// YAML has many ways to say yes, and few to say no.
			if !slices.Contains([]string{"false", "no", "off", "n", "null", "~"}, strings.ToLower(v)) {
				runs = append(runs, l)
			}
		case "hostPath":
			p := path.Clean(v)
			if p == "/" || socketName.MatchString(p) || slices.Contains(socketFolders, p) || slices.Contains(hostFolders, p) {
				runs = append(runs, l)
			}
		}
	}
	slices.Sort(images)
	if len(images) > 0 {
		d["images"] = strings.Join(images, "\n")
	}
	if len(runs) > 0 {
		d["runs"] = strings.Join(runs, "\n")
	}
}

// ownManifests are the files k3s and RKE2 write again at every start, so an
// update changes them.
var ownManifests = regexp.MustCompile(`^/var/lib/rancher/(k3s|rke2)/server/manifests/(ccm|coredns|gateway-api-crd|local-storage|rolebindings|runtimes|traefik|metrics-server/[a-z-]+|rke2-[a-z0-9-]+)\.yaml$`)

// kubeFileFinding words the finding for a manifest or a folder of plugins.
func kubeFileFinding(group string, it Item, old *Item, f *checks.Finding) {
	d := it.Data
	verb := "New"
	var before map[string]string
	if old != nil {
		verb, before = "Changed", old.Data
	}
	if group == GroupCNI {
		what := "plugins"
		if !strings.HasSuffix(d["path"], "/bin/") && !strings.HasSuffix(d["path"], "/data/cni/") {
			what = "settings"
		}
		f.Technique, f.Severity = "T1554", checks.Medium
		f.Title = fmt.Sprintf("%s container network %s in %s", verb, what, d["path"])
		f.Detail = "The container runtime runs the plugins in this folder as root on the host each time a pod starts or stops. An update of Kubernetes or of the " +
			"network add-on changes them; attackers replace one to get their program started again and again. If you updated either, mark it as expected."
		if names := changedNames(before["content"], d["content"]); old != nil && names != "" {
			f.Evidence["changed"] = names
			f.Detail += " Different now: " + names + "."
		}
		return
	}
	// A new pod started by the node itself is as serious as a new service.
	f.Technique, f.Severity = "T1610", checks.Medium
	f.Title = fmt.Sprintf("%s pod that the node starts by itself: %s", verb, d["path"])
	f.Detail = "Kubernetes starts whatever the files in this folder describe, without asking anyone, and starts it again when it is stopped. " +
		"Attackers with root on a node put a file here to stay. An update of Kubernetes changes the files it brought itself. If you added or updated it, mark it as expected."
	switch {
	case old == nil:
		f.Severity = checks.High
	case newRuns(d, before):
		f.Severity = checks.High
		f.Detail += " It now asks for power over the host; check the lines marked in the evidence."
	case ownManifests.MatchString(d["path"]) && d["images"] == before["images"]:
		f.Severity = checks.Low
	}
}

// changedNames lists the files whose line is new or different.
func changedNames(old, cur string) string {
	had := map[string]bool{}
	for _, l := range strings.Split(old, "\n") {
		had[l] = true
	}
	var names []string
	for _, l := range strings.Split(cur, "\n") {
		if l != "" && !had[l] && len(names) < 10 {
			if i := strings.LastIndexByte(l, ' '); i > 0 {
				names = append(names, l[:i])
			}
		}
	}
	return strings.Join(names, ", ")
}

func kubeFileQuestion(group string, d map[string]string) string {
	if group == GroupCNI {
		return fmt.Sprintf("The container runtime uses the network files in %s (%s of them) as root. Are they the ones you installed?", d["path"], d["size"])
	}
	q := fmt.Sprintf("Kubernetes starts the pod described in %s by itself. Is it expected?", d["path"])
	if d["runs"] != "" {
		q += " It asks for power over the host: " + strings.ReplaceAll(d["runs"], "\n", ", ")
	}
	return q
}

// ComesAndGoes reports an item of a pod, which is often gone in one scan and
// back in the next.
func ComesAndGoes(it Item) bool {
	return it.Kind == KindContainer || it.Kind == KindProcessExe && it.Data["image"] != ""
}

var imageLayers = regexp.MustCompile(`^(/var/lib/containerd|/var/lib/rancher/(k3s|rke2)/agent/containerd|/var/snap/microk8s/common/var/lib/containerd|/var/lib/k0s/containerd)/io\.containerd\.snapshotter\.v1\.[a-z-]+/`)

// ImageLayer reports a set-user-id file in an unpacked container image.
// Earlier versions listed each of them, for every new image.
func ImageLayer(it Item) bool {
	return it.Kind == KindSUID && imageLayers.MatchString(it.Data["path"])
}

// listenerPlace names the workload that holds a port of the host.
func listenerPlace(p collect.Process) string {
	if !inPod(p) {
		return ""
	}
	return p.In.Where()
}
