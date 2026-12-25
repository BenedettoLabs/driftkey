package collect

import (
	"context"
	"errors"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// Kube is what a Kubernetes node keeps about itself on its own disk.
type Kube struct {
	Containers []Container   `json:"containers,omitempty"`
	Settings   []KubeSetting `json:"settings,omitempty"`
	// Open lists credentials that every account on the host can read.
	Open []OpenFile `json:"open,omitempty"`
}

// Container is one running container of a pod.
type Container struct {
	ID        string `json:"id"`
	Namespace string `json:"namespace"`
	Pod       string `json:"pod"`
	// Workload is the pod's name without the parts that change with every new pod.
	Workload string `json:"workload"`
	Name     string `json:"name"`
	Image    string `json:"image"`
	// Flags are "privileged", "sysadmin", "hostpid", "hostnet" and "hostipc".
	Flags  []string   `json:"flags,omitempty"`
	Mounts []HostPath `json:"mounts,omitempty"`
}

// HostPath is a folder or file of the host inside a container.
type HostPath struct {
	Source   string `json:"source"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"read_only,omitempty"`
}

// KubeSetting is a setting of the kubelet; the last one of a name wins.
type KubeSetting struct {
	Path  string `json:"path"`
	Name  string `json:"name"`
	Value string `json:"value"`
}

// OpenFile is a file that others may read, though it holds credentials.
type OpenFile struct {
	Path  string `json:"path"`
	Owner string `json:"owner"`
	Mode  string `json:"mode"`
}

// InContainer says which container a process runs in. The kernel's word for
// it is the process's cgroup, which root on the host can change, so it only
// describes a process and never makes it less suspicious.
type InContainer struct {
	ID string `json:"id"`
	// Kube says it is part of a Kubernetes pod.
	Kube bool `json:"kube,omitempty"`
	// HostRoot says that its root folder is the host's own.
	HostRoot bool `json:"host_root,omitempty"`
	// These are empty when the node's files did not name the container.
	Namespace string `json:"namespace,omitempty"`
	Pod       string `json:"pod,omitempty"`
	Workload  string `json:"workload,omitempty"`
	Name      string `json:"name,omitempty"`
	Image     string `json:"image,omitempty"`
}

// Where names the workload, "" when it is not known.
func (c *InContainer) Where() string {
	if c == nil || c.Workload == "" {
		return ""
	}
	return c.Namespace + "/" + c.Workload
}

var boxID = regexp.MustCompile(`[0-9a-f]{64}`)

// parseBox reads a "#BOX" line of the process script.
func parseBox(line string) (pid int, in *InContainer) {
	f := strings.Split(line, "\t")
	if len(f) != 4 {
		return 0, nil
	}
	pid, err := strconv.Atoi(f[1])
	if err != nil || pid <= 0 {
		return 0, nil
	}
	group := f[2]
	// An account may name the groups below its own as it likes, also like
	// somebody's container, so they say nothing.
	if strings.Contains(group, "/user.slice/") || strings.Contains(group, "/user@") {
		return 0, nil
	}
	i := strings.Index(group, "kubepods")
	if i > 0 {
		group = group[i:]
	}
	in = &InContainer{ID: boxID.FindString(group), Kube: i >= 0, HostRoot: i >= 0 && f[3] == "host"}
	if in.ID == "" {
		return 0, nil
	}
	return pid, in
}

// Kubernetes reads the node's own files. The second result holds its manifests
// and network plugins, which are watched like other files the system runs.
func Kubernetes(ctx context.Context, t transport.Transport, hostname string) (*Kube, []WatchedFile, error) {
	out, err := runOK(ctx, t, transport.Kubernetes())
	if out == nil {
		return nil, nil, err
	}
	k, files, perr := ParseKubernetes(out, hostname)
	return k, files, errors.Join(err, perr)
}

const (
	maxContainers = 1500
	maxHostPaths  = 64
)

// ParseKubernetes parses the script's output. Lines that do not fit are
// skipped. The first result is nil when there is nothing of Kubernetes.
func ParseKubernetes(out []byte, hostname string) (*Kube, []WatchedFile, error) {
	var (
		k       Kube
		files   []WatchedFile
		at      = map[string]int{} // container ID -> index
		sandbox = map[string]Container{}
		of      = map[string]string{} // container ID -> sandbox ID
		file    = -1
		ended   bool
		errs    []error
	)
	cut := eachLine(out, func(line string) bool {
		if line == "#END" {
			ended = true
			return false
		}
		f := strings.Split(line, "\t")
		for i := range f {
			f[i] = clean(f[i])
		}
		if f[0] != "line" {
			file = -1
		}
		switch {
		case strings.HasPrefix(line, "#CAP ") && len(errs) < 10:
			errs = append(errs, errors.New("too many or too slow to read all: "+strings.Map(lowerOnly, strings.TrimPrefix(line, "#CAP "))))
		case f[0] == "box" && len(f) == 9 && isHex(f[1], 64):
			c := Container{ID: f[1], Namespace: name(f[3]), Pod: name(f[4]), Name: name(f[5]), Image: name(f[6]), Flags: boxFlags(f[8])}
			if f[2] == "sandbox" {
				if len(sandbox) < maxContainers {
					sandbox[c.ID] = c
				}
				break
			}
			if _, dup := at[c.ID]; !dup && len(k.Containers) < maxContainers {
				at[c.ID], of[c.ID] = len(k.Containers), f[7]
				k.Containers = append(k.Containers, c)
			}
		case f[0] == "mount" && len(f) == 5 && strings.HasPrefix(f[3], "/"):
			if i, ok := at[f[1]]; ok && len(k.Containers[i].Mounts) < maxHostPaths {
				k.Containers[i].Mounts = append(k.Containers[i].Mounts, HostPath{Source: path.Clean(f[3]), Target: f[4], ReadOnly: f[2] == "ro"})
			}
		case f[0] == "manifest" && len(f) == 5 && strings.HasPrefix(f[1], "/") && isHex(f[2], 64) && len(files) < 400:
			size, err := strconv.ParseInt(f[3], 10, 64)
			if err != nil || size < 0 {
				break
			}
			wf := WatchedFile{Path: f[1], SHA256: f[2], Size: size, Lines: []string{}}
			wf.Owner, wf.Mode = splitOwnerMode(f[4])
			file, files = len(files), append(files, wf)
		case f[0] == "plugins" && len(f) == 4 && strings.HasPrefix(f[1], "/") && strings.HasSuffix(f[1], "/") && isHex(f[3], 64) && len(files) < 400:
			n, err := strconv.ParseInt(f[2], 10, 64)
			if err != nil || n < 0 {
				break
			}
			file, files = len(files), append(files, WatchedFile{Path: f[1], SHA256: f[3], Size: n, Lines: []string{}})
		case f[0] == "line" && len(f) == 2 && file >= 0:
			if w := &files[file]; len(w.Lines) < 100 {
				w.Lines = append(w.Lines, cutTo(f[1], maxFileLine))
			}
		case f[0] == "setting" && len(f) == 4 && len(k.Settings) < 200:
			k.Settings = append(k.Settings, KubeSetting{Path: f[1], Name: f[2], Value: f[3]})
		case f[0] == "open" && len(f) == 4 && strings.HasPrefix(f[1], "/") && len(k.Open) < 50:
			k.Open = append(k.Open, OpenFile{Path: f[1], Owner: f[2], Mode: f[3]})
		}
		return true
	})
	for i := range k.Containers {
		c := &k.Containers[i]
		s := sandbox[of[c.ID]]
		if c.Namespace == "" {
			c.Namespace = s.Namespace
		}
		if c.Pod == "" {
			c.Pod = s.Pod
		}
		for _, fl := range s.Flags {
			if strings.HasPrefix(fl, "host") && !slices.Contains(c.Flags, fl) {
				c.Flags = append(c.Flags, fl)
			}
		}
		c.Workload = workloadOf(c.Pod, hostname)
	}
	if !ended {
		errs = append(errs, errors.New("reading the Kubernetes files did not finish"))
	} else if cut > 0 {
		errs = append(errs, errTruncated)
	}
	if len(k.Containers)+len(k.Settings)+len(k.Open) == 0 {
		return nil, files, errors.Join(errs...)
	}
	return &k, files, errors.Join(errs...)
}

// name bounds a name from the node's files. Kubernetes allows at most 253
// characters; an image reference can be longer.
func name(s string) string { return cutTo(s, 512) }

func cutTo(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

func lowerOnly(r rune) rune {
	if r >= 'a' && r <= 'z' {
		return r
	}
	return -1
}

func boxFlags(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		switch f {
		case "privileged", "sysadmin", "hostpid", "hostnet", "hostipc":
			if !slices.Contains(out, f) {
				out = append(out, f)
			}
		}
	}
	return out
}

// The endings Kubernetes gives the pods it makes. Its random letters leave out
// vowels and the digits that look like them.
var (
	cronJobPod    = regexp.MustCompile(`^(.+)-[0-9]{8,}-[bcdfghjklmnpqrstvwxz2456789]{5}$`)
	deploymentPod = regexp.MustCompile(`^(.+)-[bcdfghjklmnpqrstvwxz2456789]{6,10}-[bcdfghjklmnpqrstvwxz2456789]{5}$`)
	otherPod      = regexp.MustCompile(`^(.+)-[bcdfghjklmnpqrstvwxz2456789]{5}$`)
	setPod        = regexp.MustCompile(`^(.+)-[0-9]{1,4}$`)
)

// workloadOf is the name of what made a pod, by the pod's name: a Deployment,
// DaemonSet, StatefulSet, Job, CronJob, or the node for a static pod.
func workloadOf(pod, hostname string) string {
	if h := strings.ToLower(hostname); h != "" {
		if s, ok := strings.CutSuffix(pod, "-"+h); ok && s != "" {
			return s
		}
	}
	for _, re := range []*regexp.Regexp{cronJobPod, deploymentPod, otherPod, setPod} {
		if m := re.FindStringSubmatch(pod); m != nil {
			return m[1]
		}
	}
	return pod
}

// ImageRepo is an image's name without its version, so that an update is still
// the same image.
func ImageRepo(image string) string {
	image, _, _ = strings.Cut(image, "@")
	if i := strings.LastIndexByte(image, ':'); i > strings.LastIndexByte(image, '/') {
		if image[:i] == "sha256" {
			return "" // only an ID: it has no name
		}
		image = image[:i]
	}
	return strings.TrimPrefix(strings.TrimPrefix(image, "docker.io/"), "library/")
}

// labelProcesses fills in the pod of each process that runs in one.
func labelProcesses(procs []Process, k *Kube) {
	if k == nil {
		return
	}
	byID := make(map[string]*Container, len(k.Containers))
	for i := range k.Containers {
		byID[k.Containers[i].ID] = &k.Containers[i]
	}
	for i := range procs {
		in := procs[i].In
		if in == nil || !in.Kube {
			continue
		}
		if c := byID[in.ID]; c != nil {
			in.Namespace, in.Pod, in.Workload, in.Name, in.Image = c.Namespace, c.Pod, c.Workload, c.Name, c.Image
		}
	}
}
