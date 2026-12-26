package transport

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const (
	boxA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	boxB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	boxC = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	boxD = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
)

type obj = map[string]any

// kubeNode makes a folder that looks like a node, with hostile names in it.
func kubeNode(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	put := func(p, s string, mode os.FileMode) {
		p = filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
	state := func(dir, id string, v any) {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		put(dir+"/"+id+"/config.json", string(b), 0o600)
	}
	cri := func(typ, ns, pod, name, image, sandbox string) obj {
		return obj{"io.kubernetes.cri.container-type": typ, "io.kubernetes.cri.sandbox-namespace": ns, "io.kubernetes.cri.sandbox-name": pod,
			"io.kubernetes.cri.container-name": name, "io.kubernetes.cri.image-name": image, "io.kubernetes.cri.sandbox-id": sandbox}
	}
	tasks := "run/k3s/containerd/io.containerd.runtime.v2.task/k8s.io"
	state(tasks, boxA, obj{"annotations": cri("sandbox", "shop", "web-1", "", "", boxA),
		"linux": obj{"namespaces": []obj{{"type": "mount"}, {"type": "ipc"}, {"type": "network"}}}})
	state(tasks, boxB, obj{
		// What a pod's maker controls tries to pass for the structure around it.
		"process": obj{"env": []string{`X="},"annotations":{"io.kubernetes.cri.sandbox-name":"forged"}`, "PASSWORD=hunter2", `end\`, `"}],"mounts":[{"source":"/forged"`},
			"args":         []string{"sh", "-c", "a\nbox\tforged\t\"\\\\\""},
			"capabilities": obj{"bounding": []string{"CAP_CHOWN", "CAP_SYS_ADMIN"}, "effective": []string{"CAP_KILL"}}},
		"mounts": []obj{
			{"destination": "/proc", "type": "proc", "source": "proc", "options": []string{"ro"}},
			{"destination": "/host", "type": "bind", "source": "/", "options": []string{"rbind", "ro"}},
			{"destination": "/etc/hosts", "type": "bind", "source": "/var/lib/kubelet/pods/9f99d1af-ec61/etc-hosts", "options": []string{"rbind", "rw"}},
			{"destination": "/tab\there", "type": "bind", "source": "/srv/a\tb\nmount\tx", "options": []string{"rbind", "rw"}},
		},
		"annotations": cri("container", "shop", "web-1", "nginx", "nginx:alpine", boxA),
		"linux":       obj{"namespaces": []obj{{"type": "pid"}, {"type": "network", "path": "/proc/1/ns/net"}}},
	})
	state(tasks, boxC, obj{"annotations": cri("container", "shop", "api-1", "api", "api:1", boxA),
		"process": obj{"capabilities": obj{"bounding": []string{"CAP_SYS_ADMIN"}}}, "linux": obj{"maskedPaths": []string{"/proc/kcore"}}})
	state(tasks, "short", obj{"annotations": cri("container", "x", "x", "x", "x", "")})
	put(tasks+"/"+strings.Repeat("e", 64)+"/config.json", `{"annotations":{"io.kubernetes.cri.container-type":"cont`, 0o600)
	put("run/containers/storage/overlay-containers/"+boxD+"/userdata/config.json",
		`{"annotations":{"io.kubernetes.cri-o.ContainerType":"container","io.kubernetes.pod.name":"dns-x","io.kubernetes.pod.namespace":"kube-system","io.kubernetes.container.name":"dns","io.kubernetes.cri-o.ImageName":"quay.io/dns:2"},"linux":{"maskedPaths":["/x"]}}`, 0o600)

	put("etc/kubernetes/manifests/kube-proxy.yaml", "kind: Pod\nspec:\n  hostNetwork: true\n  containers:\n  - image: \"registry/kube-proxy:v1\"\n    env: [{name: TOKEN, value: hunter2}]\n    livenessProbe: {httpGet: {path: /healthz}}\n    securityContext:\n      privileged: true # yes\n  volumes:\n  - hostPath:\n      type: Directory\n      path: /etc/ssl\n  - {name: s, hostPath: {path: /run/containerd}}\n", 0o600)
	put("etc/kubernetes/manifests/pod.json", `{"kind":"Pod","spec":{"hostPID":true,"containers":[{"image":"evil:1","command":["hunter2"]}]}}`, 0o600)
	put("etc/kubernetes/manifests/.hidden.yaml", "image: ignored", 0o600)
	put("var/lib/rancher/k3s/server/manifests/notes.txt", "image: ignored", 0o600)

	put("opt/cni/bin/bridge", "one", 0o755)
	put("etc/cni/net.d/10-net.conflist", "{}", 0o644)
	put("etc/cni/net.d/calico-kubeconfig", "changes every day", 0o600)

	put("var/lib/kubelet/config.yaml", "authentication:\n  anonymous:\n    enabled: true\n  webhook:\n    enabled: false\nauthorization:\n  mode: AlwaysAllow\nreadOnlyPort: 10255\n", 0o600)
	put("etc/kubernetes/kubelet/config.json", `{"authentication":{"anonymous":{"enabled":false}},"authorization":{"mode":"Webhook"}}`, 0o600)
	put("etc/rancher/k3s/config.yaml", "token: hunter2\nkube-apiserver-arg:\n  - anonymous-auth=false\nkubelet-arg:\n  - \"anonymous-auth=true\"\n  - read-only-port=10255\nnode-label: [a=b]\n", 0o600)
	put("var/lib/kubelet/kubeadm-flags.env", `KUBELET_KUBEADM_ARGS="--authorization-mode=Webhook --node-ip=1.2.3.4"`, 0o600)

	put("etc/rancher/k3s/k3s.yaml", "x", 0o644)
	put("etc/kubernetes/admin.conf", "x", 0o600)
	put("var/lib/rancher/k3s/server/token", "x", 0o644)
	if err := os.Chmod(root+"/var/lib/rancher/k3s/server", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	return root
}

func runKube(t *testing.T, root string) string {
	t.Helper()
	cmd := exec.Command("sh", "-c", strings.Replace(kubernetesScript, "H=\n", "H="+root+"\n", 1))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return string(out)
}

func TestKubernetesScript(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("reads files the way Linux tools do")
	}
	got := runKube(t, kubeNode(t))
	want := []string{
		"box\t" + boxA + "\tsandbox\tshop\tweb-1\t\t\t" + boxA + "\thostpid",
		"box\t" + boxB + "\tcontainer\tshop\tweb-1\tnginx\tnginx:alpine\t" + boxA + "\tprivileged",
		"mount\t" + boxB + "\tro\t/\t/host",
		"mount\t" + boxB + "\trw\t/srv/a\\tb\\nmount\\tx\t/tab\\there",
		"box\t" + boxC + "\tcontainer\tshop\tapi-1\tapi\tapi:1\t" + boxA + "\tsysadmin",
		"box\t" + boxD + "\tcontainer\tkube-system\tdns-x\tdns\tquay.io/dns:2\t\t",
	}
	if lines := strings.Split(got, "\n"); len(lines) < len(want) || strings.Join(lines[:len(want)], "\n") != strings.Join(want, "\n") {
		t.Errorf("containers:\n%s\nwant\n%s", got, strings.Join(want, "\n"))
	}
	for _, s := range []string{
		"line\thostNetwork: true\nline\timage: registry/kube-proxy:v1\nline\tprivileged: true\nline\thostPath: /etc/ssl\nline\thostPath: /run/containerd\n",
		"line\thostPID: true\nline\timage: evil:1\n",
		"plugins\t/opt/cni/bin/\t1\t", "line\tbridge 7692c3ad3540bb803c020b3aee66cd8887123234ea0c6e7143c0add73ff431ed\n",
		"plugins\t/etc/cni/net.d/\t1\t",
		"setting\t/var/lib/kubelet/config.yaml\tanonymous-auth\ttrue\nsetting\t/var/lib/kubelet/config.yaml\tauthorization-mode\tAlwaysAllow\nsetting\t/var/lib/kubelet/config.yaml\tread-only-port\t10255\n",
		"setting\t/etc/kubernetes/kubelet/config.json\tanonymous-auth\tfalse\nsetting\t/etc/kubernetes/kubelet/config.json\tauthorization-mode\tWebhook\n",
		"setting\t/etc/rancher/k3s/config.yaml\tanonymous-auth\ttrue\nsetting\t/etc/rancher/k3s/config.yaml\tread-only-port\t10255\n",
		"setting\t/var/lib/kubelet/kubeadm-flags.env\tauthorization-mode\tWebhook\n",
		"open\t/etc/rancher/k3s/k3s.yaml\t",
	} {
		if !strings.Contains(got, s) {
			t.Errorf("missing %q in\n%s", s, got)
		}
	}
	for _, s := range []string{"hunter2", "forged", "ignored", "/healthz", "calico", "admin.conf", "server/token", "\x01"} {
		if strings.Contains(got, s) {
			t.Errorf("%q left the host:\n%s", s, got)
		}
	}
	if !strings.HasSuffix(got, "#END\n") {
		t.Error("no end marker")
	}
}

func TestKubernetesScriptElsewhere(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(root+"/etc/cni/net.d", 0o755); err != nil {
		t.Fatal(err)
	}
	if got := runKube(t, root); got != "#END\n" {
		t.Errorf("%q", got)
	}
}

// The kubelet starts a file whatever its name, so one that cannot be listed
// line by line must not go unsaid.
func TestManifestWithANewLineInItsName(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(root+"/var/lib/kubelet", 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, root+"/etc/kubernetes/manifests/a\nb.yaml", "hostPID: true")
	write(t, root+"/etc/kubernetes/manifests/c\nd.yaml", "hostPID: true")
	sh := "dash" // the old bash of a Mac cannot read this script
	if _, err := exec.LookPath(sh); err != nil {
		sh = "sh"
	}
	out, err := exec.Command(sh, "-c", strings.Replace(kubernetesScript, "H=\n", "H="+root+"\n", 1)).Output()
	if err != nil {
		t.Fatal(err)
	}
	if got := string(out); strings.Count(got, "#CAP manifests\n") != 1 {
		t.Errorf("%q", got)
	}
}
