package remedy

import (
	"strings"
	"testing"
)

// In a home folder, chmod as root would follow a link to any file.
func TestOpenCredentialsAreClosedWithTheirOwnersRights(t *testing.T) {
	for p, want := range map[string]string{
		"/home/bo/.kube/config":          "sudo -u bo chmod o-rwx /home/bo/.kube/config || sudo -u bo chmod o-rwx /home/bo/.kube\n",
		"/etc/rancher/k3s/k3s.yaml":      "sudo chmod o-rwx /etc/rancher/k3s/k3s.yaml\n",
		"/home/-x/.kube/config":          "",
		"/etc/../home/bo/.kube/config":   "",
		"/var/lib/rancher/k3s/storage/x": "",
	} {
		c := commands(t, "K5", map[string]string{"path": p})
		if want == "" && strings.Contains(c, "chmod") || !strings.Contains(c, want) {
			t.Errorf("%s:\n%s", p, c)
		}
	}
}

func TestFilesOfAContainer(t *testing.T) {
	c := commands(t, "P2", map[string]string{"pid": "42", "container": "abc", "pod": "shop/web", "exe": "/bin/sh", "script": "/tmp/a b.sh"})
	if strings.Contains(c, "/proc/42/root/tmp") || !strings.Contains(c, `[ -L "$f" ]`) || !strings.Contains(c, " sh 42 '/tmp/a b.sh' "+saveDir+"/script-") {
		t.Error(c)
	}
	// The container's ID is not always known.
	if c := commands(t, "P10", map[string]string{"pid": "42", "container": "yes", "exe": "/x"}); !strings.Contains(c, "/proc/42/cgroup") || strings.Contains(c, "sudo kill") {
		t.Error(c)
	}
}

func TestControlPlaneStays(t *testing.T) {
	if c := commands(t, "K3", map[string]string{"path": "/etc/kubernetes/manifests/etcd.yaml"}); strings.Contains(c, "sudo mv") {
		t.Error(c)
	}
}
