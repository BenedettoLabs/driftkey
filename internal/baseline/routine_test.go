package baseline

import (
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/checks"
)

func listener(addr, port, name, exe string) Item {
	return Item{Kind: KindListener, Key: addr + port + name, Data: map[string]string{"proto": "tcp", "addr": addr, "port": port, "process": name, "exe": exe}}
}

func TestMovedPort(t *testing.T) {
	c := "/usr/bin/containerd"
	old := listener("127.0.0.1", "40001", "containerd", c)
	udp := func(port string) Item {
		it := listener("0.0.0.0", port, "haproxy", "/usr/sbin/haproxy")
		it.Data["proto"] = "udp"
		return it
	}
	for _, tc := range []struct {
		name string
		now  Item
		gone []Item
		want int
	}{
		{"new random port", listener("127.0.0.1", "41999", "containerd", c), []Item{old}, 0},
		{"the old port is still open", listener("127.0.0.1", "41999", "containerd", c), nil, -1},
		{"udp on every address", udp("41999"), []Item{udp("40001")}, 0},
		{"tcp in place of udp", listener("0.0.0.0", "41999", "haproxy", "/usr/sbin/haproxy"), []Item{udp("40001")}, -1},
		{"udp, a chosen port", udp("53"), []Item{udp("40001")}, -1},
		{"open to the network", listener("0.0.0.0", "41999", "containerd", c), []Item{old}, -1},
		{"a chosen port", listener("127.0.0.1", "4444", "containerd", c), []Item{old}, -1},
		{"same name, another file", listener("127.0.0.1", "41999", "containerd", "/tmp/containerd"), []Item{old}, -1},
		{"same file, another name", listener("127.0.0.1", "41999", "x", c), []Item{old}, -1},
		{"replaced file", listener("127.0.0.1", "41999", "containerd", c+" (deleted)"), []Item{old}, -1},
		{"netcat", listener("127.0.0.1", "41999", "nc", "/usr/bin/nc.openbsd"), []Item{listener("127.0.0.1", "40001", "nc", "/usr/bin/nc.openbsd")}, -1},
		{"python", listener("127.0.0.1", "41999", "python3", "/usr/bin/python3.12"), []Item{listener("127.0.0.1", "40001", "python3", "/usr/bin/python3.12")}, -1},
		{"locally installed", listener("127.0.0.1", "41999", "a", "/usr/local/bin/a"), []Item{listener("127.0.0.1", "40001", "a", "/usr/local/bin/a")}, -1},
		{"unknown program", listener("127.0.0.1", "41999", "", ""), []Item{listener("127.0.0.1", "40001", "", "")}, -1},
	} {
		if got := MovedPort(tc.now, tc.gone); got != tc.want {
			t.Errorf("%s: got %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestRoutineSeverity(t *testing.T) {
	user := func(uid, shell string) Item {
		return Item{Kind: KindUser, Key: "k", Data: map[string]string{"name": "a", "uid": uid, "shell": shell}}
	}
	unit := func(path, link, cmds string) Item {
		return Item{Kind: KindUnit, Key: "k", Data: map[string]string{"name": "a.service", "path": path, "link": link, "commands": cmds, "exec_start": cmds}}
	}
	snap := "/etc/systemd/system/snap.lxd.daemon.service"
	certbot := `test -x /usr/bin/certbot -a \! -d /run/systemd/system && perl -e 'sleep int(rand(43200))' && certbot -q renew --no-random-sleep-on-renew`
	cron := func(user, cmd string) Item {
		return Item{Kind: KindCron, Key: "k", Data: map[string]string{"source": "/etc/cron.d/certbot", "user": user, "schedule": "0 */12 * * *", "command": cmd}}
	}
	for _, tc := range []struct {
		name string
		it   Item
		want checks.Severity
	}{
		{"service account", user("108", "/usr/sbin/nologin"), checks.Low},
		{"system id with a shell", user("108", "/bin/bash"), checks.High},
		{"system id, empty shell", user("108", ""), checks.High},
		{"person's id, no shell", user("1002", "/usr/sbin/nologin"), checks.High},
		{"second root, no shell", user("0", "/usr/sbin/nologin"), checks.Critical},
		{"alias of a packaged unit", unit("/etc/systemd/system/smartd.service", "/lib/systemd/system/smartmontools.service", ""), checks.Low},
		{"alias out of the unit folder", unit("/etc/systemd/system/smartd.service", "/lib/systemd/system/../../../tmp/x.service", ""), checks.High},
		{"alias to an admin's file", unit("/etc/systemd/system/smartd.service", "/opt/x.service", ""), checks.High},
		{"masked unit", unit("/etc/systemd/system/auditd.service", "/dev/null", ""), checks.High},
		{"snap service", unit(snap, "", "ExecStart=/usr/bin/snap run lxd.daemon; ExecStop=/usr/bin/snap run --command=stop lxd.daemon"), checks.Medium},
		{"snap name, other program", unit(snap, "", "ExecStart=/usr/bin/snap run lxd.daemon; ExecStartPost=/opt/x"), checks.High},
		{"snap run with shell", unit(snap, "", "ExecStart=/usr/bin/snap run lxd.daemon $(id)"), checks.High},
		{"snap name, runs nothing known", unit(snap, "", ""), checks.High},
		{"snap socket", unit("/etc/systemd/system/snap.lxd.daemon.unix.socket", "", ""), checks.Medium},
		{"packaged cron line", cron("root", certbot), checks.Low},
		{"packaged cron line with more", cron("root", certbot+"; /opt/x"), checks.High},
		{"packaged cron line for someone else", cron("bob", certbot), checks.High},
		{"ordinary module", Item{Kind: KindModule, Key: "k", Data: map[string]string{"name": "bridge"}}, checks.Low},
		{"unsigned module", Item{Kind: KindModule, Key: "k", Data: map[string]string{"name": "bridge", "taint": "OE"}}, checks.High},
	} {
		f, ok := DriftFinding(tc.it, nil)
		if !ok || f.Severity != tc.want {
			t.Errorf("%s: got %v %v, want %v", tc.name, ok, f.Severity, tc.want)
		}
	}
}
