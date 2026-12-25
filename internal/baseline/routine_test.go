package baseline

import (
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/checks"
)

func listener(addr, port, name, exe string) Item {
	return Item{Kind: KindListener, Key: addr + port + name, Data: map[string]string{"proto": "tcp", "addr": addr, "port": port, "process": name, "exe": exe}}
}

func TestMovedPorts(t *testing.T) {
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
		want bool
	}{
		{"new random port", listener("127.0.0.1", "41999", "containerd", c), []Item{old}, true},
		{"the old port is still open", listener("127.0.0.1", "41999", "containerd", c), nil, false},
		{"udp on every address", udp("41999"), []Item{udp("40001")}, true},
		{"tcp in place of udp", listener("0.0.0.0", "41999", "haproxy", "/usr/sbin/haproxy"), []Item{udp("40001")}, false},
		{"udp, a chosen port", udp("53"), []Item{udp("40001")}, false},
		{"open to the network", listener("0.0.0.0", "41999", "containerd", c), []Item{old}, false},
		{"a chosen port", listener("127.0.0.1", "4444", "containerd", c), []Item{old}, false},
		{"same name, another file", listener("127.0.0.1", "41999", "containerd", "/tmp/containerd"), []Item{old}, false},
		{"same file, another name", listener("127.0.0.1", "41999", "x", c), []Item{old}, false},
		{"replaced file", listener("127.0.0.1", "41999", "containerd", c+" (deleted)"), []Item{old}, false},
		{"netcat", listener("127.0.0.1", "41999", "nc", "/usr/bin/nc.openbsd"), []Item{listener("127.0.0.1", "40001", "nc", "/usr/bin/nc.openbsd")}, false},
		{"python", listener("127.0.0.1", "41999", "python3", "/usr/bin/python3.12"), []Item{listener("127.0.0.1", "40001", "python3", "/usr/bin/python3.12")}, false},
		{"locally installed", listener("127.0.0.1", "41999", "a", "/usr/local/bin/a"), []Item{listener("127.0.0.1", "40001", "a", "/usr/local/bin/a")}, false},
		{"unknown program", listener("127.0.0.1", "41999", "", ""), []Item{listener("127.0.0.1", "40001", "", "")}, false},
		{"runs what it is told", listener("127.0.0.1", "41999", "socat1", "/usr/bin/socat1"), []Item{listener("127.0.0.1", "40001", "socat1", "/usr/bin/socat1")}, false},
		{"an interpreter by another name", listener("127.0.0.1", "41999", "gawk", "/usr/bin/gawk"), []Item{listener("127.0.0.1", "40001", "gawk", "/usr/bin/gawk")}, false},
	} {
		if got := MovedPorts([]Item{tc.now}, tc.gone)[tc.now.ID()]; got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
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
	alias := func(link string) Item {
		it := unit("/etc/systemd/system/smartd.service", link, "")
		it.Data["alias"] = "yes"
		return it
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
		{"system id, made-up nologin", user("108", "/opt/.x/nologin"), checks.High},
		{"system id with a shell", user("108", "/bin/bash"), checks.High},
		{"system id, empty shell", user("108", ""), checks.High},
		{"person's id, no shell", user("1002", "/usr/sbin/nologin"), checks.High},
		{"second root, no shell", user("0", "/usr/sbin/nologin"), checks.Critical},
		{"alias of a packaged unit", alias("/lib/systemd/system/smartmontools.service"), checks.Low},
		{"second name the unit does not ask for", unit("/etc/systemd/system/auditd.service", "/usr/lib/systemd/system/docker.service", ""), checks.High},
		{"alias out of the unit folder", alias("/lib/systemd/system/../../../tmp/x.service"), checks.High},
		{"alias to an admin's file", alias("/opt/x.service"), checks.High},
		{"masked unit", unit("/etc/systemd/system/auditd.service", "/dev/null", ""), checks.High},
		{"snap service", unit(snap, "", "ExecStart=/usr/bin/snap run lxd.daemon; ExecStop=/usr/bin/snap run --command=stop lxd.daemon"), checks.Medium},
		{"snap name, other program", unit(snap, "", "ExecStart=/usr/bin/snap run lxd.daemon; ExecStartPost=/opt/x"), checks.High},
		{"snap run with shell", unit(snap, "", "ExecStart=/usr/bin/snap run lxd.daemon $(id)"), checks.High},
		{"snap run with a shell in the snap", unit(snap, "", "ExecStart=/usr/bin/snap run --shell lxd.daemon -c reboot"), checks.High},
		{"snap service on a timer", unit(snap, "", `ExecStart=/usr/bin/snap run --timer="00:00~24:00/2" certbot.renew`), checks.Medium},
		{"snap timer with more behind it", unit(snap, "", `ExecStart=/usr/bin/snap run --timer="00:00" --shell certbot.renew`), checks.High},
		{"snap timer that leaves its quotes", unit(snap, "", `ExecStart=/usr/bin/snap run --timer="0" "$(id)" certbot.renew`), checks.High},
		{"snap run with arguments", unit(snap, "", "ExecStart=/usr/bin/snap run lxd.daemon reboot"), checks.High},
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
