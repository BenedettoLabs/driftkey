package baseline

import (
	"path"
	"regexp"
	"strconv"
	"strings"
)

// Rules for ordinary changes on a busy server: what installing software and
// restarting a host do by themselves.

// portMovers are the services known to ask the kernel for a new port on every
// start. A list of what to trust, because any program that listens for whoever
// runs it (socat, gawk, an interpreter) would pass as itself.
var portMovers = map[string]bool{"containerd": true, "dockerd": true, "kubelet": true, "haproxy": true, "squid": true,
	"avahi-daemon": true, "rpc.statd": true, "rpc.mountd": true, "rpcbind": true, "named": true, "unbound": true, "dnsmasq": true,
	"dhclient": true, "rsyslogd": true, "syslog-ng": true, "snmpd": true, "openvpn": true, "radiusd": true, "freeradius": true}

// MovedPorts finds the new listeners that replace accepted ones that are gone:
// one of portMovers, as installed, on another port of the range the kernel hands out
// at random, for TCP only on this computer's own address. Some services get a
// new such port on every start: containerd for its own use, haproxy for the UDP
// sockets it sends its log from. When more are new than are gone, nothing says
// which one is the service's, so none of them counts. It returns item IDs.
func MovedPorts(added, gone []Item) map[string]bool {
	program := func(it Item) string {
		d := it.Data
		if it.Kind != KindListener || d["proto"] != "udp" && !loopback(d["addr"]) || !randomPort(d["port"]) || !distroProgram(d["exe"]) || !portMovers[path.Base(d["exe"])] {
			return ""
		}
		return strings.Join([]string{d["exe"], d["process"], d["proto"], d["addr"]}, "\x00")
	}
	spare := map[string]int{}
	for _, it := range gone {
		spare[program(it)]++
	}
	for _, it := range added {
		spare[program(it)]--
	}
	moved := map[string]bool{}
	for _, it := range added {
		if p := program(it); p != "" && spare[p] >= 0 {
			moved[it.ID()] = true
		}
	}
	return moved
}

// randomPort reports a port in Linux's default range for ports nobody chose.
func randomPort(p string) bool {
	n, err := strconv.Atoi(p)
	return err == nil && n >= 32768 && n <= 60999
}

func distroProgram(exe string) bool {
	return strings.HasPrefix(exe, "/usr/") && !strings.HasPrefix(exe, "/usr/local/") &&
		!strings.HasSuffix(exe, " (deleted)") && path.Clean(exe) == exe
}

// noShell are the programs that packages give an account nobody logs in to.
var noShell = map[string]bool{"/usr/sbin/nologin": true, "/sbin/nologin": true, "/usr/bin/nologin": true, "/bin/false": true, "/usr/bin/false": true}

// serviceAccount reports an account of the kind packages make for a service:
// a system user id, not root's, and no shell to log in to.
func serviceAccount(d map[string]string) bool {
	uid, err := strconv.Atoi(d["uid"])
	return err == nil && uid > 0 && uid < 1000 && noShell[d["shell"]]
}

// unitAlias reports a second name in /etc/systemd/system for a unit that a
// package installed, as "systemctl enable" makes: the unit asks for the name, and
// no installed unit has it already. It adds no program.
func unitAlias(d map[string]string) bool {
	rest, ok := strings.CutPrefix(d["path"], "/etc/systemd/system/")
	return ok && d["alias"] == "yes" && !strings.Contains(rest, "/") && path.Clean(d["link"]) == d["link"] &&
		(strings.HasPrefix(d["link"], "/lib/systemd/system/") || strings.HasPrefix(d["link"], "/usr/lib/systemd/system/"))
}

// snapCommand is how snapd starts and stops a snap's service, some of them on
// a timer, such as certbot's. Other options of
// "snap run", such as --shell, run whatever follows.
var snapCommand = regexp.MustCompile(`^/usr/bin/snap run( --command=[a-z-]+| --timer="[A-Za-z0-9:~/,. -]*")? [A-Za-z0-9_+-]+(\.[A-Za-z0-9_+-]+)?$`)

// snapUnit reports a unit that snapd writes for an installed snap: everything
// it runs goes through "snap run".
func snapUnit(d map[string]string) bool {
	rest, ok := strings.CutPrefix(d["path"], "/etc/systemd/system/snap.")
	if !ok || strings.Contains(rest, "/") || d["link"] != "" {
		return false
	}
	cmds := splitCommands(d["commands"])
	if len(cmds) == 0 && d["exec_start"] != "" {
		return false
	}
	// A service that says nothing about what it runs is not one of snapd's.
	if len(cmds) == 0 && strings.HasSuffix(rest, ".service") {
		return false
	}
	for _, c := range cmds {
		if !snapCommand.MatchString(program(c)) {
			return false
		}
	}
	return true
}
