package baseline

import (
	"path"
	"regexp"
	"strconv"
	"strings"
)

// Rules for ordinary changes on a busy server: what installing software and
// restarting a host do by themselves.

// portUser matches programs that listen for whoever runs them, so the same
// program on another port says nothing about who opened it.
var portUser = regexp.MustCompile(`^(nc|ncat|netcat|nc\..*|socat|ssh|sshd.*|busybox|lua.*|tclsh.*|node|nodejs|java|deno|bun)$`)

// MovedPort finds, among the accepted items that are gone, the listener that
// the new one replaces: the same installed program on another port of the
// range the kernel hands out at random, for TCP only on this computer's own
// address. Some services get a new such port on every start: containerd for
// its own use, haproxy for the UDP sockets it sends its log from. A second
// port beside the old one is not a move. It returns -1 when there is none.
func MovedPort(it Item, gone []Item) int {
	d := it.Data
	if it.Kind != KindListener || d["proto"] != "udp" && !loopback(d["addr"]) || !randomPort(d["port"]) || !distroProgram(d["exe"]) {
		return -1
	}
	b := path.Base(d["exe"])
	if interpreter.MatchString(b) || portUser.MatchString(b) {
		return -1
	}
	for i, g := range gone {
		o := g.Data
		if g.Kind == KindListener && o["exe"] == d["exe"] && o["process"] == d["process"] && o["proto"] == d["proto"] &&
			o["addr"] == d["addr"] && randomPort(o["port"]) {
			return i
		}
	}
	return -1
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

// serviceAccount reports an account of the kind packages make for a service:
// a system user id, not root's, and no shell to log in to.
func serviceAccount(d map[string]string) bool {
	uid, err := strconv.Atoi(d["uid"])
	return err == nil && uid > 0 && uid < 1000 && !loginShell(d["shell"])
}

// unitAlias reports a second name in /etc/systemd/system for a unit that a
// package installed, as "systemctl enable" makes. It adds no program.
func unitAlias(d map[string]string) bool {
	rest, ok := strings.CutPrefix(d["path"], "/etc/systemd/system/")
	return ok && !strings.Contains(rest, "/") && path.Clean(d["link"]) == d["link"] &&
		(strings.HasPrefix(d["link"], "/lib/systemd/system/") || strings.HasPrefix(d["link"], "/usr/lib/systemd/system/"))
}

var snapCommand = regexp.MustCompile(`^/usr/bin/snap run [A-Za-z0-9=.+_ -]+$`)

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
