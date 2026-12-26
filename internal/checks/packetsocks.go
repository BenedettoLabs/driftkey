package checks

import (
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

// packetSocket is P10: a process reads network traffic that is not meant for
// it, through a packet or raw socket. Sniffers do, and so do backdoors that
// wait for a special packet instead of opening a port. So do many ordinary
// network programs, which are told by their name and where they are.
type packetSocket struct{}

func (packetSocket) ID() string        { return "P10" }
func (packetSocket) Technique() string { return "T1040" }

var (
	// packetDaemons need such sockets for their work: they get addresses,
	// find routes and neighbors, watch for attacks or ping.
	packetDaemons = set("dhclient", "dhcpcd", "udhcpc", "udhcpc6", "udhcpd", "dhcpd", "dhcrelay", "kea-dhcp4", "kea-dhcp6", "dnsmasq",
		"systemd", "systemd-networkd", "NetworkManager", "nm-initrd-generator", "connmand", "iwd", "wpa_supplicant", "hostapd", "wicked", "wickedd", "wickedd-dhcp4", "wickedd-dhcp6", "wickedd-auto4", "wickedd-nanny",
		"avahi-autoipd", "pppd", "pppoe", "teamd", "lldpd", "lldpad", "ladvd", "ptp4l", "ndppd", "radvd", "igmpproxy", "arpwatch",
		"keepalived", "vrrpd", "ucarp", "kube-vip", "speaker", "flanneld", "cilium-agent", "calico-node", "ovs-vswitchd",
		"zebra", "ospfd", "ospf6d", "bgpd", "pimd", "eigrpd", "isisd", "bird", "bird6", "charon", "charon-systemd", "pluto",
		"suricata", "Suricata-Main", "snort", "zeek", "packetbeat", "ntopng", "nprobe", "softflowd", "pmacctd", "dockerd", "netavark", "tailscaled",
		"ping", "ping4", "ping6", "fping", "fping6", "arping", "arp-scan", "traceroute", "tracepath", "mtr", "mtr-packet", "busybox")
	// pingers need raw sockets for the answers to what they send, never a
	// copy of all traffic.
	pingers = set("ping", "ping4", "ping6", "fping", "fping6", "traceroute", "tracepath", "mtr", "mtr-packet")
	// packetTools show or send traffic for a person, who may be an intruder.
	packetTools = set("tcpdump", "tshark", "dumpcap", "wireshark", "ngrep", "tcpflow", "ettercap", "bettercap", "dsniff", "iftop", "iptraf-ng", "nethogs",
		"knockd", "fwknopd", "nmap", "masscan", "zmap", "hping3")
)

// packetSees says in words what a socket receives, "" when that is no traffic
// of other programs.
func packetSees(s collect.PacketSocket) string {
	switch s.Kind + " " + s.Proto {
	case "packet 0003":
		return "all network traffic"
	case "packet 0800":
		return "all IPv4 traffic"
	case "packet 86dd":
		return "all IPv6 traffic"
	case "raw 06":
		return "all incoming TCP traffic"
	case "raw 11":
		return "all incoming UDP traffic"
	case "raw 01":
		return "incoming ICMP (ping) packets"
	}
	return ""
}

func (c packetSocket) Run(f collect.Facts) []Finding {
	var (
		procs   = byPID(f.Processes)
		notPkg  = map[string]bool{} // programs that are not what a package installed
		owned   = map[string]bool{}
		order   []string
		holders = map[string][]collect.PacketSocket{}
	)
	for _, p := range f.Changed {
		notPkg[p.Path], notPkg[p.Real] = true, true
	}
	for _, p := range f.Stray {
		notPkg[p.Path], notPkg[p.Real] = true, true
	}
	delete(notPkg, "")
	if f.Owners != nil {
		for _, o := range f.Owners.Files {
			owned[o.Path] = true
		}
	}
	process := func(s collect.PacketSocket) collect.Process {
		if p, ok := procs[s.PID]; ok && p.Exe == s.Exe {
			return p
		}
		return collect.Process{PID: s.PID, Comm: s.Comm, Exe: s.Exe}
	}
	scripts := map[string]string{}
	for _, s := range f.PacketSocks {
		k := trimDeleted(s.Exe)
		if k == "" {
			k = s.Comm
		}
		if s.PID == 0 {
			k = ""
		}
		// Of an interpreter, each script is a program of its own.
		if p := process(s); s.PID != 0 && runnerName(path.Base(k)) != "" && path.Base(k) != "busybox" {
			_, script, _ := runningScript(p)
			what := script
			if what == "" {
				what = p.Cmdline
			}
			k += ":" + commandKey(what)
			scripts[k] = script
		}
		if holders[k] == nil {
			order = append(order, k)
		}
		holders[k] = append(holders[k], s)
	}
	slices.Sort(order)

	var out []Finding
	for _, k := range order {
		var best Finding
		var sees, sockets []string
		for _, s := range holders[k] {
			p := process(s)
			what := packetSees(s)
			if what != "" && !slices.Contains(sees, what) {
				sees = append(sees, what)
			}
			d := s.Kind + " " + s.Proto
			if s.Filter > 0 {
				d += " (filter of " + strconv.Itoa(s.Filter) + " steps)"
			}
			if !slices.Contains(sockets, d) && len(sockets) < 8 {
				sockets = append(sockets, d)
			}
			sev, why := c.rate(s, p, what, notPkg, owned, f.Owners != nil)
			if sev.Rank() > best.Severity.Rank() {
				best = Finding{Severity: sev, Detail: why, Evidence: evidence(p), Technique: c.Technique()}
				if s.PID == 0 {
					best.Evidence = map[string]string{}
				}
				if s.OtherRoot && best.Evidence["container"] == "" {
					best.Evidence["container"] = "yes"
				}
				if s.Magic || s.Filter > 0 && sev.Rank() >= High.Rank() {
					best.Technique = "T1205.002"
				}
			}
		}
		if best.Severity == "" {
			continue
		}
		what := strings.Join(sees, " and ")
		if what == "" {
			what = "raw network packets"
		}
		who := k
		if who == "" {
			who = "Something no process was found for"
		}
		if script, ok := scripts[k]; ok {
			who = best.Evidence["exe"]
			if script != "" {
				who += " (running " + short(script) + ")"
				best.Evidence["script"] = script
			}
		}
		best.CheckID = c.ID()
		best.Title = who + " can read " + what
		best.Detail = "It holds a socket that gets a copy of " + what + ", also of what is meant for other programs. " +
			"Programs that record passwords do this, and backdoors that wait for a special packet, so that no open port gives them away. " + best.Detail
		best.Evidence["sockets"] = strings.Join(sockets, ", ")
		best.Key = "P10:" + k
		out = append(out, best)
	}
	return out
}

// rate says how much one socket of a process matters, "" for not at all.
func (packetSocket) rate(s collect.PacketSocket, p collect.Process, sees string, notPkg, owned map[string]bool, known bool) (Severity, string) {
	if s.Magic {
		return Critical, "The filter on this socket waits for a number that the BPFDoor backdoor uses to wake up. Treat the host as compromised until you know what this program is."
	}
	if s.PID == 0 {
		if sees == "" {
			return "", ""
		}
		return Medium, "No process on the host seems to hold the socket. A process may be hidden, or the socket is on its way from one program to another."
	}
	exe := trimDeleted(s.Exe)
	system := underAny(exe, "/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/", "/snap/", "/nix/store/") && !underAny(exe, "/usr/local/")
	switch why := unusualPlace(exe); {
	case why != "" && !developerTool(exe):
		return High, "This program runs from " + why + ", where no network service belongs."
	case exe != s.Exe && !s.Replaced && !system:
		return High, "The file of this program was deleted after it started, which hides what it is."
	case !s.OtherRoot && notPkg[exe]:
		return High, "The program is in a system folder, but it is not what a package installed there."
	}
	if _, script, _ := runningScript(p); script != "" {
		if why := unusualPlace(placePath(script)); why != "" && !developerScript(script) {
			return High, "The script it runs, " + script + ", is in " + why + "."
		}
	}
	if sees == "" {
		return "", ""
	}
	name := path.Base(exe)
	switch {
	case exe != s.Exe && !s.Replaced:
		return Medium, "The file of this program was deleted after it started. An update may have removed it."
	case pingers[name] && s.Kind == "packet":
		return Medium, "It has the name of a tool that sends test packets, but those never need a copy of all traffic. Find out what it really is."
	case packetDaemons[name] && (system || s.OtherRoot):
		return "", ""
	case packetTools[name] && (system || s.OtherRoot):
		return Low, "This is a well-known tool that people use to look at or test a network. Check that someone on your team runs it."
	case s.Kind == "raw" && s.Proto == "01" && s.Filter == 0:
		return Low, "Monitoring programs use such a socket to ping other machines."
	case runnerName(name) != "":
		return Medium, "This is a script or a shell, not a known network program. Find out what it runs."
	case s.OtherRoot:
		return Low, "It runs in a container. Check that its image is meant to do this."
	case system && (!known || s.Replaced || owned[exe] || owned["/usr"+exe]):
		return Low, "It is not a program Driftkey knows to do this, but it is where installed software belongs. Check that it is a network or security product you use."
	}
	return Medium, "It is not a program Driftkey knows to do this, and no package is known to have installed it. Check that it is yours."
}
