package remedy

// Guides for S2, what systemd (or init) starts. These kinds need different
// answers: most of them sit on top of, or point at, a service the host needs,
// and turning "the unit" off would turn that service off.

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/baseline"
)

// unit is one finding about a unit file, and how to address its manager.
type unit struct {
	e          map[string]string
	name, path string
	// ctl is the systemctl that manages it: the system's, one account's or
	// every account's.
	ctl    string
	user   string // the account of a user unit
	global bool   // a user unit of every account
}

var userDir = regexp.MustCompile(`^(?:/home/([^/]+)|/(root))/\.config/systemd/user/`)

func unitGuide(e map[string]string) *Guide {
	u := unit{e: e, name: e["name"], path: e["path"], ctl: "systemctl"}
	if m := userDir.FindStringSubmatch(u.path); m != nil {
		u.user = m[1] + m[2]
		u.ctl = "sudo systemctl --user -M " + Quote(u.user+"@")
	} else if strings.Contains(u.path, "/systemd/user/") {
		u.global, u.ctl = true, "sudo systemctl --global"
	}
	packaged := strings.HasPrefix(u.path, "/usr/lib/systemd/") || strings.HasPrefix(u.path, "/lib/systemd/")
	link := e["link"]
	switch {
	case baseline.UnitGroup(u.path) == baseline.GroupGenerator:
		return u.generator()
	case strings.HasPrefix(u.path, "/etc/init.d/"):
		return u.initScript()
	case baseline.UnitGroup(u.path) == baseline.GroupDropIn:
		return u.dropIn()
	case link == "/dev/null":
		return u.mask()
	case !packaged && (strings.HasPrefix(link, "/usr/lib/systemd/") || strings.HasPrefix(link, "/lib/systemd/")):
		return u.aliasLink()
	case packaged:
		return u.packaged()
	}
	return u.added()
}

// do is a systemctl command of the unit's manager on a unit.
func (u unit) do(verb, name string) string {
	ctl := u.ctl
	switch strings.Fields(verb)[0] {
	case "cat", "status", "show":
	default: // it changes something
		if !strings.HasPrefix(ctl, "sudo ") {
			ctl = "sudo " + ctl
		}
	}
	return ctl + " " + verb + " -- " + Quote(name)
}

func (u unit) reload() Step {
	s := Step{Text: "Make systemd read its files again.", Command: "sudo systemctl daemon-reload"}
	switch {
	case u.user != "":
		s.Command = u.ctl + " daemon-reload"
	case u.global:
		s.Text = "In each logged-in account, make its systemd read its files again."
		s.Command = "systemctl --user daemon-reload"
	}
	return s
}

// keep saves a copy of a file, with its times.
func keep(p string) Step {
	return Step{Text: "Keep a copy as evidence.", Command: "sudo cp -p " + Quote(p) + " /root/evidence-" + base(p)}
}

func move(p, text string) Step {
	return Step{Text: text, Command: "sudo mv " + Quote(p) + " /root/quarantine-" + base(p)}
}

func owner(p string) Step {
	return Step{Text: "Check whether a package installed it.", Command: "dpkg -S " + Quote(p) + " || rpm -qf " + Quote(p)}
}

// accessNote warns when stopping or restarting a unit can cut off the person.
func accessNote(name string) string {
	stem, _, _ := strings.Cut(name, ".")
	stem, _, _ = strings.Cut(stem, "@")
	if slices.Contains([]string{"ssh", "sshd", "networking", "systemd-networkd", "NetworkManager", "network", "firewalld", "ufw", "nftables", "iptables"}, stem) {
		return " This unit carries or guards your way in: keep a second session open, and have console access before you stop or restart it."
	}
	return ""
}

// interpreters run whatever they are given, so their path says nothing.
var interpreters = regexp.MustCompile(`^(sh|bash|dash|zsh|env|nohup|setsid|nice|timeout|sudo|su|python[0-9.]*|perl|ruby|php|node)$`)

// started lists the programs the unit's commands run that it did not run
// before.
func (u unit) started() []string {
	now := u.e["commands"]
	if now == "" {
		now = u.e["exec_start"]
	}
	before := u.e["previous_commands"] + "; " + u.e["previous_exec_start"]
	var out []string
	for _, c := range strings.Split(now, ";") {
		c = strings.TrimSpace(c)
		if k, v, ok := strings.Cut(c, "="); ok && strings.HasPrefix(k, "Exec") {
			c = v
		}
		f := strings.Fields(strings.TrimLeft(c, "-@:+! "))
		if len(f) == 0 || !strings.HasPrefix(f[0], "/") || interpreters.MatchString(path.Base(f[0])) ||
			strings.Contains(before, f[0]) || slices.Contains(out, f[0]) || len(out) == 3 {
			continue
		}
		out = append(out, f[0])
	}
	return out
}

// stopStarted finds, saves and stops what the unit's own commands left
// running: restarting a service does not always end it.
func (u unit) stopStarted() []Step {
	var out []Step
	for _, p := range u.started() {
		out = append(out,
			Step{Text: "See whether what it started is still running, and note each process number.", Command: "ps -eo pid,ppid,user,lstart,args | grep -F -- " + Quote(p)},
			Step{Text: "Keep a copy of that program.", Command: "sudo cp -p " + Quote(p) + " /root/evidence-" + base(p)},
			Step{Text: "Stop those processes, using the numbers you noted in place of PID.", Command: "sudo kill PID"})
	}
	if len(out) == 0 {
		out = append(out, Step{Text: "Look for processes its commands started, keep a copy of each program (sudo cp /proc/PID/exe /root/), then stop them.", Command: "ps -eo pid,ppid,user,lstart,args"})
	}
	return out
}

func (u unit) dropIn() *Guide {
	name := u.name
	// "service" or "foo-.service" changes many units: there is no one unit
	// to show or restart.
	one := strings.Contains(name, ".") && !strings.Contains(name, "-.")
	g := &Guide{
		Investigate: []Step{{Text: "Read the added file. It only adds to or changes a unit; the unit itself may be one the host needs.", Command: "sudo cat " + Quote(u.path)}},
		Verify:      "Rescan the host: the drop-in should be gone.",
		Note:        "Do not disable, stop for good or remove the service this file changes. Take away only the added file.",
	}
	if one {
		g.Investigate = append(g.Investigate,
			Step{Text: "See the unit with everything added to it.", Command: u.do("cat", name)})
		if !u.global {
			g.Investigate = append(g.Investigate, Step{Text: "See what it is running now.", Command: u.do("status --no-pager", name)})
		}
		g.Note += accessNote(name)
	}
	g.Investigate = append(g.Investigate, owner(u.path))
	g.Contain = append([]Step{keep(u.path), move(u.path, "If you do not want it, move only this added file away."), u.reload()}, u.stopStarted()...)
	switch {
	case !one:
		g.Contain = append(g.Contain, Step{Text: "It applied to many units. Restart those that ran its commands, or restart the host at a time you choose."})
		g.Verify += " Check that the services of the host run as before."
	case u.global:
		g.Contain = append(g.Contain, Step{Text: "In each logged-in account, restart the unit so it runs without the added lines.", Command: "systemctl --user try-restart -- " + Quote(name)})
		g.Verify += " The unit should still work without the added lines."
	default:
		g.Contain = append(g.Contain, Step{Text: "Restart the original unit so it runs without the added lines.", Command: u.do("try-restart", name)})
		g.Verify += " Then check that the original still runs and shows none of the added lines: " + u.do("status --no-pager", name) + "; " + u.do("cat", name)
	}
	return g
}

func (u unit) generator() *Guide {
	if u.e["link"] == "/dev/null" {
		return &Guide{
			Investigate: []Step{{Text: "This link turns a generator off. See when it was made.", Command: "sudo stat " + Quote(u.path)}},
			Contain:     []Step{{Text: "If nobody meant to turn that generator off, record the link and remove it.", Command: "ls -l " + Quote(u.path) + " | sudo tee /root/evidence-" + base(u.path) + ".txt && sudo rm -- " + Quote(u.path)}, u.reload()},
			Verify:      "Rescan the host: the finding should be gone.",
		}
	}
	return &Guide{
		Investigate: []Step{
			{Text: "Read the generator without running it.", Command: "sudo file " + Quote(u.path) + "; sudo head -c 4000 " + Quote(u.path) + " | cat -v"},
			owner(u.path),
			{Text: "See which units generators have made.", Command: "sudo ls -laR /run/systemd/generator /run/systemd/generator.early /run/systemd/generator.late"},
		},
		Contain: []Step{
			keep(u.path),
			move(u.path, "Move it out of the generator folder."),
			u.reload(),
			{Text: "Stop any unit or process it had created, after keeping a copy of its program."},
		},
		Verify: "Rescan the host: the generator should be gone, and the units it made should not come back after a restart.",
		Note:   "A generator runs as root (or as the user) before any service. Do not run it to see what it does.",
	}
}

func (u unit) initScript() *Guide {
	n := Quote(u.name)
	return &Guide{
		Investigate: []Step{{Text: "Read the start script.", Command: "sudo cat -v " + Quote(u.path)}, owner(u.path),
			{Text: "If a package installed it, see whether its content was changed.", Command: "dpkg -V \"$(dpkg -S " + Quote(u.path) + " | cut -d: -f1)\" || rpm -Vf " + Quote(u.path)}},
		Contain: []Step{
			keep(u.path),
			{Text: "If a package installed it, do not move or disable it: reinstall that package to put the script back, then restart the service."},
			{Text: "Only if no package installed it and you do not want it: stop it.", Command: "sudo service " + n + " stop"},
			{Text: "Keep it from starting at boot (use the line for this host's init system).", Command: "sudo update-rc.d " + n + " disable || sudo rc-update del " + n},
			move(u.path, "Move the script away."),
		},
		Verify: "Rescan the host: the finding should be gone, and the services you need should still run.",
		Note:   "Many start scripts belong to services the host needs." + accessNote(u.name),
	}
}

func (u unit) mask() *Guide {
	return &Guide{
		Investigate: []Step{
			{Text: "This link masks the unit, so it cannot start. See when it was made.", Command: "sudo stat " + Quote(u.path)},
			{Text: "Ask whether someone masked it on purpose. A masked log, audit or firewall service is a warning sign."},
		},
		Contain: []Step{{Text: "If it should run, unmask it. This changes nothing else.", Command: u.do("unmask", u.name)}},
		Verify:  "Rescan the host: the finding should be gone.",
		Note:    "Do not remove the unit that was masked." + accessNote(u.name),
	}
}

func (u unit) aliasLink() *Guide {
	link := u.e["link"]
	g := &Guide{
		Investigate: []Step{
			{Text: "This is another name (a link) for a packaged unit, not a unit of its own. See where it points.", Command: "ls -l " + Quote(u.path)},
			owner(link),
			{Text: "See the unit it points to.", Command: u.do("cat", path.Base(link))},
		},
		Contain: []Step{
			{Text: "If nobody wants this name, record the link and remove only the link.", Command: "ls -l " + Quote(u.path) + " | sudo tee /root/evidence-" + base(u.path) + ".txt && sudo rm -- " + Quote(u.path)},
			u.reload(),
		},
		Verify: "Rescan the host: the link should be gone, and the packaged unit should be as before.",
		Note:   "Do not use systemctl disable or stop on this name: that acts on the real unit behind it." + accessNote(path.Base(link)),
	}
	return g
}

func (u unit) packaged() *Guide {
	g := &Guide{
		Investigate: []Step{
			{Text: "Read the unit.", Command: "sudo cat " + Quote(u.path)},
			owner(u.path),
			{Text: "If a package installed it, see whether the file still matches the package.", Command: "dpkg -V \"$(dpkg -S " + Quote(u.path) + " | cut -d: -f1)\" || rpm -Vf " + Quote(u.path)},
			{Text: "Look for a recent install or update that explains it.", Command: "sudo tail -n 50 /var/log/dpkg.log || sudo dnf history || sudo tail -n 50 /var/log/apk.log"},
		},
		Contain: []Step{
			keep(u.path),
			{Text: "If a package owns it and it matches, leave it. If it differs, reinstall that package; do not disable or move the unit."},
			{Text: "Only if no package owns it and you do not want it: move it away.", Command: "sudo mv " + Quote(u.path) + " /root/quarantine-" + base(u.path)},
			u.reload(),
		},
		Verify: "Rescan the host: the finding should be gone, or be a change you can explain and mark as expected. The services you need should still run.",
		Note:   "This file is in a folder that packages install into, and updates change these often." + accessNote(u.name),
	}
	g.Contain = append(g.Contain, u.stopStarted()...)
	return g
}

// added is a unit file in an administrator's, a user's or a run-time folder.
func (u unit) added() *Guide {
	n := u.name
	g := &Guide{
		Investigate: []Step{{Text: "Read the unit file.", Command: "sudo cat " + Quote(u.path)}},
		Verify:      "Rescan the host: the unit should be gone, and what it started should not be running.",
		Note:        "Driftkey cannot tell whether the host needs this unit: check before you stop it." + accessNote(n),
	}
	if !u.global {
		g.Investigate = append(g.Investigate, Step{Text: "See whether it is running.", Command: u.do("status --no-pager", n)})
	}
	if strings.HasSuffix(n, ".timer") || strings.HasSuffix(n, ".socket") || strings.HasSuffix(n, ".path") {
		g.Investigate = append(g.Investigate, Step{Text: "See which unit it starts, and read that one too. It may be one the host needs.", Command: u.do("show -p Triggers -p Unit", n)})
	}
	g.Investigate = append(g.Investigate, owner(u.path),
		Step{Text: "See whether a packaged unit has the same name. If so, this file replaces it.", Command: "ls -l /usr/lib/systemd/*/" + Quote(n) + " /lib/systemd/*/" + Quote(n)})
	copyIt := keep(u.path)
	if u.e["link"] != "" {
		copyIt.Command = "sudo cp -pL " + Quote(u.path) + " /root/evidence-" + base(u.path)
	}
	stop := Step{Text: "If no packaged unit has this name and you do not want it, stop it and keep it from starting.", Command: u.do("disable --now", n)}
	if u.global {
		stop.Command = u.do("disable", n) + "; echo 'then, in each logged-in account:'; systemctl --user stop -- " + Quote(n)
	}
	gone := move(u.path, "Move the unit file away. If disable already removed a link, there is nothing to move.")
	g.Contain = []Step{copyIt, stop, gone, u.reload()}
	if !u.global {
		g.Contain = append(g.Contain, Step{Text: "If a packaged unit has this name, do not disable it: after moving this file away, restart the packaged one.", Command: u.do("try-restart", n)})
	}
	if strings.HasPrefix(u.path, "/run/") {
		g.Note += " Files under /run are made while the host runs and vanish at a restart: find what writes it, or it comes back."
	}
	if strings.HasPrefix(n, "snap.") {
		g.Note += " Units named snap.* are written by snapd: check snap list, and manage an installed snap with the snap command."
	}
	g.Contain = append(g.Contain, u.stopStarted()...)
	return g
}
