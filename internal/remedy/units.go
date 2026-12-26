package remedy

// Guides for S2, what systemd (or init) starts. These kinds need different
// answers: most of them sit on top of, or point at, a service the host needs,
// and turning "the unit" off would turn that service off.
//
// A file the attacker wrote is moved away and systemd told so before anything
// is stopped. Stopping or disabling it first would run its ExecStop= lines as
// root, and follow its Also= line to turn off another unit, such as SSH.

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
	user       string // the account of a user unit
	global     bool   // a user unit of every account
}

var userDir = regexp.MustCompile(`^(?:/home/([^/]+)|/(root))/\.config/systemd/`)

// unitName is what systemd accepts. systemctl would read * ? and [ in another
// name as a pattern, and act on every unit that matches.
var unitName = regexp.MustCompile(`^[A-Za-z0-9:_.\\@-]+$`)

func unitGuide(e map[string]string) *Guide {
	u := unit{e: e, name: e["name"], path: e["path"]}
	if m := userDir.FindStringSubmatch(u.path); m != nil {
		u.user = m[1] + m[2]
	} else if strings.Contains(u.path, "/systemd/user/") || strings.Contains(u.path, "/systemd/user-generators/") {
		u.global = true
	}
	packaged := strings.HasPrefix(u.path, "/usr/lib/systemd/") || strings.HasPrefix(u.path, "/lib/systemd/")
	link := e["link"]
	switch {
	case baseline.UnitGroup(u.path) == baseline.GroupGenerator:
		return u.generator()
	case strings.HasPrefix(u.path, "/etc/init.d/"):
		return u.initScript()
	case !unitName.MatchString(u.name) || u.user != "" && !plainUser(u.user):
		return u.odd()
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

// ctl is a systemctl command to the unit's manager. For one account it runs as
// that account: systemctl -M name@ would log the account in, which starts its
// units, the attacker's too.
func (u unit) ctl(args string, change bool) string {
	switch {
	case u.user != "":
		n := Quote(u.user)
		return "sudo -u " + n + " env LC_ALL=C XDG_RUNTIME_DIR=/run/user/$(id -u " + n + ") systemctl --user " + args
	case u.global && strings.HasPrefix(args, "disable") || u.global && strings.HasPrefix(args, "unmask"):
		return "sudo systemctl --global " + args
	case u.global:
		return "systemctl --user " + args
	case change:
		return "sudo systemctl " + args
	}
	return "LC_ALL=C systemctl " + args
}

// do changes the unit, or every instance of a template.
func (u unit) do(verb, name string) string {
	return u.ctl(verb+" -- "+Quote(instances(verb, name)), true)
}

// see prints something about the unit.
func (u unit) see(verb, name string) string {
	return showAll(u.ctl(verb+" -- "+Quote(instances(verb, name)), false))
}

// instances turns the template x@.service into x@*.service where systemctl
// wants something that runs.
func instances(verb, name string) string {
	verb, _, _ = strings.Cut(verb, " ")
	if slices.Contains([]string{"cat", "disable", "unmask"}, verb) {
		return name
	}
	return strings.Replace(name, "@.", "@*.", 1)
}

const eachAccount = "In each logged-in account, "

func (u unit) reload() Step {
	s := Step{Text: "Make systemd read its files again.", Command: u.ctl("daemon-reload", true)}
	if u.global {
		s.Text = eachAccount + "make its systemd read its files again."
	}
	if u.user != "" {
		s.Text += " If it cannot connect, the account is not logged in and its units are not running: go on with the next steps."
	}
	return s
}

// accessNote warns when stopping or restarting a unit can cut off the person.
func accessNote(name string) string {
	stem, _, _ := strings.Cut(name, ".")
	stem, _, _ = strings.Cut(stem, "@")
	if slices.Contains([]string{"ssh", "sshd", "networking", "systemd-networkd", "NetworkManager", "network", "wpa_supplicant", "firewalld", "ufw", "nftables", "iptables"}, stem) {
		return " This unit carries or guards your way in: keep a second session open, and have console access before you stop or restart it."
	}
	return ""
}

// interpreters run whatever they are given, so their path says nothing.
var interpreters = regexp.MustCompile(`^(sh|bash|dash|zsh|env|nohup|setsid|nice|timeout|sudo|su|busybox|python[0-9.]*|perl|ruby|php|node)$`)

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
		p := programOf(c)
		if p == "" || strings.Contains(before, p) || slices.Contains(out, p) || len(out) == 3 {
			continue
		}
		out = append(out, p)
	}
	return out
}

// stopStarted finds, saves and stops what the unit's own commands left
// running: restarting a service does not always end it.
func (u unit) stopStarted() []Step {
	var out []Step
	for _, p := range u.started() {
		look := Step{Text: "See whether what it started is still running, and note each process number. The grep line is this search itself.", Command: running(p)}
		if systemPath(p) {
			// The program is the host's own: others may run it too.
			look.Text += " Other services can run the same program: note only the ones this unit started."
			out = append(out, look, stop("PID", "If any are left, stop those processes, using the numbers you noted in place of PID."))
			continue
		}
		out = append(out, look,
			Step{Text: "Keep a copy of that program.", Command: copyTo(p, saved("copy", p))},
			stop("PID", "If any are left, stop those processes, using the numbers you noted in place of PID."),
			moveNamed(p, u.user, "Move the program away as well, unless something else uses it."))
	}
	if len(out) == 0 {
		out = append(out, Step{Text: "Look for processes its commands started, keep a copy of each program (sudo cp /proc/PID/exe " + saveDir + "/program-PID), then stop them.", Command: show(psAll)})
	}
	return out
}

func (u unit) dropIn() *Guide {
	name := u.name
	// "service" or "foo-.service" changes many units: there is no one unit
	// to show or restart.
	one := strings.Contains(name, ".") && !strings.Contains(name, "-.")
	g := &Guide{
		Investigate: []Step{{Text: "Read the added file. It only adds to or changes a unit; the unit itself may be one the host needs.", Command: show("sudo cat " + file(u.path))}},
		Verify:      "Rescan the host: the drop-in should be gone.",
		Note:        "Do not disable, stop for good or remove the service this file changes. Take away only the added file.",
	}
	if one {
		g.Investigate = append(g.Investigate,
			Step{Text: "See the unit with everything added to it.", Command: u.see("cat", name)},
			Step{Text: "See what it is running now.", Command: u.see("status --no-pager", name)})
		g.Note += accessNote(name)
	}
	g.Investigate = append(g.Investigate, owner(u.path))
	g.Contain = append([]Step{keep(u.path), move(u.path, "If you do not want it, move only this added file away."), u.reload()}, u.stopStarted()...)
	restart := Step{Text: "Restart the original unit so it runs without the added lines. If the added lines had stopped it, use start in place of try-restart.", Command: u.do("try-restart", name)}
	switch {
	case !one:
		g.Contain = append(g.Contain, Step{Text: "It applied to many units. Restart those that ran its commands, or restart the host at a time you choose."})
		g.Verify += " Check that the services of the host run as before."
	case u.global:
		restart.Text = eachAccount + "restart the unit so it runs without the added lines."
		g.Contain = append(g.Contain, restart)
		g.Verify += " The unit should still work without the added lines."
	default:
		g.Contain = append(g.Contain, restart)
		g.Verify += " Then check that the original still runs and shows none of the added lines, with the second and third commands of step 1."
	}
	return g
}

func (u unit) generator() *Guide {
	if u.e["link"] == "/dev/null" {
		return &Guide{
			Investigate: []Step{{Text: "This link turns a generator off. See when it was made.", Command: show("sudo stat " + file(u.path))}},
			Contain:     []Step{move(u.path, "If nobody meant to turn that generator off, move the link itself away."), u.reload()},
			Verify:      "Rescan the host: the finding should be gone.",
		}
	}
	g := &Guide{
		Investigate: []Step{
			{Text: "Read the generator without running it.", Command: showAll("sudo file " + file(u.path) + "; sudo head -c 4000 " + file(u.path))},
			owner(u.path),
			{Text: "See which units generators have made. Most belong to the system, such as those for /etc/fstab.", Command: showAll("sudo ls -laR /run/systemd/generator /run/systemd/generator.early /run/systemd/generator.late")},
		},
		Contain: []Step{
			keep(u.path),
			move(u.path, "Move it out of the generator folder."),
			u.reload(),
		},
		Verify: "Rescan the host: the generator should be gone, and the units it made should not come back after a restart.",
		Note:   "A generator runs as root (or as the user) before any service. Do not run it to see what it does.",
	}
	if !u.global {
		g.Contain = append(g.Contain, Step{Text: "List the units that run although their file is gone now. Those it had made are among them.", Command: show("LC_ALL=C systemctl list-units --all --plain --no-legend --no-pager | grep -F not-found | grep -F -w active")})
	}
	g.Contain = append(g.Contain, Step{Text: "Keep a copy of the program of each unit it had made (sudo cp /proc/PID/exe " + saveDir + "/program-PID), then stop that unit."})
	return g
}

func (u unit) initScript() *Guide {
	g := &Guide{
		Investigate: []Step{{Text: "Read the start script.", Command: show("sudo cat " + file(u.path))}, owner(u.path), matches(u.path)},
		Contain: []Step{
			keep(u.path),
			restore(u.path),
			move(u.path, "Only if no package installed it and you do not want it: move the script away. Do not use it to stop its service: that would run the script as root."),
		},
		Verify: "Rescan the host: the finding should be gone, and the services you need should still run.",
		Note:   "Many start scripts belong to services the host needs, so do not disable one that a package installed." + accessNote(u.name),
	}
	if unitName.MatchString(u.name) {
		n := arg(u.name)
		g.Contain = append(g.Contain, Step{Text: "Then take the moved script out of the start list. A message that it is not in some runlevel is normal.", Command: "if " + has("rc-update") + "; then sudo rc-update -a del " + n + "; elif " + has("update-rc.d") + "; then sudo update-rc.d " + n + " remove; else sudo chkconfig --del " + n + "; fi"})
	}
	g.Contain = append(g.Contain, Step{Text: "Look for processes the script started, keep a copy of each program (sudo cp /proc/PID/exe " + saveDir + "/program-PID), then stop them.", Command: show(psAll)})
	return g
}

func (u unit) mask() *Guide {
	verb := "unmask"
	if strings.HasPrefix(u.path, "/run/") {
		verb = "unmask --runtime"
	}
	g := &Guide{
		Investigate: []Step{
			{Text: "This link masks the unit, so it cannot start. See when it was made.", Command: show("sudo stat " + file(u.path))},
			{Text: "Ask whether someone masked it on purpose. A masked log, audit or firewall service is a warning sign."},
		},
		Contain: []Step{{Text: "If it should run, unmask it. This changes nothing else.", Command: u.do(verb, u.name)}},
		Verify:  "Rescan the host: the finding should be gone, and the service should run if you need it.",
		Note:    "Do not remove the unit that was masked." + accessNote(u.name),
	}
	if !strings.Contains(u.name, "@.") {
		s := Step{Text: "Unmasking does not start it. Start it if it should be running now.", Command: u.do("start", u.name)}
		if u.global {
			s.Text = eachAccount + "start it if it should be running now."
		}
		g.Contain = append(g.Contain, s)
	}
	return g
}

func (u unit) aliasLink() *Guide {
	link := u.e["link"]
	target := path.Base(link)
	g := &Guide{
		Investigate: []Step{
			{Text: "This is another name (a link) for a packaged unit, not a unit of its own. See where it points.", Command: show("sudo ls -l " + file(u.path))},
			owner(link),
		},
		Contain: []Step{
			move(u.path, "If nobody wants this name, move only the link away. If the unit's own Alias= line has this name, systemctl enable made it: leave it."),
			u.reload(),
		},
		Verify: "Rescan the host: the link should be gone, and the packaged unit should be as before.",
		Note:   "Do not use systemctl disable or stop on this name: that acts on the real unit behind it." + accessNote(target),
	}
	if unitName.MatchString(target) {
		g.Investigate = append(g.Investigate, Step{Text: "See the unit it points to, and its Alias= line if it has one.", Command: u.see("cat", target)})
	}
	return g
}

func (u unit) packaged() *Guide {
	g := &Guide{
		Investigate: []Step{
			{Text: "Read the unit.", Command: show("sudo cat " + file(u.path))},
			owner(u.path),
			matches(u.path),
			{Text: "Look for a recent install or update that explains it.", Command: packageLog},
		},
		Contain: []Step{
			keep(u.path),
			{Text: "If a package owns it and it matches, leave it and stop here. If it differs, reinstall that package; do not disable or move the unit."},
			restore(u.path),
			move(u.path, "Only if no package owns it and you do not want it: move it away."),
			u.reload(),
		},
		Verify: "Rescan the host: the finding should be gone, or be a change you can explain and mark as expected. The services you need should still run.",
		Note:   "This file is in a folder that packages install into, and updates change these often." + accessNote(u.name),
	}
	g.Contain = append(g.Contain, u.stopStarted()...)
	g.Contain = append(g.Contain,
		Step{Text: "If you put the package's file back, restart the unit so it runs that one.", Command: u.do("try-restart", u.name)},
		Step{Text: "If you moved the file away, stop the unit instead.", Command: u.do("stop", u.name)})
	return g
}

// added is a unit file in an administrator's, a user's or a run-time folder.
func (u unit) added() *Guide {
	n := u.name
	g := &Guide{
		Investigate: []Step{
			{Text: "Read the unit file.", Command: show("sudo cat " + file(u.path))},
			{Text: "See whether it is running.", Command: u.see("status --no-pager", n)},
			{Text: "See what it starts (Triggers) and what starts it (TriggeredBy). Read those units too. If one that starts it is not yours, follow this guide for that one first, or this one comes back.", Command: u.see("show -p Triggers -p TriggeredBy", n)},
			owner(u.path),
			{Text: "See whether a packaged unit has the same name. If so, this file replaces it. Errors here mean that there is none.", Command: showAll("ls -l /usr/lib/systemd/*/" + Quote(n) + " /lib/systemd/*/" + Quote(n))},
		},
		Verify: "Rescan the host: the unit should be gone, and what it started should not be running.",
		Note:   "Driftkey cannot tell whether the host needs this unit: check before you move it. Keep the order of the steps: stopping or disabling it while its file is in place would run the file's own ExecStop= commands, and turn off units it names in Also=." + accessNote(n),
	}
	g.Contain = []Step{keep(u.path), move(u.path, "If you do not want it, move the unit file away.")}
	if l := u.e["link"]; l != "" {
		g.Contain = append(g.Contain, moveNamed(l, u.user, "The file was a link. Move what it led to away as well, unless something else uses it."))
	}
	stopIt := Step{Text: "If no packaged unit has this name, stop it. A message that it is not loaded is normal: it was not running.", Command: u.do("stop", n)}
	again := Step{Text: "If a packaged unit has this name, do not stop or disable it: restart it, so the packaged one runs.", Command: u.do("try-restart", n)}
	if u.global {
		stopIt.Text = eachAccount + "if no packaged unit has this name, stop it. A message that it is not loaded is normal: it was not running."
		again.Text = eachAccount + "if a packaged unit has this name, restart it instead."
	}
	if u.user != "" {
		stopIt.Text += " This cannot connect either when the account is not logged in."
	}
	g.Contain = append(g.Contain, u.reload(), stopIt,
		Step{Text: "If no packaged unit has this name, remove the links that started it at boot. A message that the unit does not exist is normal: its file is gone. So is one that it cannot connect: a link that stays behind leads nowhere.", Command: u.do("disable", n)}, again)
	if strings.HasPrefix(u.path, "/run/") {
		g.Note += " Files under /run are made while the host runs and vanish at a restart: find what writes it, or it comes back."
	}
	if strings.HasPrefix(n, "snap.") {
		g.Note += " Units named snap.* are written by snapd: check snap list, and manage an installed snap with the snap command."
	}
	g.Contain = append(g.Contain, u.stopStarted()...)
	return g
}

// odd is a file whose name systemd, or a tool, would not take as one unit or
// one account.
func (u unit) odd() *Guide {
	return &Guide{
		Investigate: []Step{
			{Text: "Read the file. Systemd does not load a unit with this name, or the account's name is unusual, so Driftkey writes no systemctl command for it: a tool could take the name for other units.", Command: show("sudo cat " + file(u.path))},
			owner(u.path),
		},
		Contain: []Step{keep(u.path), move(u.path, "If no package owns it and you do not want it, move it away."),
			{Text: "Look for processes its commands started, and stop them by their numbers.", Command: show(psAll)}},
		Verify: "Rescan the host: the finding should be gone.",
	}
}
