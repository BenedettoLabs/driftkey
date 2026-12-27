package scan

import (
	"slices"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/checks"
	"github.com/BenedettoLabs/driftkey/internal/collect"
)

// showWindows puts what a Windows host has into the lists that the pages and
// the output show for every host. Some fields hold something else there: an
// account's home is its SID and its shell what it may do, a service's path is
// its library, and a module's taint is who signed the driver.
func (r *Result) showWindows(w *collect.Windows) {
	names := map[int]string{}
	for _, p := range w.Processes {
		names[p.PID] = p.Name
		r.Processes = append(r.Processes, collect.Process{PID: p.PID, PPID: p.PPID, UID: -1, User: p.User, Comm: p.Name, Exe: p.Path, Cmdline: p.Cmdline})
	}
	for _, s := range w.Sockets {
		out := collect.Socket{Proto: s.Proto, LocalAddr: s.LocalAddr, LocalPort: s.LocalPort, PeerAddr: s.RemoteAddr, PeerPort: s.RemotePort}
		switch {
		case s.Proto == "udp":
			out.State = "UNCONN"
		case s.Listening:
			out.State = "LISTEN"
		case s.Connected:
			out.State = "ESTAB"
		}
		if s.PID != 0 {
			name := names[s.PID]
			if name == "" {
				name = "ended"
			}
			out.Procs = []collect.SocketProc{{Name: name, PID: s.PID, FD: -1}}
		}
		r.Sockets = append(r.Sockets, out)
	}

	accounts := map[string]string{}
	admin := map[string]bool{}
	for _, a := range w.Admins {
		admin[a.SID] = true
	}
	for _, u := range w.Users {
		accounts[u.SID] = u.Name
		state := "enabled"
		if u.Disabled {
			state = "disabled"
		}
		if admin[u.SID] {
			state = "administrator, " + state
		}
		r.Users = append(r.Users, collect.User{Name: u.Name, UID: -1, GID: -1, Home: u.SID, Shell: state})
	}
	for _, a := range w.Admins {
		if accounts[a.SID] == "" {
			r.Users = append(r.Users, collect.User{Name: a.Name, UID: -1, GID: -1, Home: a.SID, Shell: "administrator, not a local account"})
		}
	}
	for _, k := range w.Keys {
		if n := accounts[k.User]; n != "" {
			k.User = n
		}
		r.Keys = append(r.Keys, k)
	}

	for _, t := range w.Tasks {
		when := strings.Join(t.Triggers, ", ")
		if t.Disabled {
			when = strings.TrimPrefix(when+", disabled", ", ")
		}
		var cmds []string
		for _, a := range t.Actions {
			if a.Program != "" {
				cmds = append(cmds, strings.TrimSpace(a.Program+" "+a.Args))
			} else if a.Class != "" {
				cmds = append(cmds, "part of a program: "+a.Class)
			}
		}
		r.Cron = append(r.Cron, collect.CronEntry{Source: t.Path, User: t.Account, Schedule: when, Command: strings.Join(cmds, "; ")})
	}
	for _, s := range w.Services {
		r.Units = append(r.Units, collect.Unit{Name: s.Name, Path: s.Library, ExecStart: s.Command})
	}
	for _, d := range w.Drivers {
		signed := ""
		switch {
		case !d.Running:
			signed = "not running"
		case d.Status == "":
			signed = "not checked"
		default:
			signed = checks.SignerName(d.WinSignature)
		}
		r.Modules = append(r.Modules, collect.Module{Name: d.Name, Taint: signed})
	}
	for _, a := range w.Autoruns {
		r.Files = append(r.Files, collect.WatchedFile{Path: a.Key + `\` + a.Name, Lines: []string{a.Value}})
	}
	for _, f := range w.Startup {
		r.Files = append(r.Files, collect.WatchedFile{Path: f.Path, SHA256: f.SHA256, Size: f.Size, Lines: []string{}})
	}
	for _, c := range w.WMI {
		r.Files = append(r.Files, collect.WatchedFile{Path: "WMI " + c.Class + " " + c.Name, Lines: slices.Concat([]string{c.Runs}, c.Events)})
	}
	r.Counts = Counts{Processes: len(r.Processes), Sockets: len(r.Sockets), Users: len(r.Users), Cron: len(r.Cron),
		Units: len(r.Units), Keys: len(r.Keys), Files: len(r.Files), Modules: len(r.Modules)}
}
