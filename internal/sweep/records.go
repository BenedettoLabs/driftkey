package sweep

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/baseline"
	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// Kinds of place an indicator can be seen, besides the baseline item kinds.
const (
	KindConnection = "connection"
	KindProcess    = "process"
	KindProcMem    = "process_memory"
	KindHidden     = "hidden_process"
	KindChanged    = "changed_program"
	KindStray      = "stray_program"
	KindLogin      = "ssh_login"
)

// found is one indicator in one record.
type found struct {
	ind         int
	kind, where string
}

// collector gathers what one record matched, at most once per indicator.
// Set where to the description to use before checking a field.
type collector struct {
	out   []found
	seen  map[int]bool
	kind  string
	where func() string
}

func newCollector() *collector { return &collector{seen: map[int]bool{}} }

func (c *collector) record(kind string, where func() string) {
	c.kind, c.where = kind, where
	clear(c.seen)
}

func (c *collector) hit(i int) {
	if !c.seen[i] {
		c.seen[i] = true
		c.out = append(c.out, found{i, c.kind, label(c.where())})
	}
}

// label matches how baseline items are described, so that the two merge.
func label(s string) string {
	s = clean(s)
	if r := []rune(s); len(r) > 200 {
		return string(r[:200]) + "..."
	}
	return s
}

func fixed(s string) func() string { return func() string { return s } }

// ephemeral ports change with every connection, so they are left out.
func port(p int) string {
	if p == 0 || p >= 32768 {
		return ""
	}
	return ":" + strconv.Itoa(p)
}

// matchFacts finds the indicators in one scan.
func matchFacts(m *matcher, f *collect.Facts) []found {
	c := newCollector()
	if f.Windows != nil {
		matchWindows(m, f.Windows, c)
		return c.out
	}
	hit := c.hit

	pids := make(map[int]*collect.Process, len(f.Processes))
	for i := range f.Processes {
		pids[f.Processes[i].PID] = &f.Processes[i]
	}
	for _, s := range f.Sockets {
		// One record per process name, as the baseline lists listeners.
		procs := s.Procs
		if len(procs) == 0 {
			procs = []collect.SocketProc{{}}
		}
		for _, p := range procs {
			who := ""
			if p.Name != "" {
				who = " (" + p.Name + ")"
			}
			if s.State == "LISTEN" || s.State == "UNCONN" {
				c.record(baseline.KindListener, func() string { return fmt.Sprintf("%s %s:%d%s", s.Proto, s.LocalAddr, s.LocalPort, who) })
			} else {
				c.record(KindConnection, func() string {
					return fmt.Sprintf("%s %s%s -> %s%s%s", s.Proto, s.LocalAddr, port(s.LocalPort), s.PeerAddr, port(s.PeerPort), who)
				})
			}
			m.address(s.LocalAddr, hit)
			m.address(s.PeerAddr, hit)
			m.name(p.Name, hit)
			if pr := pids[p.PID]; pr != nil && p.PID != 0 {
				m.path(pr.Exe, hit)
				m.base(pr.Exe, hit)
			}
		}
	}
	for i := range f.Processes {
		p := &f.Processes[i]
		prog := p.Exe
		if prog == "" {
			prog = p.Comm
		}
		// The deleted mark stays in the description but not in the match.
		c.record(KindProcess, fixed(prog))
		m.path(p.Exe, hit)
		m.base(p.Exe, hit)
		m.name(p.Comm, hit)
		c.where = func() string { return prog + ": " + p.Cmdline }
		m.text(p.Cmdline, hit)
		c.where = func() string { return prog + " (run by " + p.User + ")" }
		m.name(p.User, hit)
		c.where = func() string { return prog + " (working directory " + p.Cwd + ")" }
		m.path(p.Cwd, hit)
	}
	for _, u := range f.Users {
		c.record(baseline.KindUser, func() string { return fmt.Sprintf("%s (uid %d, shell %s)", u.Name, u.UID, u.Shell) })
		m.name(u.Name, hit)
		m.path(u.Shell, hit)
		m.path(u.Home, hit)
	}
	for _, e := range f.Cron {
		c.record(baseline.KindCron, func() string {
			return fmt.Sprintf("%s %s (%s, in %s)", e.Schedule, e.Command, e.User, e.Source)
		})
		m.name(e.User, hit)
		m.path(e.Source, hit)
		m.text(e.Command, hit)
	}
	for _, u := range f.Units {
		// Worded as in the baseline, so that the two count as one place.
		c.record(baseline.KindUnit, func() string { return baseline.UnitLabel(u) })
		unit(m, u.Name, u.Path, u.Link, u.ExecStart, hit)
		for _, e := range u.Commands {
			m.text(e, hit)
		}
	}
	for _, k := range f.Keys {
		c.record(baseline.KindSSHKey, func() string {
			return fmt.Sprintf("%s key %s for %s (%s)", k.Type, k.Fingerprint, k.User, k.File)
		})
		m.key(k.Fingerprint, hit)
		m.name(k.User, hit)
		m.path(k.File, hit)
		m.text(k.Comment, hit)
		for _, o := range k.Options {
			m.text(o, hit)
		}
	}
	for _, w := range f.Files {
		c.record(baseline.KindFile, fixed(w.Path))
		m.path(w.Path, hit)
		m.base(w.Path, hit)
		m.hash(w.SHA256, hit)
		for _, l := range w.Lines {
			c.where = func() string { return w.Path + ": " + l }
			m.text(l, hit)
		}
	}
	for _, x := range f.Modules {
		c.record(baseline.KindModule, func() string {
			if x.Taint != "" {
				return x.Name + " (" + x.Taint + ")"
			}
			return x.Name
		})
		m.name(x.Name, hit)
	}
	for _, x := range f.SUID {
		c.record(baseline.KindSUID, func() string { return fmt.Sprintf("%s (%s, mode %s)", x.Path, x.Owner, x.Mode) })
		m.path(x.Path, hit)
		m.base(x.Path, hit)
	}
	if f.Kube != nil {
		for _, x := range f.Kube.Containers {
			c.record(baseline.KindContainer, func() string { return x.Namespace + "/" + x.Pod + " (image " + x.Image + ")" })
			m.text(x.Image, hit)
			m.name(x.Name, hit)
			m.name(x.Pod, hit)
		}
	}
	for _, a := range f.ProcMem {
		if a.Kind == "code" {
			continue // only a size, nothing to search for
		}
		c.record(KindProcMem, func() string {
			prog := "process " + strconv.Itoa(a.PID)
			if p := pids[a.PID]; p != nil && p.Exe != "" {
				prog = p.Exe
			}
			return prog + ": " + a.Kind + " " + a.Value
		})
		if a.Kind == "traced" {
			m.name(a.Value, hit)
		} else {
			m.base(a.Value, hit)
		}
		m.text(a.Value, hit)
		m.path(a.Value, hit)
	}
	for _, h := range f.HiddenProcs {
		c.record(KindHidden, func() string {
			if h.Kind == "mount" {
				return fmt.Sprintf("process %d: %s mounted over %s", h.PID, h.Source, h.MountPoint)
			}
			return fmt.Sprintf("process %d: %s is missing from the process list", h.PID, h.Name)
		})
		m.name(h.Name, hit)
		m.path(h.Source, hit)
		m.path(h.Root, hit)
		m.path(h.MountPoint, hit)
	}
	if f.Logins != nil {
		for _, l := range f.Logins.Logins {
			c.record(KindLogin, func() string { return l.User + " from " + l.Address + " (" + l.Method + ")" })
			m.address(l.Address, hit)
			m.name(l.User, hit)
			m.key(l.Key, hit)
		}
	}
	for _, p := range f.Stray {
		c.record(KindStray, func() string { return p.Path + " (belongs to no package)" })
		for _, v := range []string{p.Path, p.Real} {
			m.path(v, hit)
			m.base(v, hit)
		}
		m.hash(p.SHA256, hit)
	}
	for _, p := range f.Changed {
		c.record(KindChanged, func() string { return p.Path + " (not the file its package installed)" })
		for _, v := range []string{p.Path, p.Real, p.MovedTo} {
			m.path(v, hit)
			m.base(v, hit)
		}
		m.name(p.Package, hit)
		m.hash(p.SHA256, hit)
	}
	return c.out
}

func unit(m *matcher, name, path, link, exec string, hit func(int)) {
	m.name(name, hit)
	for _, end := range []string{".service", ".timer", ".socket", ".path"} {
		if short, ok := strings.CutSuffix(name, end); ok {
			m.name(short, hit)
		}
	}
	m.path(path, hit)
	m.path(link, hit)
	m.text(exec, hit)
}

// matchItem finds the indicators in a baseline item, which outlives the
// scan details that retention removes.
func matchItem(m *matcher, c *collector, it store.Item) {
	var d map[string]string
	if json.Unmarshal(it.Data, &d) != nil {
		return
	}
	windows := d["os"] == "windows"
	hit := c.hit
	kind := it.Kind
	if kind == baseline.KindProcessExe {
		kind = KindProcess
	}
	c.record(kind, fixed(it.Label))
	if windows {
		matchWindowsItem(m, c, it, d)
		return
	}
	switch it.Kind {
	case baseline.KindListener:
		m.address(d["addr"], hit)
		m.name(d["process"], hit)
		m.path(d["exe"], hit)
		m.base(d["exe"], hit)
	case baseline.KindProcessExe:
		m.path(d["exe"], hit)
		m.base(d["exe"], hit)
	case baseline.KindUser:
		m.name(d["name"], hit)
		m.path(d["shell"], hit)
		m.path(d["home"], hit)
	case baseline.KindCron:
		m.name(d["user"], hit)
		m.path(d["source"], hit)
		m.text(d["command"], hit)
	case baseline.KindUnit:
		unit(m, d["name"], d["path"], d["link"], d["exec_start"], hit)
		m.text(d["commands"], hit)
	case baseline.KindSSHKey:
		m.key(d["fingerprint"], hit)
		m.name(d["user"], hit)
		m.path(d["file"], hit)
		m.text(d["comment"], hit)
	case baseline.KindFile:
		m.path(d["path"], hit)
		m.base(d["path"], hit)
		m.hash(d["sha256"], hit)
		for _, l := range strings.Split(d["content"], "\n") {
			c.where = func() string { return d["path"] + ": " + l }
			m.text(l, hit)
		}
	case baseline.KindModule:
		m.name(d["name"], hit)
	case baseline.KindContainer:
		m.text(d["image"], hit)
		m.name(d["name"], hit)
	case baseline.KindSUID:
		m.path(d["path"], hit)
		m.base(d["path"], hit)
	}
}
