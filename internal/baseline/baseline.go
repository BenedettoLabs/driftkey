// Package baseline turns collected facts into stable baseline items, one per
// thing an attacker could add, and compares them with a host's known-good
// set.
//
// Everything here is a pure function of its inputs. Facts come from the
// target and are untrusted: keys and labels are built from them but never
// executed, and long values are hashed so a hostile host cannot make keys
// huge.
package baseline

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/checks"
	"github.com/BenedettoLabs/driftkey/internal/collect"
)

// Item kinds.
const (
	KindListener   = "listener"
	KindUser       = "user"
	KindCron       = "cron"
	KindUnit       = "unit"
	KindSSHKey     = "sshkey"
	KindProcessExe = "process_exe"
	KindFile       = "file"
	KindModule     = "module"
	KindSUID       = "suid"
	KindFinding    = "finding"
	KindContainer  = "container" // one with power over its host
)

// Kinds lists every kind, in the order triage walks them.
var Kinds = []string{KindListener, KindUser, KindCron, KindUnit, KindSSHKey, KindFile, KindSUID, KindModule, KindContainer, KindProcessExe, KindFinding}

// ValidKind reports whether k is a known kind.
func ValidKind(k string) bool {
	for _, x := range Kinds {
		if x == k {
			return true
		}
	}
	return false
}

// Item is one baseline item.
type Item struct {
	Kind  string            `json:"kind"`
	Key   string            `json:"key"`
	Label string            `json:"label"` // short, human readable
	Data  map[string]string `json:"data"`
}

// ID identifies an item inside a host's baseline.
func (i Item) ID() string { return i.Kind + "\x00" + i.Key }

const (
	maxKeyPart = 120 // longer values are hashed in keys
	maxLabel   = 200
)

func short(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

// part keeps a short value as is and replaces a long one with a hash.
func part(s string) string {
	if len(s) <= maxKeyPart {
		return s
	}
	return s[:40] + "~" + short(s)
}

func label(s string) string {
	r := []rune(s)
	if len(r) > maxLabel {
		return string(r[:maxLabel]) + "..."
	}
	return s
}

// Derive builds the baseline items for a scan: one per listening socket,
// account, cron entry, unit, authorized key, running program and finding.
// The result is sorted and has no duplicate keys.
func Derive(f collect.Facts, findings []checks.Finding) []Item {
	byID := map[string]Item{}
	add := func(it Item) {
		it.Label = label(oddLabel(it))
		if it.Key == "" {
			return
		}
		had, dup := byID[it.ID()]
		switch {
		case !dup:
			byID[it.ID()] = it
		case it.Kind == KindContainer:
			had = joinPower(had, it)
			had.Label = label(oddLabel(had))
			byID[it.ID()] = had
		}
	}

	pids := make(map[int]collect.Process, len(f.Processes))
	for _, p := range f.Processes {
		pids[p.PID] = p
	}

	for _, s := range f.Sockets {
		if s.State != "LISTEN" && s.State != "UNCONN" {
			continue
		}
		names := map[string]string{} // process name -> exe
		workload := map[string]string{}
		for _, sp := range s.Procs {
			if _, ok := names[sp.Name]; !ok || names[sp.Name] == "" {
				names[sp.Name] = pids[sp.PID].Exe
				workload[sp.Name] = listenerPlace(pids[sp.PID])
			}
		}
		if len(names) == 0 {
			names[""] = ""
		}
		for name, exe := range names {
			port := strconv.Itoa(s.LocalPort)
			l := fmt.Sprintf("%s:%s", s.LocalAddr, port)
			if name != "" {
				l += " (" + name + ")"
			}
			it := Item{
				Kind:  KindListener,
				Key:   fmt.Sprintf("%s:%s:%s:%s", s.Proto, part(s.LocalAddr), port, part(name)),
				Label: s.Proto + " " + l,
				Data:  map[string]string{"proto": s.Proto, "addr": s.LocalAddr, "port": port, "process": name, "exe": exe},
			}
			if w := workload[name]; w != "" {
				it.Data["workload"] = w
				it.Label += " in " + w
			}
			add(it)
		}
	}

	for _, u := range f.Users {
		add(Item{
			Kind:  KindUser,
			Key:   fmt.Sprintf("%s:%d:%s", part(u.Name), u.UID, part(u.Shell)),
			Label: fmt.Sprintf("%s (uid %d, shell %s)", u.Name, u.UID, u.Shell),
			Data:  map[string]string{"name": u.Name, "uid": strconv.Itoa(u.UID), "shell": u.Shell, "home": u.Home},
		})
	}

	for _, c := range f.Cron {
		if c.StockEnvironment() {
			continue // SHELL=/bin/sh and the like: nothing to decide
		}
		add(Item{
			Kind:  KindCron,
			Key:   fmt.Sprintf("%s:%s:%s:%s", part(c.Source), part(c.User), part(c.Schedule), part(c.Command)),
			Label: fmt.Sprintf("%s %s (%s, in %s)", c.Schedule, c.Command, c.User, c.Source),
			Data:  map[string]string{"source": c.Source, "user": c.User, "schedule": c.Schedule, "command": c.Command},
		})
	}

	for _, u := range f.Units {
		add(Item{
			// The program is data, not key, so a unit whose ExecStart was
			// edited shows up as changed rather than as an unrelated new unit.
			Kind:  KindUnit,
			Key:   part(u.Name) + ":" + part(u.Path),
			Label: UnitLabel(u),
			Data:  unitData(u),
		})
	}

	for _, it := range keyItems(f.Keys) {
		add(it)
	}

	for _, wf := range f.Files {
		it := Item{
			// The content is data, so an edited file shows up as changed.
			Kind:  KindFile,
			Key:   part(wf.Path),
			Label: wf.Path,
			Data: map[string]string{"path": wf.Path, "sha256": wf.SHA256, "size": strconv.FormatInt(wf.Size, 10),
				"owner": wf.Owner, "mode": wf.Mode, "content": fileContent(wf.Lines)},
		}
		autorunData(wf, it.Data)
		add(it)
	}

	for _, m := range f.Modules {
		l := m.Name
		if m.Taint != "" {
			l += " (" + m.Taint + ")"
		}
		add(Item{Kind: KindModule, Key: part(m.Name), Label: l, Data: map[string]string{"name": m.Name, "taint": m.Taint}})
	}

	for _, s := range f.SUID {
		add(Item{Kind: KindSUID, Key: part(s.Path), Label: fmt.Sprintf("%s (%s, mode %s)", s.Path, s.Owner, s.Mode),
			Data: map[string]string{"path": s.Path, "owner": s.Owner, "mode": s.Mode}})
	}

	// Programs whose file was deleted are findings, never baseline.
	named := podPrograms(f.Processes)
	for _, p := range f.Processes {
		if p.Exe == "" || strings.HasSuffix(p.Exe, " (deleted)") {
			continue
		}
		if inPod(p) {
			// A pod that ended between two steps has no name any more.
			if p.In.Workload != "" || !named[p.Exe] {
				add(containerProgram(p))
			}
			continue
		}
		add(Item{
			Kind:  KindProcessExe,
			Key:   part(p.Exe),
			Label: p.Exe,
			Data:  map[string]string{"exe": p.Exe},
		})
	}

	if f.Windows != nil {
		deriveWindows(f.Windows, add)
	}

	if f.Kube != nil {
		for _, c := range f.Kube.Containers {
			if it, ok := containerItem(c); ok {
				add(it)
			}
		}
	}

	for _, fd := range findings {
		if fd.Key == "" {
			continue
		}
		add(Item{
			Kind:  KindFinding,
			Key:   part(fd.Key),
			Label: fd.Title,
			Data:  map[string]string{"check_id": fd.CheckID, "severity": string(fd.Severity)},
		})
	}

	out := make([]Item, 0, len(byID))
	for _, it := range byID {
		out = append(out, it)
	}
	fromSkel(out)
	sort.Slice(out, func(i, j int) bool {
		if a, b := kindOrder(out[i].Kind), kindOrder(out[j].Kind); a != b {
			return a < b
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// fileContent joins a watched file's lines for display, capped.
func fileContent(lines []string) string {
	s := strings.Join(lines, "\n")
	if r := []rune(s); len(r) > 2000 {
		s = string(r[:2000]) + "\n..."
	}
	return s
}

func kindOrder(k string) int {
	for i, x := range Kinds {
		if x == k {
			return i
		}
	}
	return len(Kinds)
}

// FindingItemKey is the baseline key of a finding's item.
func FindingItemKey(fd checks.Finding) string { return part(fd.Key) }

// Change is an item whose key is known but whose data differs.
type Change struct {
	Old Item `json:"old"`
	New Item `json:"new"`
}

// Delta is the difference between a baseline and the current items.
type Delta struct {
	Added   []Item   `json:"added"`
	Removed []Item   `json:"removed"`
	Changed []Change `json:"changed"`
}

// Diff compares a baseline (by Item.ID) with the current items. Added items
// are not in the baseline, Removed are in the baseline but gone, Changed
// share a key but differ in data. Results are sorted by ID.
func Diff(base map[string]Item, current []Item) Delta {
	d := Delta{Added: []Item{}, Removed: []Item{}, Changed: []Change{}}
	seen := make(map[string]bool, len(current))
	for _, c := range current {
		id := c.ID()
		seen[id] = true
		b, ok := base[id]
		switch {
		case !ok:
			d.Added = append(d.Added, c)
		case !sameData(b.Data, c.Data):
			d.Changed = append(d.Changed, Change{Old: b, New: c})
		}
	}
	for id, b := range base {
		if !seen[id] {
			d.Removed = append(d.Removed, b)
		}
	}
	sort.Slice(d.Added, func(i, j int) bool { return d.Added[i].ID() < d.Added[j].ID() })
	sort.Slice(d.Removed, func(i, j int) bool { return d.Removed[i].ID() < d.Removed[j].ID() })
	sort.Slice(d.Changed, func(i, j int) bool { return d.Changed[i].New.ID() < d.Changed[j].New.ID() })
	return d
}

func sameData(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

// UnitLabel is the one-line description of a systemd file's baseline item.
func UnitLabel(u collect.Unit) string {
	return label(unitLabel(unitData(u)) + " (" + u.Path + ")")
}

func unitData(u collect.Unit) map[string]string {
	d := map[string]string{"name": u.Name, "path": u.Path, "exec_start": u.ExecStart, "exec_hash": short(u.ExecStart)}
	if u.Commands != nil {
		c := strings.Join(u.Commands, "; ")
		d["commands"], d["commands_hash"] = c, short(c)
	}
	if u.Link != "" {
		d["link"] = u.Link
	}
	if u.Alias {
		d["alias"] = "yes"
	}
	return d
}
