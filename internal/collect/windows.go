package collect

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// Windows is what a scan of a Windows host found. Facts keeps it apart from
// the Linux lists, so no Linux check ever looks at a Windows host.
type Windows struct {
	Name    string    `json:"name"`
	Edition string    `json:"edition"` // e.g. "Microsoft Windows Server 2022 Datacenter"
	Version string    `json:"version"`
	Server  bool      `json:"server"`
	Domain  string    `json:"domain,omitempty"` // empty when in none
	Booted  time.Time `json:"booted"`

	Processes []WinProcess  `json:"processes"`
	Programs  []WinProgram  `json:"programs"`
	Sockets   []WinSocket   `json:"sockets"`
	Users     []WinUser     `json:"users"`
	Admins    []WinMember   `json:"admins"`
	Keys      []AuthKey     `json:"keys"` // User is a SID, or "administrators"
	Services  []WinService  `json:"services"`
	Drivers   []WinDriver   `json:"drivers"`
	Tasks     []WinTask     `json:"tasks"`
	Autoruns  []WinAutorun  `json:"autoruns"`
	WMI       []WinConsumer `json:"wmi"`
	Startup   []WinFile     `json:"startup"`
	// Hives are the accounts whose own settings were loaded, by SID. Those of
	// someone who is not logged on cannot be read.
	Hives []string `json:"hives"`

	Logons  []WinLogon   `json:"logons"`
	Cleared []WinCleared `json:"cleared"`
	// Protection is nil when it could not be read.
	Protection *WinProtection `json:"protection,omitempty"`
}

// WinProcess is one running process.
type WinProcess struct {
	PID     int       `json:"pid"`
	PPID    int       `json:"ppid"` // 0 when the parent has ended, even if its number is in use again
	Session int       `json:"session"`
	Started time.Time `json:"started"`
	User    string    `json:"user"`
	Path    string    `json:"path"` // empty for parts of Windows itself, and without rights
	Name    string    `json:"name"`
	Cmdline string    `json:"cmdline"`
}

// WinProgram is the file of a running process or a service, or the library of
// a service.
type WinProgram struct {
	Path     string    `json:"path"`
	Size     int64     `json:"size"`
	Modified time.Time `json:"modified"`
	WinSignature
	SHA256 string `json:"sha256,omitempty"`
	Unread bool   `json:"unread,omitempty"` // not on a local disk, gone, or kept in the cloud
}

// WinSignature is what Windows says about a file's signature.
type WinSignature struct {
	Status string `json:"signature,omitempty"` // "Valid", "NotSigned", "HashMismatch"...; empty when not asked
	Signer string `json:"signer,omitempty"`
	OS     bool   `json:"os,omitempty"` // a part of Windows
}

// WinSocket is a TCP connection or listener, or a UDP socket.
type WinSocket struct {
	Proto      string `json:"proto"`
	Listening  bool   `json:"listening,omitempty"`
	Connected  bool   `json:"connected,omitempty"`
	LocalAddr  string `json:"local_addr"`
	LocalPort  int    `json:"local_port"`
	RemoteAddr string `json:"remote_addr,omitempty"`
	RemotePort int    `json:"remote_port,omitempty"`
	PID        int    `json:"pid"`
}

// WinUser is a local account.
type WinUser struct {
	Name      string    `json:"name"`
	SID       string    `json:"sid"`
	Disabled  bool      `json:"disabled,omitempty"`
	Comment   string    `json:"comment,omitempty"`
	LastLogon time.Time `json:"last_logon"`
	Password  time.Time `json:"password_set"`
}

// WinMember is a member of the local Administrators group. SID is empty when
// Windows could name the member only.
type WinMember struct {
	Name string `json:"name"`
	SID  string `json:"sid,omitempty"`
	Kind string `json:"kind,omitempty"` // "User" or "Group"
}

// WinService is a service.
type WinService struct {
	Name    string `json:"name"`
	Title   string `json:"title"`
	Running bool   `json:"running,omitempty"`
	Start   string `json:"start"` // "Auto", "Manual", "Disabled"
	Account string `json:"account"`
	PID     int    `json:"pid,omitempty"`
	Command string `json:"command"`
	Library string `json:"library,omitempty"` // for one that runs inside svchost
}

// WinDriver is a driver. The signature is read only for those running.
type WinDriver struct {
	Name    string `json:"name"`
	Running bool   `json:"running,omitempty"`
	Start   string `json:"start"`
	Path    string `json:"path"`
	WinSignature
}

// WinTask is a scheduled task.
type WinTask struct {
	Path     string      `json:"path"` // with its folder
	Disabled bool        `json:"disabled,omitempty"`
	Author   string      `json:"author,omitempty"`
	Account  string      `json:"account"` // a user or a group
	Highest  bool        `json:"highest,omitempty"`
	Hidden   bool        `json:"hidden,omitempty"`
	Actions  []WinAction `json:"actions"`
	Triggers []string    `json:"triggers,omitempty"` // e.g. "Logon", "Daily"
}

// WinAction is what a task does: start a program, or call a COM class.
type WinAction struct {
	Program string `json:"program,omitempty"`
	Args    string `json:"args,omitempty"`
	Folder  string `json:"folder,omitempty"`
	Class   string `json:"class,omitempty"`
}

// WinAutorun is a value in the registry that starts something.
type WinAutorun struct {
	Kind  string `json:"kind"` // "run", "winlogon", "appinit" or "ifeo"
	Key   string `json:"key"`
	Name  string `json:"name"`
	Value string `json:"value"`
}

// WinConsumer is what WMI does when an event happens.
type WinConsumer struct {
	Space  string   `json:"space"`
	Class  string   `json:"class"`
	Name   string   `json:"name"`
	Runs   string   `json:"runs,omitempty"`   // a command, a program or a script
	Events []string `json:"events,omitempty"` // the queries of the filters bound to it
}

// WinFile is a file in a startup folder.
type WinFile struct {
	Path     string    `json:"path"`
	Size     int64     `json:"size"`
	Modified time.Time `json:"modified"`
	SHA256   string    `json:"sha256,omitempty"`
}

// WinLogon is one logon, or a try that failed.
type WinLogon struct {
	Time    time.Time `json:"time"`
	Failed  bool      `json:"failed,omitempty"`
	Type    int       `json:"type"` // 2 console, 3 network, 8 network with a password, 10 remote desktop
	User    string    `json:"user"`
	Domain  string    `json:"domain,omitempty"`
	Address string    `json:"address,omitempty"`
	Program string    `json:"program,omitempty"`
	// Method is what the SSH server's log says was used, such as "password".
	Method string `json:"method,omitempty"`
}

// WinCleared says that somebody emptied an event log.
type WinCleared struct {
	Log  string    `json:"log"`
	Time time.Time `json:"time"`
	User string    `json:"user"`
}

// WinProtection is the state of Microsoft Defender and of remote desktop.
type WinProtection struct {
	Defender   bool     `json:"defender"` // there is a Defender to ask
	Mode       string   `json:"mode,omitempty"`
	RealTime   bool     `json:"real_time"`
	Exclusions []string `json:"exclusions,omitempty"`
	Other      []string `json:"other,omitempty"` // other antivirus programs
	RemoteDesk bool     `json:"remote_desktop"`
}

var errWinCut = errors.New("stopped at its time limit, so the list may be incomplete")

// winRow reads the fields of a row. A field that is not there is empty.
type winRow []string

func (r winRow) s(i int) string {
	if i >= len(r) {
		return ""
	}
	return clean(r[i])
}
func (r winRow) n(i int) int            { n, _ := strconv.Atoi(r.s(i)); return n }
func (r winRow) size(i int) int64       { n, _ := strconv.ParseInt(r.s(i), 10, 64); return n }
func (r winRow) is(i int) bool          { return r.s(i) == "True" }
func (r winRow) time(i int) time.Time   { return fileTime(r.s(i)) }
func (r winRow) sig(i int) WinSignature { return WinSignature{r.s(i), r.s(i + 1), r.is(i + 2)} }

// fileTime reads a FILETIME: 100 ns since 1601, UTC.
func fileTime(s string) time.Time {
	const unix = 116444736000000000
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= unix || n > unix+1<<58 {
		return time.Time{}
	}
	n -= unix
	return time.Unix(n/1e7, n%1e7*100).UTC()
}

// WindowsFacts reads the results of a Windows scan. An error names each script
// whose list may be incomplete, so nothing is taken as gone because of it.
func WindowsFacts(steps map[string]transport.WinStep) (*Windows, []error) {
	w := &Windows{}
	var errs []error
	for _, c := range transport.WindowsCollectors() {
		id := c.ID()
		s, ok := steps[id]
		if !ok {
			s.Err = errors.New("no result")
		}
		if s.Err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", id, s.Err))
		}
		if s.Cut {
			errs = append(errs, fmt.Errorf("%s: %w", id, errWinCut))
		}
		for i, p := range s.Problems {
			if i == 5 {
				errs = append(errs, fmt.Errorf("%s: and %d more", id, len(s.Problems)-i))
				break
			}
			if id == "win-protection" && defenderGone.MatchString(p) {
				p = "Microsoft Defender's service did not answer, so its settings or state could not be read"
			}
			errs = append(errs, fmt.Errorf("%s: %s", id, clean(p)))
		}
		if read := winReaders[id]; read != nil {
			rows := make([]winRow, len(s.Rows))
			for i, r := range s.Rows {
				rows[i] = r
			}
			read(w, rows)
		}
	}
	return w, errs
}

// defenderGone matches the codes that the script behind win-protection waits for.
var defenderGone = regexp.MustCompile(`(?i)0x80010(6b[5aef]|71a)`)

var winReaders = map[string]func(*Windows, []winRow){
	"win-host": func(w *Windows, rows []winRow) {
		for _, r := range rows {
			switch r[0] {
			case "host":
				w.Name, w.Edition, w.Version = r.s(1), r.s(2), r.s(3)
				w.Server = r.n(5) > 1
				w.Booted = r.time(7)
			case "domain":
				if r.is(1) {
					w.Domain = r.s(2)
				}
			}
		}
	},
	"win-processes": readWinProcesses,
	"win-programs": func(w *Windows, rows []winRow) {
		for _, r := range rows {
			switch r[0] {
			case "program":
				w.Programs = append(w.Programs, WinProgram{Path: r.s(1), Size: r.size(2), Modified: r.time(3), WinSignature: r.sig(4), SHA256: strings.ToLower(r.s(7))})
			case "unread":
				w.Programs = append(w.Programs, WinProgram{Path: r.s(1), Unread: true})
			}
		}
	},
	"win-sockets": func(w *Windows, rows []winRow) {
		for _, r := range rows {
			switch r[0] {
			case "tcp":
				// 100 is a port that is reserved but not in use.
				if st := r.n(1); st != 100 {
					w.Sockets = append(w.Sockets, WinSocket{Proto: "tcp", Listening: st == 2, Connected: st == 5,
						LocalAddr: r.s(2), LocalPort: r.n(3), RemoteAddr: r.s(4), RemotePort: r.n(5), PID: r.n(6)})
				}
			case "udp":
				w.Sockets = append(w.Sockets, WinSocket{Proto: "udp", LocalAddr: r.s(1), LocalPort: r.n(2), PID: r.n(3)})
			}
		}
	},
	"win-users":   readWinUsers,
	"win-sshkeys": readWinKeys,
	"win-services": func(w *Windows, rows []winRow) {
		for _, r := range rows {
			if r[0] == "service" {
				w.Services = append(w.Services, WinService{Name: r.s(1), Title: r.s(2), Running: r.s(3) == "Running", Start: r.s(4),
					Account: r.s(5), PID: r.n(7), Command: r.s(8), Library: r.s(9)})
			}
		}
	},
	"win-drivers": func(w *Windows, rows []winRow) {
		for _, r := range rows {
			if r[0] == "driver" {
				w.Drivers = append(w.Drivers, WinDriver{Name: r.s(1), Running: r.s(2) == "Running", Start: r.s(3), Path: r.s(4), WinSignature: r.sig(5)})
			}
		}
	},
	"win-tasks": readWinTasks,
	"win-autoruns": func(w *Windows, rows []winRow) {
		for _, r := range rows {
			switch r[0] {
			case "hive":
				w.Hives = append(w.Hives, r.s(1))
			case "run", "winlogon", "appinit", "ifeo":
				if v := r.s(3); v != "" {
					w.Autoruns = append(w.Autoruns, WinAutorun{Kind: r[0], Key: strings.TrimPrefix(r.s(1), "Registry::"), Name: r.s(2), Value: v})
				}
			}
		}
	},
	"win-wmi": readWinWMI,
	"win-startup": func(w *Windows, rows []winRow) {
		for _, r := range rows {
			if r[0] == "startup" {
				w.Startup = append(w.Startup, WinFile{Path: r.s(1), Size: r.size(2), Modified: r.time(3), SHA256: strings.ToLower(r.s(4))})
			}
		}
	},
	"win-logons": func(w *Windows, rows []winRow) {
		for _, r := range rows {
			if r[0] != "logon" && r[0] != "failed" {
				continue
			}
			l := WinLogon{Time: r.time(1), Failed: r[0] == "failed", Type: r.n(2), User: r.s(4), Domain: r.s(5), Address: r.s(6), Program: r.s(8)}
			if l.Address == "-" {
				l.Address = ""
			}
			w.Logons = append(w.Logons, l)
		}
	},
	"win-sshlog": readWinSSHLog,
	"win-cleared": func(w *Windows, rows []winRow) {
		for _, r := range rows {
			if r[0] != "cleared" {
				continue
			}
			c := WinCleared{Log: r.s(1), Time: r.time(3), User: r.s(7)}
			if r.n(2) == 104 { // written to the System log, about any log
				c.Log, c.User = r.s(8), r.s(6)
			}
			w.Cleared = append(w.Cleared, c)
		}
	},
	"win-protection": func(w *Windows, rows []winRow) {
		if len(rows) == 0 {
			return
		}
		p := &WinProtection{}
		for _, r := range rows {
			switch r[0] {
			case "defender":
				p.Defender, p.Mode, p.RealTime = true, r.s(1), r.is(4)
			case "exclusion":
				p.Exclusions = append(p.Exclusions, strings.TrimPrefix(r.s(1), "Exclusion")+": "+r.s(2))
			case "antivirus":
				if v := r.s(1); v != "Windows Defender" && v != "Microsoft Defender Antivirus" {
					p.Other = append(p.Other, v)
				}
			case "rdp":
				p.RemoteDesk = r.s(1) == "0"
			}
		}
		w.Protection = p
	},
}

// readWinProcesses also leaves out the scan itself: the PowerShell that made
// the list, what started it up to the SSH server, and their children.
func readWinProcesses(w *Windows, rows []winRow) {
	self := 0
	all := map[int]WinProcess{}
	var order []int
	for _, r := range rows {
		switch r[0] {
		case "self":
			self = r.n(1)
		case "proc":
			p := WinProcess{PID: r.n(1), PPID: r.n(2), Session: r.n(3), Started: r.time(4), User: r.s(5), Path: r.s(6), Name: r.s(7), Cmdline: r.s(8)}
			if _, twice := all[p.PID]; !twice {
				order = append(order, p.PID)
			}
			all[p.PID] = p
		}
	}
	// Windows gives numbers out again, so a parent that is younger than its
	// child is another process.
	for id, p := range all {
		if up, ok := all[p.PPID]; !ok || up.Started.After(p.Started) {
			p.PPID = 0
			all[id] = p
		}
	}
	own := map[int]bool{}
	for id := self; id != 0 && !own[id]; {
		p, ok := all[id]
		if !ok || id != self && !strings.EqualFold(p.Name, "cmd.exe") && !strings.EqualFold(p.Name, "powershell.exe") {
			break
		}
		// A shell above the scan is its own only when the SSH server started it.
		if up := all[p.PPID]; id != self && !strings.HasPrefix(strings.ToLower(up.Name), "sshd") {
			break
		}
		own[id] = true
		id = p.PPID
	}
	for _, id := range order {
		if p := all[id]; id != 0 && !own[id] && !(p.PPID != 0 && own[p.PPID]) {
			w.Processes = append(w.Processes, p)
		}
	}
}

func readWinUsers(w *Windows, rows []winRow) {
	at := map[string]int{}
	for _, r := range rows {
		if r[0] == "user" {
			at[r.s(2)] = len(w.Users)
			w.Users = append(w.Users, WinUser{Name: r.s(1), SID: r.s(2), Disabled: r.is(3), Comment: r.s(6)})
		}
	}
	for _, r := range rows {
		switch r[0] {
		case "local":
			if i, ok := at[r.s(1)]; ok {
				w.Users[i].LastLogon, w.Users[i].Password = r.time(3), r.time(4)
			}
		case "admin":
			w.Admins = append(w.Admins, WinMember{Name: r.s(1), SID: r.s(2), Kind: r.s(3)})
		}
	}
	if len(w.Admins) > 0 {
		return
	}
	// What net prints depends on the language, but the names come after a line
	// of dashes, and one sentence follows them.
	var names []string
	listing := false
	for _, r := range rows {
		if r[0] != "net" {
			continue
		}
		if v := strings.TrimSpace(r.s(1)); strings.HasPrefix(v, "-----") {
			listing = true
		} else if listing && v != "" {
			names = append(names, v)
		}
	}
	for i := 0; i < len(names)-1; i++ {
		w.Admins = append(w.Admins, WinMember{Name: names[i]})
	}
}

func readWinKeys(w *Windows, rows []winRow) {
	owner := map[string]string{}
	odd := map[string]*oddLines{}
	var files []string
	for _, r := range rows {
		switch r[0] {
		case "file":
			f := r.s(3)
			owner[f] = r.s(2)
			if r.s(1) == "admins" {
				owner[f] = "administrators"
			}
			if odd[f] == nil {
				odd[f] = &oddLines{}
				files = append(files, f)
			}
		case "line":
			f := r.s(2)
			if r.s(1) == "config" || odd[f] == nil || len(r) < 4 {
				continue
			}
			line := strings.Trim(r[3], " \t\r")
			if line == "" || line[0] == '#' {
				continue
			}
			pub, comment, opts, _, err := ssh.ParseAuthorizedKey([]byte(line))
			var k AuthKey
			if err == nil {
				k = AuthKey{Type: pub.Type(), Fingerprint: ssh.FingerprintSHA256(pub), Comment: clean(comment), Line: clean(line)}
				if l := []rune(k.Line); len(l) > maxLineKept {
					k.Line = string(l[:maxLineKept])
				}
				for _, o := range opts {
					k.Options = append(k.Options, clean(o))
				}
			} else if odd[f].keep(line) {
				k = unreadableKey(line)
			} else {
				continue
			}
			k.User, k.File = owner[f], f
			w.Keys = append(w.Keys, k)
		}
	}
	for _, f := range files {
		if text, hash, ok := odd[f].restOf(); ok {
			w.Keys = append(w.Keys, AuthKey{User: owner[f], File: f, Type: KeyUnreadable, Fingerprint: "line:" + hash,
				Comment: text + ". The SSH server may accept some of them."})
		}
	}
}

func readWinTasks(w *Windows, rows []winRow) {
	at := map[string]int{}
	for _, r := range rows {
		path := r.s(1)
		i, known := at[path]
		switch r[0] {
		case "task":
			account := r.s(4)
			if account == "" {
				account = r.s(5)
			}
			at[path] = len(w.Tasks)
			w.Tasks = append(w.Tasks, WinTask{Path: path, Disabled: r.n(2) == 1, Author: r.s(3), Account: account, Highest: r.n(7) == 1, Hidden: r.is(8)})
		case "action":
			if known {
				w.Tasks[i].Actions = append(w.Tasks[i].Actions, WinAction{Program: r.s(3), Args: r.s(4), Folder: r.s(5), Class: r.s(6)})
			}
		case "trigger":
			if known && r.is(3) {
				w.Tasks[i].Triggers = append(w.Tasks[i].Triggers, strings.TrimSuffix(strings.TrimPrefix(r.s(2), "MSFT_Task"), "Trigger"))
			}
		}
	}
}

func readWinWMI(w *Windows, rows []winRow) {
	queries := map[string]string{}
	at := map[string]int{}
	for _, r := range rows {
		switch r[0] {
		case "filter":
			queries[r.s(1)+"\x00"+r.s(2)] = r.s(5)
		case "consumer":
			c := WinConsumer{Space: r.s(1), Class: r.s(2), Name: r.s(3)}
			// A command line, a program, a script file, or the script itself.
			for _, i := range []int{4, 5, 7, 8} {
				if v := r.s(i); v != "" && c.Runs == "" {
					c.Runs = v
				}
			}
			at[c.Space+"\x00"+c.Class+"\x00"+c.Name] = len(w.WMI)
			w.WMI = append(w.WMI, c)
		}
	}
	for _, r := range rows {
		if r[0] != "binding" {
			continue
		}
		if i, ok := at[r.s(1)+"\x00"+r.s(3)+"\x00"+r.s(4)]; ok {
			q := queries[r.s(1)+"\x00"+r.s(2)]
			if q == "" {
				q = r.s(2)
			}
			w.WMI[i].Events = append(w.WMI[i].Events, q)
		}
	}
}

// readWinSSHLog adds logins over SSH, since the Security log has no address for
// them. A person who tries to log in chooses the account name, so the address
// is what follows the last " from ".
func readWinSSHLog(w *Windows, rows []winRow) {
	for _, r := range rows {
		msg := r.s(6)
		what, rest, ok := strings.Cut(msg, " for ")
		at := strings.LastIndex(rest, " from ")
		result, method, ok2 := strings.Cut(what, " ")
		if r[0] != "ssh" || !ok || !ok2 || at < 0 || result != "Accepted" && result != "Failed" {
			continue
		}
		f := strings.Fields(rest[at+6:])
		if len(f) < 3 || f[1] != "port" {
			continue
		}
		w.Logons = append(w.Logons, WinLogon{Time: r.time(1), Failed: result == "Failed", User: strings.TrimPrefix(rest[:at], "invalid user "),
			Address: f[0], Program: "sshd", Method: method})
	}
}

// windowsHost is a transport that can scan a Windows host.
type windowsHost interface {
	Windows(ctx context.Context) (map[string]transport.WinStep, error)
}

func allWindows(ctx context.Context, t windowsHost, info transport.OSInfo) (Facts, []error) {
	f := Facts{CollectedAt: time.Now().UTC(), Host: Host{Hostname: info.Hostname, Kernel: info.Kernel, Root: info.Root}}
	steps, err := t.Windows(ctx)
	w, errs := WindowsFacts(steps)
	f.Windows = w
	f.Host.Release = w.Version
	if err != nil {
		errs = append(errs, fmt.Errorf("win-host: %w", err))
	}
	return f, errs
}
