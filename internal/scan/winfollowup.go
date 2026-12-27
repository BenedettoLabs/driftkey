package scan

import (
	"context"
	"regexp"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/incident"
	"github.com/BenedettoLabs/driftkey/internal/store"
	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// windowsHosts tells which hosts of a case were found to run Windows.
func windowsHosts(ctx context.Context, st *store.Store, hosts []string) map[string]bool {
	out := map[string]bool{}
	for _, h := range hosts {
		if rec, err := st.HostByTarget(ctx, h); err == nil && rec.Kernel == transport.WindowsKernel {
			out[h] = true
		}
	}
	return out
}

// winPathIn finds the files that a Windows command line names.
var winPathIn = regexp.MustCompile(`([A-Za-z]:\\[^"'<>|?*:\t]{1,390}?\.[A-Za-z0-9]{1,5})(?:["'\s,;)]|$)`)

func winParent(p string) string {
	i := strings.LastIndexByte(p, '\\')
	if i < 3 {
		return ""
	}
	return p[:i]
}

func winAddPath(add func(kind, v string), p string) {
	p = strings.TrimPrefix(p, `\\?\`)
	add(transport.ArgPath, p)
	add(transport.ArgDir, winParent(p))
}

// winAllowed adds the values that one event of a Windows host shows.
func winAllowed(add func(kind, v string), e incident.Event) {
	ev := e.Evidence
	for _, k := range []string{"exe", "path", "file", "library", "parent_exe"} {
		winAddPath(add, ev[k])
	}
	for _, k := range []string{"cmdline", "parent_cmdline", "command", "exec_start", "value", "content", "decoded"} {
		for _, m := range winPathIn.FindAllStringSubmatch(ev[k], 10) {
			winAddPath(add, m[1])
		}
	}
	for _, k := range []string{"pid", "parent_pid"} {
		if ev[k] != "0" && ev[k] != "4" { // Windows itself
			add(transport.ArgPID, ev[k])
		}
	}
	add(transport.ArgUser, ev["user"])
	add(transport.ArgUnit, ev["service"])
	add(transport.ArgTask, ev["task"])
	switch kind := e.Kind; {
	case e.ItemKind == "user" || kind == "user":
		add(transport.ArgUser, ev["name"])
	case e.ItemKind == "unit" || kind == "unit":
		add(transport.ArgUnit, ev["name"])
	case e.ItemKind == "cron" || kind == "cron":
		add(transport.ArgTask, ev["source"])
	}
}

// winLearn adds what the result of a check on a Windows host revealed. Values
// stand between bars, which no Windows file name can hold.
func winLearn(add func(kind, v string), r FollowResult) {
	for _, line := range strings.Split(r.Output, "\n") {
		label, rest, ok := strings.Cut(line, ": ")
		if !ok {
			continue
		}
		f := strings.Split(rest, " | ")
		switch r.Check + " " + label {
		case "process_detail parent", "process_detail started by it":
			if f[0] != "4" {
				add(transport.ArgPID, f[0])
			}
			winAddPath(add, f[len(f)-1])
		case "process_detail program", "process_detail library", "unit_status library":
			winAddPath(add, f[0])
		case "process_detail user", "unit_status account":
			add(transport.ArgUser, f[0])
		case "unit_status process":
			add(transport.ArgPID, f[0])
		case "dir_list file":
			add(transport.ArgPath, r.Arg+`\`+f[0])
		case "dir_list folder":
			add(transport.ArgDir, r.Arg+`\`+f[0])
		case "user_info home":
			add(transport.ArgDir, f[0])
		case "process_detail command", "unit_status runs", "task_info runs":
			for _, m := range winPathIn.FindAllStringSubmatch(strings.Join(f, " "), 10) {
				winAddPath(add, m[1])
			}
		}
	}
}

// winRules is ruleProposals for one event of a Windows host.
func winRules(r incident.Row, add func(host, check, arg, why string)) {
	ev, h := r.Evidence, r.Target
	file := func(p string) {
		p = strings.TrimPrefix(p, `\\?\`)
		add(h, "file_info", p, "Shows when the file appeared, who signed it and where it was downloaded from.")
		add(h, "package_owner", p, "Shows whether an installed program owns the file.")
	}
	switch {
	case ev["task"] != "" || r.Kind == "cron":
		task := ev["task"]
		if task == "" {
			task = ev["source"]
		}
		add(h, "task_info", task, "Shows what the task runs, as whom, and when it ran.")
	case ev["service"] != "" || r.Kind == "unit":
		name := ev["service"]
		if name == "" {
			name = ev["name"]
		}
		add(h, "unit_status", name, "Shows whether the service runs, and what it starts.")
		add(h, "unit_log", name, "Shows when the service was added, started or stopped.")
	case ev["pid"] != "":
		add(h, "process_detail", ev["pid"], "Shows what started this process and what it started itself.")
		add(h, "process_connections", ev["pid"], "Shows who the process is talking to.")
		if r.Kind == "W4" || r.Kind == "W14" {
			add(h, "powershell_log", "", "Shows the scripts that Windows itself noted as suspicious.")
			return
		}
		file(ev["exe"])
	case r.Kind == "user":
		add(h, "user_info", ev["name"], "Shows the account and whether it is an administrator.")
		add(h, "user_logins", ev["name"], "Shows whether the account has been used, and from where.")
	case r.Kind == "W12":
		add(h, "user_logins", ev["user"], "Shows the account's logons and wrong passwords, and where they came from.")
	case r.Kind == "sshkey" || r.Kind == "S3":
		add(h, "ssh_log", "", "Shows recent SSH logins and which keys they used.")
	case r.Kind == "W10":
		add(h, "antivirus_log", "", "Shows what Defender found and when its settings changed.")
	}
	for _, k := range []string{"exe", "library", "path", "file"} {
		if ev[k] != "" {
			file(ev[k])
			return
		}
	}
	for _, k := range []string{"command", "value", "content"} {
		if m := winPathIn.FindStringSubmatch(ev[k]); m != nil {
			file(m[1])
			return
		}
	}
}
