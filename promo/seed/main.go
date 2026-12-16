// Command seed fills a Driftkey database with made-up hosts for the demo video.
// The hosts are not real: their scan results are built here and saved the way a
// scan saves them. Usage: seed hosts <store> | seed story <store>
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

type role struct {
	prefix, group, proc, svc string
	port                     int
	count, first             int
}

var roles = []role{
	{"web", "Web servers", "nginx", "nginx", 443, 5, 2},
	{"api", "App servers", "gunicorn", "orders-api", 8080, 4, 1},
	{"db", "Databases", "postgres", "postgresql", 5432, 2, 2},
	{"cache", "Infrastructure", "redis-server", "redis", 6379, 2, 1},
	{"worker", "App servers", "celery", "orders-worker", 0, 3, 1},
	{"bastion", "Infrastructure", "sshd", "", 0, 1, 1},
	{"mon", "Infrastructure", "prometheus", "prometheus", 9090, 1, 1},
}

func facts(name string, r role, n int) collect.Facts {
	pid := 600
	p := func(ppid int, user, comm, exe, cmd string) collect.Process {
		pid += 37
		uid := map[string]int{"root": 0, "www-data": 33, "postgres": 114, "redis": 115, "app": 1001}[user]
		return collect.Process{PID: pid, PPID: ppid, UID: uid, User: user, Comm: comm, Exe: exe, Cwd: "/", FD0: "/dev/null", FD1: "/dev/null", FD2: "/dev/null", Cmdline: cmd}
	}
	f := collect.Facts{
		Host:        collect.Host{Hostname: name, Kernel: "Linux", Release: "6.8.0-45-generic", Root: true},
		CollectedAt: time.Now().UTC(),
		Users: []collect.User{
			{Name: "root", UID: 0, GID: 0, Home: "/root", Shell: "/bin/bash"},
			{Name: "daemon", UID: 1, GID: 1, Home: "/usr/sbin", Shell: "/usr/sbin/nologin"},
			{Name: "www-data", UID: 33, GID: 33, Home: "/var/www", Shell: "/usr/sbin/nologin"},
			{Name: "sshd", UID: 108, GID: 65534, Home: "/run/sshd", Shell: "/usr/sbin/nologin"},
			{Name: "ubuntu", UID: 1000, GID: 1000, Home: "/home/ubuntu", Shell: "/bin/bash"},
			{Name: "app", UID: 1001, GID: 1001, Home: "/opt/app", Shell: "/usr/sbin/nologin"},
		},
		Cron: []collect.CronEntry{
			{Source: "/etc/cron.d/e2scrub_all", User: "root", Schedule: "30 3 * * 0", Command: "test -e /run/systemd/system || SERVICE_MODE=1 /usr/lib/x86_64-linux-gnu/e2fsprogs/e2scrub_all_cron"},
			{Source: "/etc/crontab", User: "root", Schedule: "17 *  * * *", Command: "cd / && run-parts --report /etc/cron.hourly"},
		},
		Keys: []collect.AuthKey{{User: "ubuntu", File: "/home/ubuntu/.ssh/authorized_keys", Type: "ssh-ed25519",
			Fingerprint: "SHA256:Kq3v1c0yS7m2n9fG4tYw8bRz5LpXe6HdJ0aUoVcN1sM", Comment: "ops@bastion",
			Line: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOpsBastionKeyDemoDemoDemoDemoDemoDemo ops@bastion"}},
	}
	f.Processes = []collect.Process{
		p(0, "root", "systemd", "/usr/lib/systemd/systemd", "/sbin/init"),
		p(1, "root", "sshd", "/usr/sbin/sshd", "sshd: /usr/sbin/sshd -D"),
		p(1, "root", "cron", "/usr/sbin/cron", "/usr/sbin/cron -f"),
		p(1, "root", "rsyslogd", "/usr/sbin/rsyslogd", "/usr/sbin/rsyslogd -n"),
	}
	f.Sockets = []collect.Socket{{Proto: "tcp", State: "LISTEN", LocalAddr: "0.0.0.0", LocalPort: 22, PeerAddr: "0.0.0.0", Procs: []collect.SocketProc{{Name: "sshd", PID: 638}}}}
	user := map[string]string{"nginx": "www-data", "postgres": "postgres", "redis-server": "redis"}[r.proc]
	if user == "" {
		user = "app"
	}
	if r.proc != "sshd" {
		pr := p(1, user, r.proc, "/usr/sbin/"+r.proc, r.proc)
		f.Processes = append(f.Processes, pr)
		if r.port != 0 {
			f.Sockets = append(f.Sockets, collect.Socket{Proto: "tcp", State: "LISTEN", LocalAddr: "0.0.0.0", LocalPort: r.port, PeerAddr: "0.0.0.0", Procs: []collect.SocketProc{{Name: r.proc, PID: pr.PID}}})
		}
	}
	if r.svc != "" {
		f.Units = []collect.Unit{{Name: r.svc + ".service", Path: "/etc/systemd/system/" + r.svc + ".service", ExecStart: "/usr/sbin/" + r.proc}}
	}
	return f
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: seed hosts|story <store>")
		os.Exit(2)
	}
	ctx := context.Background()
	st, err := store.Open(ctx, os.Args[2], "")
	if err != nil {
		fatal(err)
	}
	defer st.Close()
	switch os.Args[1] {
	case "hosts":
		seedHosts(ctx, st)
	case "story":
		seedStory(ctx, st)
	}
}

func seedHosts(ctx context.Context, st *store.Store) {
	var inv []store.InventoryHost
	groups := map[string][]string{}
	ip := 10
	for _, r := range roles {
		for i := 0; i < r.count; i++ {
			name := fmt.Sprintf("%s-%02d", r.prefix, r.first+i)
			ip++
			addr := fmt.Sprintf("10.20.0.%d", ip)
			inv = append(inv, store.InventoryHost{Name: name, Address: addr, User: "ubuntu", Port: 22})
			groups[name] = []string{r.group}
			f := facts(name, r, i)
			for k := 0; k < 2; k++ {
				if _, err := scan.Process(ctx, st, scan.Meta{Target: name, User: "ubuntu", Addr: addr + ":22", StartedAt: time.Now().Add(-time.Duration(40+ip) * time.Minute)}, f, nil); err != nil {
					fatal(err)
				}
			}
			fmt.Println(name)
		}
	}
	if err := st.SaveInventory(ctx, inv, groups); err != nil {
		fatal(err)
	}
	// web-01 and db-01 are the real lab hosts; they join the groups too.
	extra := map[string]string{"Web servers": "web-01", "Databases": "db-01"}
	gs, err := st.Groups(ctx)
	if err != nil {
		fatal(err)
	}
	for _, g := range gs {
		if e := extra[g.Name]; e != "" {
			if err := st.SetGroupMembers(ctx, g.ID, append(g.Members, e)); err != nil {
				fatal(err)
			}
		}
	}
	if _, err := st.CreateSchedule(ctx, store.Schedule{Scope: store.ScopeAll, EveryMinutes: 1440, NextRun: time.Now().Add(20 * time.Hour)}); err != nil {
		fatal(err)
	}
}

func seedStory(ctx context.Context, st *store.Store) {
	incs, _, err := scan.Incidents(ctx, st)
	if err != nil || len(incs) == 0 {
		fatal(fmt.Errorf("no incident (%v)", err))
	}
	inc := incs[0]
	notes := map[string]string{
		"reverse shell":    "A shell on web-01 is wired to a network socket: someone has interactive control of the server.",
		"nginx started sh": "The web server itself started a shell. nginx never does that, so this is a web shell or an exploited app.",
		"4444":             "A listener on port 4444, the usual port for a reverse shell tool.",
		"svc-backup":       "A new local account was created on both hosts, named to look like a backup job.",
		"can log in as":    "A new SSH key was added so the attacker can come back without the web shell. The same key is on both hosts.",
		"cron.d":           "A scheduled job will run again after a reboot or after the process is killed.",
		"systemd service":  "A new service unit is a second way back in.",
	}
	var steps []agent.StoryStep
	for i, e := range inc.Events {
		for k, m := range notes {
			if strings.Contains(e.Title, k) && len(steps) < 8 {
				steps = append(steps, agent.StoryStep{Event: i, Meaning: m})
				break
			}
		}
	}
	s := agent.Story{
		IncidentID: inc.ID,
		Summary:    "Someone got a shell on web-01 through the web server, then made sure they could return: a new account, an SSH key, a scheduled job and a service. The same account and key appeared on db-01 within minutes, so they moved from the web server to the database host.",
		EntryPoint: "The web server on web-01 started a shell, which points to a web shell or an exploited application. The scan cannot show which.",
		Spread:     "The key and the svc-backup account that were added on web-01 were added to db-01 as well.",
		NextSteps: []string{
			"Treat both hosts as compromised and cut the shell: isolate web-01 from the network first.",
			"Find out how the web server was reached: look at the web access log around the first alert.",
			"List what the svc-backup account and the new key have done on db-01.",
		},
		Confidence:  "high",
		Response:    []string{"Isolate web-01, then db-01.", "Save evidence before you change anything.", "Remove the shell, job, service, key and account, then rotate every secret that was on these hosts."},
		ClosingNote: "Web shell on web-01 led to persistence and a pivot to db-01. Both hosts isolated, persistence removed and rebuilt from clean images.",
		Steps:       steps, Unrelated: []int{},
		Model: "AI assistant (Claude)", CreatedAt: time.Now().UTC(),
	}
	data, _ := json.Marshal(s)
	if err := st.SaveIncidentStory(ctx, inc.ID, data); err != nil {
		fatal(err)
	}
	fmt.Println("story saved for", inc.ID)
}

func fatal(err error) { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
