// Package scan runs one Driftkey scan against one host. The CLI and the
// local web UI both call it, so they always behave the same way.
package scan

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/BenedettoLabs/driftkey/internal/baseline"
	"github.com/BenedettoLabs/driftkey/internal/checks"
	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/remedy"
	"github.com/BenedettoLabs/driftkey/internal/store"
	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// Options configures a scan.
type Options struct {
	// SSHConfigs are extra OpenSSH client config files, searched before the
	// ones in the Driftkey config.
	SSHConfigs []string
	// OnNewHostKey is called when a host key is pinned on first contact.
	OnNewHostKey func(host string, key ssh.PublicKey)
	// Approve, when set, decides whether to trust a host key seen for the
	// first time; see transport.SSHOptions.
	Approve func(host string, key ssh.PublicKey) bool
	// Store, when set, keeps the scan and compares it with the host's
	// baseline. Without it the scan only runs the checks.
	Store *store.Store
	// ReviewAll leaves every item of a deep first scan for review.
	ReviewAll bool
}

// Counts summarizes how much was collected.
type Counts struct {
	Processes int `json:"processes"`
	Sockets   int `json:"sockets"`
	Users     int `json:"users"`
	Cron      int `json:"cron"`
	Units     int `json:"units"`
	Keys      int `json:"keys"`
	Files     int `json:"files"`
	Modules   int `json:"modules"`
	SUID      int `json:"suid"`
}

// Result is the outcome of a successful scan. The list fields are never
// null in JSON. A collector that failed is reported in Errors; it does not
// fail the scan.
type Result struct {
	Target      string                `json:"target"`
	Hostname    string                `json:"hostname"`
	Kernel      string                `json:"kernel"`
	Release     string                `json:"release"`
	User        string                `json:"user"`
	Addr        string                `json:"addr"`
	StartedAt   time.Time             `json:"started_at"`
	CollectedAt time.Time             `json:"collected_at"`
	DurationMS  int64                 `json:"duration_ms"`
	NewHostKey  string                `json:"new_host_key,omitempty"`
	Counts      Counts                `json:"counts"`
	Errors      []string              `json:"errors"`
	Findings    []checks.Finding      `json:"findings"`
	Processes   []collect.Process     `json:"processes"`
	Sockets     []collect.Socket      `json:"sockets"`
	Users       []collect.User        `json:"users"`
	Cron        []collect.CronEntry   `json:"cron"`
	Units       []collect.Unit        `json:"units"`
	Keys        []collect.AuthKey     `json:"keys"`
	Files       []collect.WatchedFile `json:"files"`
	Modules     []collect.Module      `json:"modules"`
	SUID        []collect.SUIDFile    `json:"suid"`

	// Set when a store is used. Mode is "deep" for a host's first scan and
	// "normal" once it has a baseline. Findings carry baseline_status;
	// Removed lists accepted items that are gone.
	ScanID       int64           `json:"scan_id,omitempty"`
	Mode         string          `json:"mode,omitempty"`
	Baseline     BaselineCounts  `json:"baseline"`
	ItemsAdded   int             `json:"items_added"`
	AutoAccepted int             `json:"auto_accepted"`
	Removed      []baseline.Item `json:"removed"`
	// Root says whether the scan could read what needs root.
	Root bool `json:"-"`
	// Limited is set when it could not: "no findings" then says little.
	Limited     bool `json:"limited,omitempty"`
	FactsPruned bool `json:"facts_pruned,omitempty"`
	// Fixes holds a response guide per finding, by finding key (or
	// "<check>:<title>" for findings without one).
	Fixes map[string]*remedy.Guide `json:"fixes"`
}

const limited = "This scan had no root access, so it missed most of what other accounts run and many files. " +
	"No findings here does not mean the host is clean. "

const limitedWindows = "This scan had no administrator rights, so it missed most of what other accounts run and many settings. " +
	"No findings here does not mean the host is clean. "

// LimitedNote is shown with every result of a scan without root.
const LimitedNote = limited + "Give the scan user root access with the script from driftkey setup --locked."

// LocalNote is shown with every result of a scan of this computer.
const LocalNote = "Driftkey ran on the computer it checked. An attacker who controls this computer can fool a tool running on it, or change its records, " +
	"more easily than one looking from outside. If you suspect a break-in, also scan it over SSH from another computer."

// LimitedText is LimitedNote with the advice that fits how the host is read.
func LimitedText(target string, windows bool) string {
	switch {
	case windows && transport.IsImported(target):
		return limitedWindows + "Run the collection script in PowerShell opened as administrator and import the new file."
	case windows:
		return limitedWindows + "Log in as an administrator: driftkey setup --windows makes the script that prepares one."
	case transport.IsImported(target):
		return limited + "Run the collection script as root and import the new file."
	case target == transport.LocalName:
		return limited + "Run Driftkey as root, or run sudo -v in the same terminal just before the scan."
	}
	return LimitedNote
}

// fillFixes writes the response guide of every finding.
func (r *Result) fillFixes() {
	r.Fixes = map[string]*remedy.Guide{}
	for _, f := range r.Findings {
		if g := remedy.For(f); g != nil {
			k := f.Key
			if k == "" {
				k = f.CheckID + ":" + f.Title
			}
			r.Fixes[k] = g
		}
	}
}

// NewResult builds a Result from collected facts, normalizing nil lists to
// empty ones.
func NewResult(f collect.Facts, errs []error, findings []checks.Finding) *Result {
	r := &Result{
		Hostname: f.Host.Hostname, Kernel: f.Host.Kernel, Release: f.Host.Release,
		CollectedAt: f.CollectedAt,
		Root:        f.Host.Root,
		Limited:     !f.Host.Root,
		Errors:      []string{},
		Findings:    findings,
		Processes:   f.Processes, Sockets: f.Sockets, Users: f.Users,
		Cron: f.Cron, Units: f.Units, Keys: f.Keys, Files: f.Files, Modules: f.Modules, SUID: f.SUID,
		Counts: Counts{Processes: len(f.Processes), Sockets: len(f.Sockets), Users: len(f.Users),
			Cron: len(f.Cron), Units: len(f.Units), Keys: len(f.Keys), Files: len(f.Files), Modules: len(f.Modules), SUID: len(f.SUID)},
	}
	if f.Windows != nil {
		r.showWindows(f.Windows)
	}
	for _, e := range errs {
		r.Errors = append(r.Errors, e.Error())
	}
	if r.Findings == nil {
		r.Findings = []checks.Finding{}
	}
	if r.Processes == nil {
		r.Processes = []collect.Process{}
	}
	if r.Sockets == nil {
		r.Sockets = []collect.Socket{}
	}
	if r.Users == nil {
		r.Users = []collect.User{}
	}
	if r.Cron == nil {
		r.Cron = []collect.CronEntry{}
	}
	if r.Units == nil {
		r.Units = []collect.Unit{}
	}
	if r.Keys == nil {
		r.Keys = []collect.AuthKey{}
	}
	if r.Files == nil {
		r.Files = []collect.WatchedFile{}
	}
	if r.Modules == nil {
		r.Modules = []collect.Module{}
	}
	if r.SUID == nil {
		r.SUID = []collect.SUIDFile{}
	}
	r.Removed = []baseline.Item{}
	r.fillFixes()
	return r
}

// Run resolves dest (an ssh config alias or user@host[:port]), connects,
// collects facts and runs the checks. Collector failures are recorded in
// Result.Errors; only resolve, connection and auth failures return an error. The scan is bounded by cfg.Scan.Timeout.
func Run(ctx context.Context, cfg *config.Config, dest string, o Options) (*Result, error) {
	ctx, cancel := context.WithTimeout(ctx, cfg.Scan.Timeout)
	defer cancel()

	// Say there is no room before connecting, not after.
	if o.Store != nil {
		if err := o.Store.RoomFor(ctx, dest); err != nil {
			return nil, err
		}
	}

	res := &Result{Target: dest, StartedAt: time.Now()}
	t, target, err := Open(ctx, cfg, o.Store, dest, o.SSHConfigs, transport.SSHOptions{
		Approve: o.Approve,
		OnNewHostKey: func(host string, key ssh.PublicKey) {
			res.NewHostKey = ssh.FingerprintSHA256(key)
			if o.OnNewHostKey != nil {
				o.OnNewHostKey(host, key)
			}
		},
	})
	if err != nil {
		return nil, err
	}
	defer t.Close()

	facts, errs := collect.AllWith(ctx, t, collect.Options{
		SkipProcessMemory: !cfg.Scan.MemoryChecks, SkipSUID: !cfg.Scan.SUIDSearch, SkipPackages: !cfg.Scan.PackageCheck,
	})
	facts = collect.WithoutOwn(facts, t)
	return Process(ctx, o.Store, Meta{
		Target: res.Target, User: target.User, Addr: target.Addr(), NewHostKey: res.NewHostKey, StartedAt: res.StartedAt,
		ReviewAll: o.ReviewAll,
	}, facts, errs)
}

// Open connects to a target the way its name asks for: this computer, or a
// host over SSH. Every scan, follow-up check and connection test comes through
// here. A host imported from a file cannot be opened. The config fills in the
// known hosts file and the use of sudo.
func Open(ctx context.Context, cfg *config.Config, st *store.Store, dest string, sshConfigs []string, opts transport.SSHOptions) (transport.Transport, transport.Target, error) {
	files := append(append([]string{}, sshConfigs...), cfg.SSH.ConfigFiles...)
	switch {
	case transport.IsImported(dest):
		return nil, transport.Target{}, importedError(ctx, st, dest)
	case dest == transport.LocalName:
		if err := localNameFree(ctx, st, files); err != nil {
			return nil, transport.Target{}, err
		}
		t, err := transport.OpenLocal(ctx, cfg.Scan.Sudo)
		return t, transport.LocalTarget(), err
	}
	target, err := Resolve(ctx, st, dest, files)
	if err != nil {
		return nil, target, err
	}
	opts.KnownHosts, opts.Sudo = cfg.SSH.KnownHosts, cfg.Scan.Sudo
	t, err := transport.Dial(ctx, target, opts)
	return t, target, err
}

// localNameFree refuses to guess when an SSH host has the name kept for this
// computer: either choice would scan another machine than somebody meant.
func localNameFree(ctx context.Context, st *store.Store, files []string) error {
	taken := false
	if st != nil {
		var err error
		if _, taken, err = st.InventoryHost(ctx, transport.LocalName); err != nil {
			return err
		}
	}
	hosts, err := transport.ListHosts(files)
	if err != nil {
		return err
	}
	if taken || slices.ContainsFunc(hosts, func(h transport.HostEntry) bool { return h.Alias == transport.LocalName }) {
		return fmt.Errorf("%q is the name Driftkey keeps for the computer it runs on, but one of your SSH hosts has it too; give that host another name, or scan it as user@%[1]s", transport.LocalName)
	}
	return nil
}

// Resolve finds a destination among the hosts added in Driftkey, then in the
// ssh config files.
func Resolve(ctx context.Context, st *store.Store, dest string, configFiles []string) (transport.Target, error) {
	var lookup transport.Lookup
	if st != nil {
		lookup = func(name string) (transport.Spec, bool, error) {
			h, ok, err := st.InventoryHost(ctx, name)
			if err != nil || !ok {
				return transport.Spec{}, false, err
			}
			return transport.Spec{
				HostName: h.Address, Port: strconv.Itoa(h.Port), User: h.User,
				IdentityFile: h.IdentityFile, Jump: h.Jump, Connect: h.Connect,
			}, true, nil
		}
	}
	return transport.ResolveWith(dest, configFiles, lookup)
}
