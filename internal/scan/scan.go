// Package scan runs one Driftkey scan against one host. The CLI and the
// local web UI both call it, so they always behave the same way.
package scan

import (
	"context"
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

// LimitedNote is shown with every result of a scan without root.
const LimitedNote = "This scan had no root access, so it missed most of what other accounts run and many files. " +
	"No findings here does not mean the host is clean. Give the scan user root access with the script from driftkey setup --locked."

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

	files := append(append([]string{}, o.SSHConfigs...), cfg.SSH.ConfigFiles...)
	target, err := Resolve(ctx, o.Store, dest, files)
	if err != nil {
		return nil, err
	}

	// Say there is no room before connecting, not after.
	if o.Store != nil {
		if err := o.Store.RoomFor(ctx, dest); err != nil {
			return nil, err
		}
	}

	res := &Result{Target: dest, User: target.User, Addr: target.Addr(), StartedAt: time.Now()}
	t, err := transport.DialSSH(ctx, target, transport.SSHOptions{
		KnownHosts: cfg.SSH.KnownHosts,
		Sudo:       cfg.Scan.Sudo,
		Approve:    o.Approve,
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
	return Process(ctx, o.Store, Meta{
		Target: res.Target, User: res.User, Addr: res.Addr, NewHostKey: res.NewHostKey, StartedAt: res.StartedAt,
		ReviewAll: o.ReviewAll,
	}, facts, errs)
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
				IdentityFile: h.IdentityFile, Jump: h.Jump,
			}, true, nil
		}
	}
	return transport.ResolveWith(dest, configFiles, lookup)
}
