// Package app lets another program run Driftkey: the command line, or the
// dashboard behind a sign-in of its own.
//
// The dashboard served here has no sign-in page. The program that embeds it
// decides who each request is from (Options.Authenticate), serves any pages of
// its own in front of Handler, and listens however it needs to. The page
// script asks GET /api/session for who is signed in; the embedding program
// answers it with a Session.
package app

import (
	"context"
	"errors"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"net/http"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/BenedettoLabs/driftkey/internal/cli"
	"github.com/BenedettoLabs/driftkey/internal/mcpserver"
	"github.com/BenedettoLabs/driftkey/internal/store"
	"github.com/BenedettoLabs/driftkey/internal/ui"
)

// Level is what a person may do. Each includes the ones before it.
type Level = ui.Level

// The levels.
const (
	LevelRead    = ui.LevelRead
	LevelRespond = ui.LevelRespond
	LevelAdmin   = ui.LevelAdmin
)

// Person is who sent a request.
type Person = ui.Person

// CSRFHeader is the header the page script sends a Session's CSRF token in.
const CSRFHeader = "X-Driftkey-CSRF"

// Session is the answer to GET /api/session. Without a signed-in person,
// answer 401 with {"sign_in": "/path"} instead.
type Session struct {
	Name  string `json:"name"`
	Level Level  `json:"level"`
	// CSRF comes back in CSRFHeader with every API request.
	CSRF string `json:"csrf"`
	// SignIn is where to go when the session ends.
	SignIn string `json:"sign_in"`
	// Account, if set, is a page linked under the person's name.
	Account string `json:"account,omitempty"`
	// Notice, if set, is shown under the navigation.
	Notice string `json:"notice,omitempty"`
}

// Main runs the command line and returns its exit code.
func Main() int { return cli.Execute() }

// Version is the Driftkey version built in.
func Version() string { return cli.Version() }

// LocalUser names the operating system user, for work done at a terminal.
func LocalUser() string { return mcpserver.LocalUser() }

// Options configures a Dashboard.
type Options struct {
	// ConfigPath and StorePath are as the --config and --store flags.
	ConfigPath, StorePath string
	// SSHConfigs are extra ssh config files.
	SSHConfigs []string
	// Authenticate says who sent a request. It is required.
	Authenticate func(*http.Request) (Person, bool)
	// Hosts are the Host header values to accept.
	Hosts []string
	// ModelNeedsRespond stops people who may only read from sending
	// questions to the AI model.
	ModelNeedsRespond bool
}

// Dashboard is the dashboard and what it works from.
type Dashboard struct {
	store   *store.Store
	server  *ui.Server
	handler http.Handler
	redact  bool
	save    string
	runner  scan.Runner

	mu         sync.Mutex
	assistants map[Person]http.Handler
}

// Open opens the database and prepares the dashboard.
func Open(ctx context.Context, o Options) (*Dashboard, error) {
	if o.Authenticate == nil || len(o.Hosts) == 0 {
		return nil, errors.New("app: Authenticate and Hosts are required")
	}
	cfg, st, err := cli.OpenStore(ctx, o.ConfigPath, o.StorePath)
	if err != nil {
		return nil, err
	}
	srv, err := ui.New(ui.Options{Config: cfg, Store: st, SSHConfigs: o.SSHConfigs, Version: cli.Version(),
		Authenticate: o.Authenticate, Hosts: o.Hosts, ModelNeedsRespond: o.ModelNeedsRespond})
	if err != nil {
		st.Close()
		return nil, err
	}
	return &Dashboard{store: st, server: srv, handler: srv.Handler("127.0.0.1:0"),
		redact: cfg.AI.Redact, save: cfg.MCP.SaveAnswers,
		runner: scan.SSHRunner(cfg, st, o.SSHConfigs), assistants: map[Person]http.Handler{}}, nil
}

// Handler serves the pages and the API.
func (d *Dashboard) Handler() http.Handler { return d.handler }

// RunSchedules runs scheduled scans until ctx ends.
func (d *Dashboard) RunSchedules(ctx context.Context) { d.server.RunSchedules(ctx) }

// Assistant serves MCP over Streamable HTTP for one person's own assistant.
// It checks nothing: the caller must have established who is asking, on every
// request. Each person gets a handler of their own, so one person's
// connection cannot be continued by another.
func (d *Dashboard) Assistant(p Person) http.Handler {
	d.mu.Lock()
	defer d.mu.Unlock()
	if h := d.assistants[p]; h != nil {
		return h
	}
	s := mcpserver.New(mcpserver.Options{Store: d.store, Version: cli.Version(), Redact: d.redact, SaveAnswers: d.save,
		Who: p.Name, ReadOnly: p.Level < LevelRespond, Outdated: func() bool { return false }})
	// The localhost check is for servers without a sign-in; behind a proxy
	// on the same machine it would refuse the public name.
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s },
		&mcp.StreamableHTTPOptions{DisableLocalhostProtection: true, SessionTimeout: time.Hour})
	d.assistants[p] = h
	return h
}

// Close waits for background work and closes the database.
func (d *Dashboard) Close() error {
	d.server.Close()
	return d.store.Close()
}
