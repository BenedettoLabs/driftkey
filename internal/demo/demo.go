// Package demo fills a database with a recorded break-in on two servers, so
// people can try Driftkey without a server of their own.
//
// The recordings in data are real scans of two test machines, before and after
// a staged attack that only used harmless stand-ins. Names and addresses were
// changed. The findings are not recorded: Driftkey's checks make them from the
// facts each time.
package demo

import (
	"bytes"
	"compress/gzip"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
	"github.com/BenedettoLabs/driftkey/internal/transport"
)

//go:embed data/*.json.gz
var data embed.FS

// Hosts are the servers of the demo, the one that was broken into first.
var Hosts = []string{"web-01", "db-01"}

var addrs = map[string]string{"web-01": "10.0.0.11:22", "db-01": "10.0.0.12:22"}

// Note is shown on every page of the demo.
const Note = "This is a demo: two recorded test servers, one staged break-in. Nothing here is a real server. What you change is gone when you stop it."

var errNoServer = errors.New("this is the demo, so there is no real server to connect to; stop it and run `driftkey ui` to scan your own")

// Fill records both servers as they were yesterday, accepts that as normal,
// adds the scan after the break-in, and an assistant's explanation of it.
func Fill(ctx context.Context, st *store.Store, now time.Time) error {
	for _, h := range Hosts {
		if err := add(ctx, st, h, "clean", now.Add(-26*time.Hour)); err != nil {
			return err
		}
		if _, err := scan.AcceptLatest(ctx, st, h); err != nil {
			return err
		}
	}
	for i, h := range Hosts {
		if err := add(ctx, st, h, "attacked", now.Add(time.Duration(i-6)*time.Minute)); err != nil {
			return err
		}
	}
	return tell(ctx, st, now)
}

func add(ctx context.Context, st *store.Store, host, state string, at time.Time) error {
	_, err := process(ctx, st, host, state, at)
	return err
}

func process(ctx context.Context, st *store.Store, host, state string, at time.Time) (*scan.Result, error) {
	f, err := load(host, state, at)
	if err != nil {
		return nil, err
	}
	return scan.Process(ctx, st, scan.Meta{Target: host, User: "driftkey", Addr: addrs[host], StartedAt: at}, f, nil)
}

var stamp = regexp.MustCompile(`"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z"`)

// load reads a recording and moves its times, so that it was made at at.
func load(host, state string, at time.Time) (collect.Facts, error) {
	var f collect.Facts
	b, err := data.ReadFile("data/" + host + "-" + state + ".json.gz")
	if err != nil {
		return f, err
	}
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return f, err
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		return f, err
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return f, fmt.Errorf("demo recording: %w", err)
	}
	move := at.UTC().Sub(f.CollectedAt)
	raw = stamp.ReplaceAllFunc(raw, func(s []byte) []byte {
		t, err := time.Parse(`"`+time.RFC3339Nano+`"`, string(s))
		if err != nil || t.Year() < 2000 {
			return s
		}
		return []byte(t.Add(move).Format(`"` + time.RFC3339Nano + `"`))
	})
	f = collect.Facts{}
	return f, json.Unmarshal(raw, &f)
}

// Scan stands in for a scan over SSH: it reads the recording again.
func Scan(ctx context.Context, _ *config.Config, host string, o scan.Options) (*scan.Result, error) {
	if !slices.Contains(Hosts, host) {
		return nil, errNoServer
	}
	return process(ctx, o.Store, host, "attacked", time.Now())
}

// FollowUp stands in for the runner of follow-up checks.
func FollowUp(_ context.Context, _ string, cmds []transport.Command) ([]transport.Result, []error) {
	errs := make([]error, len(cmds))
	for i := range errs {
		errs[i] = errNoServer
	}
	return make([]transport.Result, len(cmds)), errs
}
