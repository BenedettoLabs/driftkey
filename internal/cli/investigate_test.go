package cli

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
	"github.com/BenedettoLabs/driftkey/internal/transport"
)

func TestInvestigateCLI(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "dk.db"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	f := collect.Facts{Host: collect.Host{Hostname: "web", Kernel: "Linux"}}
	if _, err := scan.Process(ctx, st, scan.Meta{Target: "web", StartedAt: time.Now().Add(-time.Hour)}, f, nil); err != nil {
		t.Fatal(err)
	}
	f.Users = []collect.User{{Name: "backdoor", UID: 1001, Shell: "/bin/bash", Home: "/home/backdoor"}}
	if _, err := scan.Process(ctx, st, scan.Meta{Target: "web", StartedAt: time.Now()}, f, nil); err != nil {
		t.Fatal(err)
	}
	var ran []string
	run := func(_ context.Context, host string, cmds []transport.Command) ([]transport.Result, []error) {
		res := make([]transport.Result, len(cmds))
		for i, c := range cmds {
			ran = append(ran, c.ID())
			res[i].Stdout = []byte("result \x1b[31mline")
		}
		return res, make([]error, len(cmds))
	}
	var out bytes.Buffer
	err = runInvestigate(ctx, st, config.Default(), nil, run, "web", investigateOpts{}, strings.NewReader("2\n"), &out)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(ran) != "[followup-user_logins]" || !strings.Contains(out.String(), "result [31mline") || !strings.Contains(out.String(), "Saved as investigation") {
		t.Errorf("ran %v\n%s", ran, out.String())
	}
	ran = nil
	if err := runInvestigate(ctx, st, config.Default(), nil, run, "web", investigateOpts{}, strings.NewReader("n\n"), &out); err != nil || ran != nil {
		t.Errorf("declined: %v %v", err, ran)
	}
	if err := runInvestigate(ctx, st, config.Default(), nil, run, "web", investigateOpts{}, strings.NewReader("7\n"), &out); err == nil {
		t.Error("a bad pick was accepted")
	}
}

func TestParsePicks(t *testing.T) {
	for in, want := range map[string]string{"a": "[0 1 2]", "": "[]", "n": "[]", "3, 1 3": "[2 0]"} {
		got, err := parsePicks(in, 3)
		if err != nil || fmt.Sprint(got) != want {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
	for _, bad := range []string{"0", "4", "x"} {
		if _, err := parsePicks(bad, 3); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
