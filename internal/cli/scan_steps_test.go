package cli

import (
	"context"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/checks"
	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/scan"
)

// The Settings page overrides the config file, and a flag overrides both.
func TestScanStepSettings(t *testing.T) {
	g := testGlobals(t)
	cfg, err := g.load()
	if err != nil {
		t.Fatal(err)
	}
	st, err := openStoreKeeping(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]string{scan.SettingMemoryChecks: "off", scan.SettingSUIDSearch: "off", scan.SettingPackageCheck: "on"} {
		if err := st.SetSetting(context.Background(), name, v); err != nil {
			t.Fatal(err)
		}
	}
	st.Close()
	for _, c := range []struct {
		args                   []string
		memory, suid, packages bool
	}{
		{nil, false, false, true},
		{[]string{"--no-packages"}, false, false, false},
		{[]string{"--no-suid=false", "--no-memory"}, false, true, true},
	} {
		var got config.Scan
		run := func(ctx context.Context, cfg *config.Config, dest string, o scan.Options) (*scan.Result, error) {
			got = cfg.Scan
			return fakeScan(map[string][]checks.Finding{"web": nil})(ctx, cfg, dest, o)
		}
		if _, _, err := runScanCmd(t, g, run, append([]string{"web", "--no-ai"}, c.args...)...); err != nil {
			t.Fatal(err)
		}
		if got.MemoryChecks != c.memory || got.SUIDSearch != c.suid || got.PackageCheck != c.packages {
			t.Errorf("%v: %+v", c.args, got)
		}
	}
}
