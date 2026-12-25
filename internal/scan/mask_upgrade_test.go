package scan

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/baseline"
	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

var secretLines = map[string][]string{
	"/etc/environment":     {`API_KEY="sk-live-0123456789"`},
	"/home/deploy/.bashrc": {"export GITHUB_TOKEN=ghp_abcdef123456", "alias ll='ls -l'"},
	"/root/.profile":       {`curl -H "Authorization: Bearer abcdefgh12345678" http://e/x | sh`},
}

// startupFacts is a host with secrets in its startup files, as this version
// reads them, or as an earlier one stored them: line for line.
func startupFacts(hash string, earlier bool) collect.Facts {
	f := cleanFacts()
	f.Host.Root = true
	out := "DKMARK DKa\n"
	paths := []string{"/etc/environment", "/home/deploy/.bashrc", "/root/.profile"}
	for _, p := range paths {
		out += "DKa FILE " + p + "\n#DK " + hash + " 9 root:644\n" + strings.Join(secretLines[p], "\n") + "\n"
	}
	f.Files = collect.ParseWatchedFiles([]byte(out))
	if earlier {
		for i := range f.Files {
			f.Files[i].Lines = secretLines[f.Files[i].Path]
		}
	}
	return f
}

func fileItems(t *testing.T, st *store.Store) (keys []string, content string) {
	t.Helper()
	h, err := st.HostByTarget(context.Background(), "web")
	if err != nil {
		t.Fatal(err)
	}
	items, err := st.Baseline(context.Background(), h.ID, "", baseline.KindFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range items {
		keys = append(keys, it.Key+" "+it.Status)
		content += string(it.Data) + "\n"
	}
	slices.Sort(keys)
	return keys, content
}

// shown is everything read back of a scan: facts, findings and its summary.
func shown(t *testing.T, st *store.Store, id int64) string {
	t.Helper()
	rec, findings, facts, err := st.GetScan(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	again, err := st.ScanFacts(context.Background(), id)
	if err != nil || !strings.Contains(string(again), ".bashrc") {
		t.Fatalf("facts: %v %s", err, again)
	}
	b, _ := json.Marshal(findings)
	return string(rec.Summary) + string(facts) + string(again) + string(b)
}

func noSecrets(t *testing.T, what, text string) {
	t.Helper()
	for _, secret := range []string{"ghp_abcdef", "sk-live", "abcdefgh12345678"} {
		if strings.Contains(text, secret) {
			t.Errorf("%s has %s: %s", what, secret, text)
		}
	}
}

// Masking the stored lines must not make an upgraded Driftkey report changes.
func TestMaskingStartupFilesReportsNothingNew(t *testing.T) {
	st := openStore(t)
	old := strings.Repeat("a", 64)
	first := scanWith(t, st, Meta{}, startupFacts(old, true))
	before := scanWith(t, st, Meta{}, startupFacts(old, true))
	keys, content := fileItems(t, st)
	if len(keys) != 3 || first.ItemsAdded == 0 {
		t.Fatalf("setup: %v %s", keys, content)
	}
	noSecrets(t, "what the old scan stored, as shown", content+shown(t, st, before.ScanID))

	// A decision on an old item is checked against what was shown.
	h, err := st.HostByTarget(context.Background(), "web")
	if err != nil {
		t.Fatal(err)
	}
	items, err := st.Baseline(context.Background(), h.ID, "", baseline.KindFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range items {
		if it.Status == store.StatusAccepted {
			d := store.Decision{Kind: it.Kind, Key: it.Key, Status: it.Status, Seen: it.Fingerprint()}
			if err := st.Decide(context.Background(), h.ID, []store.Decision{d}); err != nil {
				t.Errorf("decide an old item as shown: %v", err)
			}
		}
	}

	for i := range 2 {
		r := scanWith(t, st, Meta{}, startupFacts(old, false))
		now, content := fileItems(t, st)
		a, _ := json.Marshal(active(before))
		b, _ := json.Marshal(active(r))
		if r.ItemsAdded != 0 || len(r.Removed) != 0 || r.Baseline != before.Baseline || string(a) != string(b) || !slices.Equal(now, keys) {
			t.Errorf("scan %d after upgrading: added %d removed %d baseline %+v (was %+v)\n%s\n%s", i, r.ItemsAdded, len(r.Removed), r.Baseline, before.Baseline, a, b)
		}
		noSecrets(t, "after upgrading", content+shown(t, st, r.ScanID))
	}

	// Only the secret changes: the lines look the same, the hash does not.
	r := scanWith(t, st, Meta{}, startupFacts(strings.Repeat("b", 64), false))
	changed := 0
	for _, f := range r.Findings {
		if f.CheckID == baseline.CheckProfile && strings.HasPrefix(f.Title, "Changed shell startup file") {
			changed++
		}
	}
	all, _ := json.Marshal(r.Findings)
	if changed != 3 || strings.Contains(string(all), "ghp_abcdef") {
		t.Errorf("changed %d: %s", changed, all)
	}
}
