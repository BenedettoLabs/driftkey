package scan

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/baseline"
	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// savedByAnEarlierVersion stores a reviewed baseline as it was before the
// later sources were collected.
func savedByAnEarlierVersion(t *testing.T, st *store.Store, f collect.Facts) {
	t.Helper()
	sum, _ := json.Marshal(summary{Root: true, Covered: []string{"cron", "file", "finding", "listener", "module",
		"process_exe", "sshkey", "suid", "unit", "unit:activation", "unit:dropin", "unit:generator", "unit:userdir", "user"}})
	var ops []store.ItemOp
	for _, it := range baseline.Derive(f, nil) {
		ops = append(ops, store.ItemOp{Op: store.OpInsert, Kind: it.Kind, Key: it.Key, Label: it.Label, Data: mustJSON(it.Data), Status: store.StatusAccepted})
	}
	_, err := st.ApplyScan(context.Background(), store.ScanInput{Target: "web", StartedAt: time.Now()},
		func(json.RawMessage, []store.Item) (store.Plan, error) {
			return store.Plan{Mode: store.ModeDeep, Items: ops, Summary: sum}, nil
		})
	if err != nil {
		t.Fatal(err)
	}
}

const frame = "DKMARK DKa\nDKa FILE "

// The new sources as an ordinary host has them.
func ordinaryNewSources() collect.Facts {
	f := cleanFacts()
	f.Host.Root = true
	f.Cron = append(f.Cron, collect.ParseCron([]byte(frame+"/etc/cron.d/sa\nSHELL=/bin/sh\nPATH=/usr/bin:/bin\nMAILTO=root\n-*/10 * * * * root /usr/lib/sa/sa1 1 1\n~ 4 * * * root /usr/bin/updatedb\n"))...)
	f.SUID = []collect.SUIDFile{{Path: "/run/wrappers/write", Owner: "tty", Mode: "2755"}}
	return f
}

func TestUpgradeOrdinaryHostRaisesNothing(t *testing.T) {
	st := openStore(t)
	savedByAnEarlierVersion(t, st, cleanFacts())
	for i := 0; i < 2; i++ {
		r := scanWith(t, st, Meta{}, ordinaryNewSources())
		if len(r.Findings) != 0 || r.Baseline.Suspicious != 0 {
			t.Fatalf("scan %d: %v %+v", i, active(r), r.Baseline)
		}
	}
}

func TestUpgradeStillRaisesWhatIsRisky(t *testing.T) {
	st := openStore(t)
	savedByAnEarlierVersion(t, st, cleanFacts())
	f := ordinaryNewSources()
	f.Cron = append(f.Cron, collect.ParseCron([]byte(frame+"/etc/cron.d/p\nBASH_ENV=/opt/x\n-1 * * * * root /tmp/.x\nnot a job line\n"))...)
	f.Keys = append(f.Keys, collect.ParseAuthorizedKeys([]byte(frame+"deploy\t/home/deploy/.ssh/authorized_keys\nnot a key\n"))...)
	f.Users = append(f.Users, collect.User{Name: "toor", UID: 0, Shell: "/bin/sh"})
	f.Users = append(f.Users, collect.ParsePasswd([]byte("broken line\n"))...)
	f.SUID = append(f.SUID, collect.SUIDFile{Path: "/etc/rootsh", Owner: "root", Mode: "4755"})

	r := scanWith(t, st, Meta{}, f)
	var got []string
	for _, x := range r.Findings {
		got = append(got, x.CheckID+" "+string(x.Severity)+" "+x.BaselineStatus)
	}
	slices.Sort(got)
	want := []string{"A1 critical suspicious", "A3 high suspicious", "S1 high suspicious", "S1 high suspicious", "S3 high suspicious"}
	if !slices.Equal(got, want) {
		t.Errorf("findings = %v, want %v: %v", got, want, active(r))
	}
	// The unreadable crontab and passwd lines wait for review, as do the
	// three ordinary new items: nothing is accepted without a person.
	if r.AutoAccepted != 0 || r.Baseline.Pending != 5 {
		t.Errorf("auto %d, baseline %+v", r.AutoAccepted, r.Baseline)
	}
}

// What was only cut off by an old size limit is simply new.
func TestUpgradeItemsPastAnOldLimitAreNew(t *testing.T) {
	st := openStore(t)
	savedByAnEarlierVersion(t, st, cleanFacts())
	f := cleanFacts()
	f.Cron = append(f.Cron, collect.CronEntry{Source: "/etc/crontab", User: "root", Schedule: "1 * * * *", Command: "/usr/local/bin/late"})
	got := ids(scanWith(t, st, Meta{}, f).Findings)["S1"]
	if got.Title == "" || got.BaselineStatus != store.FindingSuspect || got.Title[:4] != "New " {
		t.Errorf("finding = %+v", got)
	}
}
