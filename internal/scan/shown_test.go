package scan

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/incident"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

func shownNow(t *testing.T, st *store.Store) (Shown, map[string]string) {
	t.Helper()
	prints, err := ItemPrints(context.Background(), st)
	if err != nil {
		t.Fatal(err)
	}
	return ShownOf(onlyIncident(t, st), prints), prints
}

// What joins an incident after it was shown, also past the display limit, is
// not accepted by closing it.
func TestFalseAlarmOnlyCoversWhatWasShown(t *testing.T) {
	ctx := context.Background()
	for name, keys := range map[string][]string{"few": {"SHA256:one"}, "past the limit": manyKeys()} {
		t.Run(name, func(t *testing.T) {
			st := openStore(t)
			inc := keyIncident(t, st, false, keys...)
			shown, _ := shownNow(t, st)
			if (shown.Rest != "") != (inc.Omitted > 0) {
				t.Fatalf("rest %q with %d omitted", shown.Rest, inc.Omitted)
			}
			keyScan(t, st, "b", time.Now(), append([]string{"SHA256:late"}, keys...)...)
			_, prints := shownNow(t, st)
			err := CloseFalseAlarm(ctx, st, onlyIncident(t, st), shown, prints, "", "test", false)
			if !errors.As(err, new(ErrNotShown)) {
				t.Fatalf("closed over a key nobody was shown: %v", err)
			}
			shown, prints = shownNow(t, st)
			if err := CloseFalseAlarm(ctx, st, onlyIncident(t, st), shown, prints, "", "test", false); err != nil {
				t.Fatal(err)
			}
			if incs, _, _ := Incidents(ctx, st); len(incs) != 0 {
				t.Errorf("%d still open", len(incs))
			}
		})
	}
}

// One line of the timeline is accepted on all of its hosts or on none.
func TestNormalIsAllOrNothing(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	inc := keyIncident(t, st, false, "SHA256:one")
	shown, _ := shownNow(t, st)
	var row []incident.Event
	for _, e := range inc.Events {
		if e.Title == inc.Events[0].Title {
			row = append(row, e)
		}
	}
	if len(row) != 2 {
		t.Fatalf("%d hosts", len(row))
	}
	seen := map[string]string{StepID(row[0]): shown.Items[StepID(row[0])], StepID(row[1]): "as it was before"}
	if err := Normal(ctx, st, row, seen); !errors.As(err, new(store.ErrItemChanged)) {
		t.Fatalf("got %v", err)
	}
	if after, _ := shownNow(t, st); after.Items[StepID(row[0])] != shown.Items[StepID(row[0])] {
		t.Error("the first host was accepted by a refused decision")
	}
	// The same item twice, as when a detection and a change are about it.
	if err := Normal(ctx, st, append(row, row...), shown.Items); err != nil {
		t.Fatal(err)
	}
}
