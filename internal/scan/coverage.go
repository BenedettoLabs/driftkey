package scan

import (
	"encoding/json"
	"sort"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/baseline"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// A baseline can only tell that something is new if an earlier scan looked
// for that kind of thing. Each scan records the kinds it has covered, so a
// kind Driftkey starts collecting later (or whose collector failed before)
// gets first-scan treatment instead of being reported as all new.

// originalKinds are covered by every scan saved before coverage was recorded.
var originalKinds = []string{
	baseline.KindListener, baseline.KindUser, baseline.KindCron, baseline.KindUnit,
	baseline.KindSSHKey, baseline.KindProcessExe, baseline.KindFinding,
}

// collectorOf names the collector that fills each kind, as in its errors.
var collectorOf = map[string]string{
	baseline.KindListener: "sockets", baseline.KindUser: "users", baseline.KindCron: "cron",
	baseline.KindUnit: "systemd", baseline.KindSSHKey: "authorized_keys", baseline.KindProcessExe: "processes",
	baseline.KindFile: "files", baseline.KindModule: "modules", baseline.KindSUID: "suid",
}

// coveredBefore is what earlier scans of the host looked for, from the last
// scan's summary and the items already in the baseline.
func coveredBefore(last json.RawMessage, base []store.Item) map[string]bool {
	var s summary
	_ = json.Unmarshal(last, &s)
	kinds := s.Covered
	if len(kinds) == 0 && len(base) > 0 {
		kinds = originalKinds
	}
	covered := map[string]bool{}
	for _, k := range kinds {
		covered[k] = true
	}
	for _, it := range base {
		covered[it.Kind] = true
	}
	return covered
}

// coveredNow adds the kinds this scan collected: those whose collector did
// not fail, and any that returned items anyway.
func coveredNow(before map[string]bool, current []baseline.Item, errs []error) []string {
	failed := map[string]bool{}
	for _, err := range errs {
		name, _, _ := strings.Cut(err.Error(), ":")
		failed[name] = true
	}
	all := map[string]bool{baseline.KindFinding: true}
	for k := range before {
		all[k] = true
	}
	for k, c := range collectorOf {
		if !failed[c] {
			all[k] = true
		}
	}
	for _, it := range current {
		all[it.Kind] = true
	}
	out := make([]string, 0, len(all))
	for k := range all {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
