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
	baseline.KindContainer: "kubernetes",
}

// groupCollector names the collector of each group of sources added after
// release. Such a group is covered apart from the rest of its kind.
var groupCollector = map[string]string{
	baseline.KindUnit + ":" + baseline.GroupDropIn:       "systemd",
	baseline.KindUnit + ":" + baseline.GroupActivation:   "systemd",
	baseline.KindUnit + ":" + baseline.GroupUserDir:      "systemd",
	baseline.KindUnit + ":" + baseline.GroupGenerator:    "systemd",
	baseline.KindCron + ":" + baseline.GroupCronVariable: "cron",
	baseline.KindCron + ":" + baseline.GroupUnreadable:   "cron",
	baseline.KindCron + ":" + baseline.GroupCronie:       "cron",
	baseline.KindSSHKey + ":" + baseline.GroupUnreadable: "authorized_keys",
	baseline.KindUser + ":" + baseline.GroupUnreadable:   "users",
	baseline.KindSUID + ":" + baseline.GroupSystemDir:    "suid",
	baseline.KindFile + ":" + baseline.GroupShellMore:    "files",
	baseline.KindFile + ":" + baseline.GroupSSHRC:        "files",
	// A program is only known by its image when the node's files were read.
	baseline.KindProcessExe + ":" + baseline.GroupContainer: "kubernetes",
}

func init() {
	for _, g := range baseline.AutorunGroups {
		groupCollector[baseline.KindFile+":"+g] = "autorun"
	}
	for kind, steps := range baseline.WindowsSteps {
		for _, id := range steps {
			groupCollector[kind+":"+id] = id
		}
	}
	for _, g := range baseline.KubeGroups {
		groupCollector[baseline.KindFile+":"+g] = "kubernetes"
	}
}

// labelCollector names the collector that fills a coverage label.
func labelCollector(label string) string {
	if c, ok := groupCollector[label]; ok {
		return c
	}
	kind, _, _ := strings.Cut(label, ":")
	return collectorOf[kind]
}

// ownCollector reports an item whose collector is not the one of its kind, so
// that it says nothing about the rest of the kind.
func ownCollector(it baseline.Item) bool {
	return labelCollector(coverageLabel(it)) != collectorOf[it.Kind]
}

// coverageLabel is what a scan must have covered before the item can be
// called new: its kind, or "kind:group" for sources added later.
func coverageLabel(it baseline.Item) string {
	if g := baseline.SourceGroup(it); g != "" {
		return it.Kind + ":" + g
	}
	return it.Kind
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
		item := baseline.Item{Kind: it.Kind}
		_ = json.Unmarshal(it.Data, &item.Data)
		if !ownCollector(item) {
			covered[it.Kind] = true
		}
		covered[coverageLabel(item)] = true
	}
	return covered
}

// coveredNow adds the kinds this scan collected: those whose collector did
// not fail, and any that returned items anyway.
func coveredNow(before map[string]bool, current []baseline.Item, errs []error) []string {
	failed := failedCollectors(errs)
	all := map[string]bool{baseline.KindFinding: true}
	for k := range before {
		all[k] = true
	}
	for k, c := range collectorOf {
		if !failed[c] {
			all[k] = true
		}
	}
	for k, c := range groupCollector {
		if !failed[c] {
			all[k] = true
		}
	}
	for _, it := range current {
		if !ownCollector(it) {
			all[it.Kind] = true
		}
		all[coverageLabel(it)] = true
	}
	out := make([]string, 0, len(all))
	for k := range all {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
