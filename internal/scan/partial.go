package scan

// A scan that could not read everything cannot show that something is gone,
// or that something it now sees for the first time is new.

import (
	"slices"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/baseline"
	"github.com/BenedettoLabs/driftkey/internal/checks"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// scanView is what a scan was able to see.
type scanView struct {
	failed     map[string]bool // collectors that reported an error
	lostRoot   bool            // no root now, though an earlier scan had it
	unfinished map[string]bool // coverage labels never yet read completely
	installs   *baseline.Installs
	hives      map[string]bool // the accounts whose settings a Windows host had loaded
}

// sortsOnly is the collector that finds which package a change came with. A
// scan without it has still seen everything.
const sortsOnly = "owners"

func failedCollectors(errs []error) map[string]bool {
	failed := map[string]bool{}
	for _, err := range errs {
		name, _, _ := strings.Cut(err.Error(), ":")
		if name != sortsOnly {
			failed[name] = true
		}
	}
	return failed
}

// findingNeeds names the collectors each check reads.
var findingNeeds = map[string][]string{
	"P1": {"processes"}, "P2": {"processes"}, "P3": {"processes"}, "P4": {"processes"},
	"P5": {"processes", "sockets"},
	"P6": {"processes", "process_memory"}, "P7": {"processes", "process_memory"}, "P8": {"processes", "process_memory"},
	"P9": {"hidden_processes"}, "P10": {"processes", "packet_sockets"}, "P11": {"processes", "process_memory"},
	"S5": {"files"}, "A3": {"suid"}, "S8": {"packages"}, "S9": {"stray_programs"}, "S10": {"immutable"}, "S11": {"module_view"}, "L1": {"logins"}, "L2": {"tracks"}, "L3": {"tracks"},
	"K1": {"processes", "kubernetes"}, "K4": {"processes", "sockets", "kubernetes"}, "K5": {"kubernetes"},
	"W1": {"win-processes", "win-programs"}, "W2": {"win-processes"}, "W3": {"win-processes"}, "W4": {"win-processes"},
	"W5": {"win-wmi"}, "W6": {"win-tasks"}, "W7": {"win-services", "win-programs"}, "W8": {"win-autoruns", "win-startup"}, "W9": {"win-autoruns"},
	"W10": {"win-protection"}, "W11": {"win-cleared"}, "W12": {"win-logons", "win-sshlog"}, "W13": {"win-drivers"}, "W14": {"win-processes", "win-sockets"},
}

// readableWithoutRoot are the kinds any account can read in full.
var readableWithoutRoot = map[string]bool{baseline.KindUser: true, baseline.KindModule: true}

// cannotTell reports that not seeing the item in this scan does not show it
// is gone.
func (v scanView) cannotTell(it baseline.Item) bool {
	if v.lostRoot && !readableWithoutRoot[it.Kind] {
		return true
	}
	if h := it.Data["hive"]; h != "" && !v.hives[h] {
		return true // that person is not logged on
	}
	if it.Kind != baseline.KindFinding {
		return v.failed[labelCollector(coverageLabel(it))]
	}
	needs, known := findingNeeds[it.Data["check_id"]]
	if !known {
		return len(v.failed) > 0
	}
	return slices.ContainsFunc(needs, func(c string) bool { return v.failed[c] })
}

// namedIn holds what hiddenName looks up in a baseline. A host can list a great
// many programs, so they are not compared one by one.
func namedIn(base map[string]baseline.Item) map[string]bool {
	out := map[string]bool{}
	for _, b := range base {
		if b.Kind == baseline.KindProcessExe && b.Data["image"] != "" || b.Kind == baseline.KindListener && b.Data["process"] != "" {
			out[nameless(b)] = true
		}
	}
	return out
}

// nameless is a program without its image, or a listener without its program.
func nameless(it baseline.Item) string {
	if it.Kind == baseline.KindProcessExe {
		return it.Kind + "\x00" + it.Data["exe"]
	}
	return it.Kind + "\x00" + it.Data["proto"] + "\x00" + it.Data["addr"] + "\x00" + it.Data["port"]
}

// hiddenName reports a container's program without its image, and a listener whose program this partial scan could not
// name, on a port the baseline already has with a name. It is the same port
// seen with less, not a new one.
func (v scanView) hiddenName(it baseline.Item, named map[string]bool) bool {
	// A container's program whose image could not be read this time, or whose
	// pod ended between two steps while the same program is known in a pod.
	if it.Kind == baseline.KindProcessExe && it.Data["image"] == "?" {
		return v.failed["kubernetes"] || named[nameless(it)]
	}
	if it.Kind != baseline.KindListener || it.Data["process"] != "" || !v.cannotTell(it) {
		return false
	}
	return named[nameless(it)]
}

// onlyLost reports a change that is nothing but values going missing.
func onlyLost(old, cur baseline.Item) bool {
	for k, v := range cur.Data {
		if v != "" && v != old.Data[k] {
			return false
		}
	}
	return true
}

// unfinishedNow lists the labels that are covered but have not been read
// completely by any scan so far.
func unfinishedNow(v scanView, before map[string]bool, now []string) []string {
	var out []string
	for _, label := range now {
		if v.failed[labelCollector(label)] && (v.unfinished[label] || !before[label]) {
			out = append(out, label)
		}
	}
	return out
}

// seenAfterPartial rewords the drift finding of an item found where no
// earlier scan could read everything.
func seenAfterPartial(f *checks.Finding) {
	f.Title = "Found after an incomplete look: " + strings.TrimPrefix(f.Title, "New ")
	f.Detail += " Earlier scans could not read everything here, so Driftkey cannot say when this appeared."
}

// awaitingDecision reports items a person has not decided on yet.
func awaitingDecision(base []store.Item) bool {
	return slices.ContainsFunc(base, func(b store.Item) bool {
		return b.Status == store.StatusPending || b.Status == store.StatusSuspicious && b.DecidedAt.IsZero()
	})
}
