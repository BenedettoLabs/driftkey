// Package checks runs deterministic detections over collected facts.
//
// Checks are pure functions of collect.Facts: no network, no clock, no
// randomness. Facts come from a possibly compromised host, so checks treat
// every value as untrusted text and never act on it.
package checks

import (
	"sort"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

// Severity ranks a finding.
type Severity string

// Severities, lowest to highest.
const (
	Info     Severity = "info"
	Low      Severity = "low"
	Medium   Severity = "medium"
	High     Severity = "high"
	Critical Severity = "critical"
)

// Rank orders severities; unknown values rank below Info.
func (s Severity) Rank() int {
	switch s {
	case Info:
		return 1
	case Low:
		return 2
	case Medium:
		return 3
	case High:
		return 4
	case Critical:
		return 5
	}
	return 0
}

// Finding is one thing a check wants a human to look at.
type Finding struct {
	CheckID   string   `json:"check_id"`
	Technique string   `json:"technique"` // MITRE ATT&CK ID
	Severity  Severity `json:"severity"`
	Title     string   `json:"title"`  // one line, plain English
	Detail    string   `json:"detail"` // why this matters, for beginners
	// Evidence holds the facts behind the finding (pid, exe, cmdline, ...).
	Evidence map[string]string `json:"evidence"`
	// Key is a stable identity without pids, such as "P1:/tmp/.x", so a
	// baseline can recognize the same finding on a later scan.
	Key string `json:"key"`
	// BaselineStatus is set when a scan is stored: "new" (not yet decided),
	// "suspicious" (the analyst marked it) or "baselined" (known and
	// accepted). It is empty for scans without a store.
	BaselineStatus string `json:"baseline_status,omitempty"`
}

// Check is one detection.
type Check interface {
	ID() string
	Technique() string
	Run(f collect.Facts) []Finding
}

// All returns every check of a Linux host, in ID order.
func All() []Check {
	return []Check{guessedLogin{}, loggingOff{}, erasedLogins{}, deletedExe{}, hiddenLocation{}, suspiciousParent{}, fakeKernelThread{}, reverseShell{}, tracedProcess{}, oddLibrary{}, procPreload{}, hiddenProc{}, packetSocket{}, injectedCode{}, preload{}, changedProgram{}, strayProgram{}, lockedFiles{}, hiddenModule{}, riskySUID{}, podOnHost{}, openKubelet{}, openCredentials{}}
}

// Windows returns the checks of a Windows host, which has none of the lists
// that the others read.
func Windows() []Check {
	return []Check{winPlace{}, winName{}, winServer{}, winPowerShell{}, winWMI{}, winTask{}, winService{}, winStart{}, winHook{},
		winDefender{}, winCleared{}, winGuessed{}, winDriver{}, winRemote{}}
}

// RunAll runs every check and returns the findings, highest severity first,
// then by check ID, key and pid so the order is stable.
func RunAll(f collect.Facts) []Finding {
	var out []Finding
	list := All()
	if f.Windows != nil {
		list = Windows()
	}
	for _, c := range list {
		out = append(out, c.Run(f)...)
	}
	for i := range out {
		inTitle(&out[i])
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if ra, rb := a.Severity.Rank(), b.Severity.Rank(); ra != rb {
			return ra > rb
		}
		if a.CheckID != b.CheckID {
			return a.CheckID < b.CheckID
		}
		if a.Key != b.Key {
			return a.Key < b.Key
		}
		return a.Evidence["pid"] < b.Evidence["pid"]
	})
	return out
}
