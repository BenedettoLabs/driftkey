package fleet

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// Every check in the README's list can be searched for by a model, and no
// other.
func TestAlertKindsAreComplete(t *testing.T) {
	data, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	documented := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^\| ([A-Z]\d+) \| T\d`).FindAllStringSubmatch(string(data), -1) {
		documented[m[1]] = true
	}
	listed := map[string]bool{}
	for _, a := range AlertKinds {
		if !documented[a.ID] || listed[a.ID] || strings.ContainsAny(a.What, ";\n") {
			t.Errorf("%s: not in the README, twice, or badly worded", a.ID)
		}
		listed[a.ID] = true
	}
	for id := range documented {
		if !listed[id] {
			t.Errorf("%s is missing", id)
		}
	}
}

// A program that a service starts before or after its main command, or from a
// drop-in file, is found by exec_start.
func TestUnitCommands(t *testing.T) {
	r := Row{Kind: "unit", Host: "a", Data: map[string]string{"exec_start": "/usr/sbin/cron -f", "commands": "ExecStart=/usr/sbin/cron -f; ExecStartPost=/usr/local/lib/.x -d"}}
	for value, want := range map[string]bool{"/usr/local/lib/.x": true, "/usr/sbin/cron": true, "/usr/local/lib/.y": false} {
		q := &Query{Match: []Match{{Field: "exec_start", Op: "prefix", Value: value}}}
		if q.matches(r, nil) != want {
			t.Errorf("%s: %v", value, !want)
		}
	}
}
