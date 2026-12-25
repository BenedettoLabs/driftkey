// Command ways compares scans of one host made over SSH, on the host itself,
// and from a collected file. lab/lab.sh ways makes them and runs it:
//
//	go run ./lab/ways ssh=<database> local=<database> file=<database>
//
// Each database holds one host. It prints what the others have and the first
// lacks, or the other way around, and exits 1 for a difference that the way of
// looking does not explain.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"sort"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/store"
)

func main() {
	ok, err := run(context.Background(), os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "ways:", err)
	}
	if err != nil || !ok {
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) (bool, error) {
	if len(args) < 2 {
		return false, fmt.Errorf("give at least two name=database arguments")
	}
	same := true
	var first map[string]bool
	var firstName string
	for i, a := range args {
		name, file, _ := strings.Cut(a, "=")
		seen, findings, err := load(ctx, file)
		if err != nil {
			return false, fmt.Errorf("%s: %w", name, err)
		}
		fmt.Printf("%-11s %3d active findings, %4d baseline items\n", name, findings, len(seen)-findings)
		if i == 0 {
			first, firstName = seen, name
			continue
		}
		for _, d := range []struct {
			who        string
			have, lack map[string]bool
		}{{name, seen, first}, {firstName, first, seen}} {
			for _, x := range missing(d.have, d.lack) {
				why := explained(x)
				if why == "" {
					same, why = false, "NOT EXPLAINED"
				}
				fmt.Printf("  only %s: %s (%s)\n", d.who, x, why)
			}
		}
	}
	return same, nil
}

func missing(have, lack map[string]bool) []string {
	var out []string
	for x := range have {
		if !lack[x] {
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}

// explained says why only one way of looking sees something: programs that run
// because a scan over SSH is logged in.
func explained(x string) string {
	exe, ok := strings.CutPrefix(x, "item process_exe ")
	if !ok {
		return ""
	}
	exe, _, _ = strings.Cut(exe, " [")
	switch base := path.Base(exe); {
	case strings.HasPrefix(base, "sudo"):
		return "the scan's own sudo"
	case strings.HasPrefix(base, "sshd"):
		return "the scan's own SSH login"
	}
	return ""
}

// load reads the active findings and baseline items of the only host.
func load(ctx context.Context, file string) (map[string]bool, int, error) {
	st, err := store.Open(ctx, file, "")
	if err != nil {
		return nil, 0, err
	}
	defer st.Close()
	hosts, err := st.Hosts(ctx)
	if err != nil {
		return nil, 0, err
	}
	if len(hosts) != 1 || hosts[0].LastScanID == 0 {
		return nil, 0, fmt.Errorf("want one scanned host, found %d", len(hosts))
	}
	rec, fs, _, err := st.GetScan(ctx, hosts[0].LastScanID)
	if err != nil {
		return nil, 0, err
	}
	for _, e := range rec.Errors {
		fmt.Printf("  a step had a problem: %s\n", e)
	}
	seen := map[string]bool{}
	for _, f := range fs {
		if f.BaselineStatus != store.FindingBaselined {
			seen[fmt.Sprintf("finding %s %s: %s [%s, %s]", f.CheckID, f.Severity, f.Title, f.Key, f.BaselineStatus)] = true
		}
	}
	findings := len(seen)
	items, err := st.Baseline(ctx, hosts[0].ID, "", "")
	if err != nil {
		return nil, 0, err
	}
	for _, it := range items {
		var data map[string]string
		_ = json.Unmarshal(it.Data, &data)
		seen[fmt.Sprintf("item %s %s [%s, %d facts]", it.Kind, it.Key, it.Status, len(data))] = true
	}
	return seen, findings, nil
}
