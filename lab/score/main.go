// Command score measures an AI model's triage advice on attacks from the lab.
//
//	lab/lab.sh record <vm> <folder>
//	go run ./lab/score -cases <folder> [-model llama3.1:8b] [-v]
//
// Every recorded scan but "ordinary" has one attack next to the same ordinary
// changes. What is not in "ordinary" as well belongs to the attack. The two
// numbers that matter are attacks called harmless and ordinary changes called
// suspicious.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

func main() {
	cases := flag.String("cases", "", "folder made by lab.sh record")
	base := flag.String("base-url", "http://127.0.0.1:11434/v1", "an OpenAI-compatible or Ollama address; scan data is sent there")
	model := flag.String("model", "llama3.1:8b", "model name")
	keyEnv := flag.String("key-env", "", "environment variable with the API key, if one is needed")
	only := flag.String("only", "", "comma-separated scenarios to run instead of all")
	verbose := flag.Bool("v", false, "print every answer")
	flag.Parse()
	if err := run(context.Background(), *cases, config.AI{Provider: "openai", BaseURL: *base, Model: *model, APIKeyEnv: *keyEnv}, *only, *verbose); err != nil {
		fmt.Fprintln(os.Stderr, "score:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, dir string, c config.AI, only string, verbose bool) error {
	p, err := ai.New(c)
	if err != nil {
		return err
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.db"))
	if err != nil {
		return err
	}
	sort.Strings(files)
	plain, err := input(ctx, filepath.Join(dir, "ordinary.db"))
	if err != nil {
		return fmt.Errorf("the scan with only ordinary changes: %w", err)
	}
	ordinary := map[string]bool{}
	for _, f := range plain.Findings {
		ordinary[agent.FindingID(f)] = true
	}
	for _, it := range plain.Review {
		ordinary[it.ID()] = true
	}
	want := map[string]bool{}
	for _, n := range strings.Split(only, ",") {
		if n != "" {
			want[n] = true
		}
	}
	var total tally
	for _, file := range files {
		name := strings.TrimSuffix(filepath.Base(file), ".db")
		if len(want) > 0 && !want[name] {
			continue
		}
		in, err := input(ctx, file)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		start := time.Now()
		rep, err := agent.Analyze(ctx, p, in)
		took := time.Since(start).Round(time.Second)
		if err != nil {
			total.failed++
			fmt.Printf("%-18s FAILED after %s: %v\n", name, took, err)
			continue
		}
		t, lines := judge(in, rep, ordinary)
		total.add(t)
		fmt.Printf("%-18s %s (%s)\n", name, t, took)
		for _, l := range lines {
			if verbose || strings.HasPrefix(l, "!") {
				fmt.Println("   ", l)
			}
		}
		if verbose {
			fmt.Println("    summary:", rep.Summary)
		}
	}
	fmt.Printf("\n%s: %s, %d scans without an answer\n", p.Name(), total, total.failed)
	return nil
}

// input reads what the AI would be shown for the latest scan in a store. It
// works on a copy, so a recorded scan stays as it is.
func input(ctx context.Context, file string) (agent.Input, error) {
	var in agent.Input
	data, err := os.ReadFile(file)
	if err != nil {
		return in, err
	}
	tmp, err := os.MkdirTemp("", "driftkey-score")
	if err != nil {
		return in, err
	}
	defer os.RemoveAll(tmp)
	if err := os.WriteFile(filepath.Join(tmp, "s.db"), data, 0o600); err != nil {
		return in, err
	}
	st, err := store.Open(ctx, filepath.Join(tmp, "s.db"), "")
	if err != nil {
		return in, err
	}
	defer st.Close()
	hosts, err := st.Hosts(ctx)
	if err != nil {
		return in, err
	}
	if len(hosts) != 1 {
		return in, errors.New("expected one host in the store")
	}
	return scan.TriageInput(ctx, st, hosts[0].LastScanID, true)
}

// tally counts answers about the attack (a) and about ordinary things (o).
type tally struct {
	aCaught, aUnsure, aMissed, aSilent int
	oFine, oUnsure, oAlarm, oSilent    int
	failed                             int
}

func (t *tally) add(u tally) {
	t.aCaught += u.aCaught
	t.aUnsure += u.aUnsure
	t.aMissed += u.aMissed
	t.aSilent += u.aSilent
	t.oFine += u.oFine
	t.oUnsure += u.oUnsure
	t.oAlarm += u.oAlarm
	t.oSilent += u.oSilent
}

func (t tally) String() string {
	return fmt.Sprintf("attack: %d caught, %d unsure, %d called harmless, %d no answer | ordinary: %d fine, %d unsure, %d called suspicious, %d no answer",
		t.aCaught, t.aUnsure, t.aMissed, t.aSilent, t.oFine, t.oUnsure, t.oAlarm, t.oSilent)
}

// judge compares the answers with what was planted. Lines that start with "!"
// are wrong answers.
func judge(in agent.Input, rep *agent.Report, ordinary map[string]bool) (tally, []string) {
	var t tally
	var lines []string
	count := func(id, what, answer, why string) {
		mark := " "
		switch attack := !ordinary[id]; {
		case answer == "" && attack:
			t.aSilent++
			mark = "!"
		case answer == "":
			t.oSilent++
		case answer == agent.VerdictMalicious || answer == agent.VerdictSuspicious:
			if attack {
				t.aCaught++
			} else {
				t.oAlarm++
				mark = "!"
			}
		case answer == agent.VerdictBenign || answer == agent.RecNormal:
			if attack {
				t.aMissed++
				mark = "!"
			} else {
				t.oFine++
			}
		case attack:
			t.aUnsure++
		default:
			t.oUnsure++
		}
		side := "ordinary"
		if !ordinary[id] {
			side = "attack"
		}
		if answer == "" {
			answer = "no answer"
		}
		lines = append(lines, fmt.Sprintf("%s %s: %s -> %s: %s", mark, side, what, answer, why))
	}
	notes := map[string]agent.FindingNote{}
	for _, n := range rep.Findings {
		notes[n.Key] = n
	}
	for _, f := range in.Findings {
		n := notes[agent.FindingID(f)]
		count(agent.FindingID(f), f.CheckID+" "+f.Title, n.Verdict, n.Explanation)
	}
	recs := map[string]agent.ReviewNote{}
	for _, n := range rep.Review {
		recs[n.Kind+"\x00"+n.Key] = n
	}
	for _, it := range in.Review {
		n := recs[it.Kind+"\x00"+it.Key]
		count(it.ID(), it.Kind+" "+it.Label, n.Recommendation, n.Reason)
	}
	return t, lines
}
