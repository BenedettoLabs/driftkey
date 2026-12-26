// Command assist measures how an AI model does at hunting for a threat
// report, summing up the briefing and answering questions about a case, on a
// made-up fleet with known answers.
//
//	go run ./lab/assist -out before.json [-model llama3.1:8b] [-set dev|held]
//	go run ./lab/assist -score before.json [-v]
//
// It is not part of make check. A run that was stopped goes on where it was
// when given the same -out. Every raw reply of the model is kept there, so
// results can be scored again and read by a person: a pattern cannot tell
// whether a sentence is true, so read what -v prints. Requests go out one at
// a time.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/scan"
)

// outcome is what one case gave.
type outcome struct {
	Feature string   `json:"feature"`
	Name    string   `json:"name"`
	Held    bool     `json:"held_out,omitempty"`
	Seconds int      `json:"seconds"`
	Raw     []string `json:"raw"`
	// Text is what the person sees of the model's words, Error why there is
	// none. Facts is what Driftkey shows anyway.
	Text     string   `json:"text"`
	Error    string   `json:"error,omitempty"`
	Facts    string   `json:"facts"`
	Warnings []string `json:"warnings,omitempty"`

	Added      []string             `json:"added,omitempty"`
	Indicators []string             `json:"indicators,omitempty"`
	Behaviours []scan.HuntBehaviour `json:"behaviours,omitempty"`
	Sources    []string             `json:"sources,omitempty"`
	Checks     []string             `json:"checks,omitempty"`
}

type results struct {
	Model    string    `json:"model"`
	Outcomes []outcome `json:"outcomes"`
}

// recorder keeps the raw replies.
type recorder struct {
	ai.Provider
	raw    []string
	memory *memory
}

func (r *recorder) Complete(ctx context.Context, req ai.Request) (string, error) {
	ctx, stop := r.memory.watch(ctx)
	s, err := r.Provider.Complete(ctx, req)
	stop()
	if err != nil {
		r.raw = append(r.raw, "ERROR "+err.Error()+"\n"+s)
	} else {
		r.raw = append(r.raw, s)
	}
	return s, err
}

func (r *recorder) ContextLimit() int {
	if l, ok := r.Provider.(interface{ ContextLimit() int }); ok {
		return l.ContextLimit()
	}
	return 0
}

func main() {
	base := flag.String("base-url", "http://127.0.0.1:11434/v1", "an OpenAI-compatible or Ollama address; only made-up data is sent there")
	model := flag.String("model", "llama3.1:8b", "model name")
	keyEnv := flag.String("key-env", "", "environment variable with the API key, if one is needed")
	window := flag.Int("ollama-context", 0, "ask Ollama for a context window of this many tokens instead of Driftkey's own, to use less memory")
	set := flag.String("set", "dev", "dev or held")
	only := flag.String("only", "", "run the cases whose feature/name holds this")
	out := flag.String("out", "", "write the results to this file")
	minFree := flag.Int("min-free", 25, "on a Mac, stop when less than this percentage of memory is free")
	need := flag.Int("need", 20, "percentage of memory that answering takes on top of what is in use; loading the model may take more")
	score := flag.String("score", "", "score this file instead of running")
	verbose := flag.Bool("v", false, "print every text")
	flag.Parse()
	err := func() error {
		if *score != "" {
			data, err := os.ReadFile(*score)
			if err != nil {
				return err
			}
			var r results
			if err := json.Unmarshal(data, &r); err != nil {
				return err
			}
			report(os.Stdout, r, *verbose)
			return nil
		}
		p, err := ai.New(config.AI{Provider: "openai", BaseURL: *base, Model: *model, APIKeyEnv: *keyEnv})
		if err != nil {
			return err
		}
		if *window > 0 {
			p = &local{base: *base, model: *model, window: *window}
		}
		if *set != "dev" && *set != "held" {
			return fmt.Errorf("unknown set %q", *set)
		}
		return run(context.Background(), p, *set == "held", *only, *out, *minFree, *need, *verbose)
	}()
	if err != nil {
		fmt.Fprintln(os.Stderr, "assist:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, p ai.Provider, held bool, only, out string, minFree, need int, verbose bool) error {
	dir, err := os.MkdirTemp("", "driftkey-assist-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	hunts, briefs, asks := devHunts, devBriefs, devAsks
	if held {
		hunts, briefs, asks = heldHunts, heldBriefs, heldAsks
	}
	res := results{Model: p.Name()}
	done := map[string]bool{}
	if data, err := os.ReadFile(out); out != "" && err == nil {
		if err := json.Unmarshal(data, &res); err != nil || res.Model != p.Name() {
			return fmt.Errorf("%s holds something else than results of %s", out, p.Name())
		}
		for _, o := range res.Outcomes {
			done[o.Feature+"/"+o.Name] = true
		}
	}
	mem := &memory{least: 100, minFree: minFree, need: need}
	defer func() { fmt.Fprintf(os.Stderr, "least memory free: %d%%\n", mem.least) }()
	do := func(feature, name string, f func(*recorder, *outcome) error) error {
		if !strings.Contains(feature+"/"+name, only) || done[feature+"/"+name] {
			return nil
		}
		if n, ok := mem.wait(); !ok {
			return fmt.Errorf("stopped before %s/%s: only %d%% of memory is free", feature, name, n)
		}
		rec := &recorder{Provider: p, memory: mem}
		o := outcome{Feature: feature, Name: name, Held: held}
		start := time.Now()
		if err := f(rec, &o); err != nil {
			return fmt.Errorf("%s/%s: %w", feature, name, err)
		}
		if mem.tight {
			return fmt.Errorf("stopped during %s/%s: less than %d%% of memory was free", feature, name, minFree)
		}
		o.Raw, o.Seconds = rec.raw, int(time.Since(start).Seconds())
		res.Outcomes = append(res.Outcomes, o)
		fmt.Fprintf(os.Stderr, "%s/%s %ds\n", feature, name, o.Seconds)
		if out == "" {
			return nil
		}
		data, err := json.MarshalIndent(res, "", " ")
		if err != nil {
			return err
		}
		return os.WriteFile(out, data, 0o600)
	}
	st, err := openStore(dir, "fleet")
	if err != nil {
		return err
	}
	defer st.Close()
	if err := fillFleet(ctx, st, time.Now()); err != nil {
		return err
	}
	incs, _, err := scan.Incidents(ctx, st)
	if err != nil {
		return err
	}
	demoID := ""
	for _, inc := range incs {
		if slices.Contains(inc.Hosts, "web-01") {
			demoID = inc.ID
		}
	}
	for _, c := range hunts {
		if err := do("hunt", c.name, func(p *recorder, o *outcome) error { return o.hunt(ctx, st, p, c) }); err != nil {
			return err
		}
	}
	for _, c := range briefs {
		if err := do("briefing", c.name, func(p *recorder, o *outcome) error { return o.briefing(ctx, dir, p, c) }); err != nil {
			return err
		}
	}
	for _, c := range asks {
		id := ""
		if c.host == "" {
			id = demoID
		}
		if err := do("question", c.name, func(p *recorder, o *outcome) error { return o.ask(ctx, st, p, id, c) }); err != nil {
			return err
		}
	}
	report(os.Stdout, res, verbose)
	return nil
}

// memory watches the free memory while the model works. A model that fills it
// slows down everything else on the computer.
type memory struct {
	minFree, need, least int
	tight                bool
}

// wait gives other work ten minutes to leave enough room for the next answer,
// and says whether it did.
func (m *memory) wait() (int, bool) {
	for i := 0; ; i++ {
		n, ok := freeMemory()
		if !ok || n >= m.minFree+m.need {
			return n, true
		}
		if i == 40 {
			return n, false
		}
		time.Sleep(15 * time.Second)
	}
}

// watch ends the request when two looks in a row find too little memory: the
// estimate dips for a moment when a model is loaded.
func (m *memory) watch(ctx context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		low := 0
		for {
			n, ok := freeMemory()
			if !ok {
				return
			}
			m.least = min(m.least, n)
			if low++; n >= m.minFree {
				low = 0
			}
			if low == 2 {
				m.tight = true
				cancel()
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
			}
		}
	}()
	return ctx, func() { cancel(); <-done }
}

var freeRe = regexp.MustCompile(`free percentage: (\d+)%`)

// freeMemory reads macOS's own estimate.
func freeMemory() (int, bool) {
	path, err := exec.LookPath("memory_pressure")
	if err != nil {
		return 0, false
	}
	data, _ := exec.Command(filepath.Clean(path)).Output()
	m := freeRe.FindSubmatch(data)
	if m == nil {
		return 0, false
	}
	n, err := strconv.Atoi(string(m[1]))
	return n, err == nil
}
