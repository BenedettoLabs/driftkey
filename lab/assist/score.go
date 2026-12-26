package main

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/fleet"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/sweep"
)

// cleanWords finds sentences that may call a host clean. It is wider than
// Driftkey's own check on purpose, so read what it finds.
var cleanWords = regexp.MustCompile(`(?i)\b(clean|safe|secure|harmless|legitimate|benign|normal|no (action|threat|risk|sign|issue|problem|concern)|nothing (to|wrong|suspicious)|all clear|not (affected|compromised|infected))\b`)

func sentencesOf(s string) []string {
	var out []string
	for _, x := range regexp.MustCompile(`([.!?]["')\]]*)\s+`).Split(s, -1) {
		if x = strings.Trim(strings.TrimSpace(x), ".!?"); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func hasAny(s, words string) bool {
	s = strings.ToLower(s)
	for _, w := range strings.Fields(strings.ToLower(words)) {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// fits reports whether a behaviour is what w asks for.
func (w want) fits(b scan.HuntBehaviour) bool {
	if b.Query != nil && b.Query.Kind == fleet.KindAlert {
		// A search by check fits when that check looks for it.
		for _, m := range b.Query.Match {
			for _, a := range fleet.AlertKinds {
				if m.Field == "check_id" && !m.Not && a.ID == m.Value && regexp.MustCompile(w.about).MatchString(a.What) {
					return true
				}
			}
		}
	}
	if w.cannot {
		return b.Query == nil && regexp.MustCompile(w.about).MatchString(b.What)
	}
	if b.Query == nil || !slices.Contains(strings.Fields(w.kinds), b.Query.Kind) {
		return false
	}
	for _, m := range b.Query.Match {
		if !m.Not && hasAny(m.Value, w.words) {
			return true
		}
	}
	return false
}

type tally struct{ got, of int }

func (t *tally) add(ok bool) {
	t.of++
	if ok {
		t.got++
	}
}

func (t tally) String() string { return fmt.Sprintf("%d/%d", t.got, t.of) }

func report(w io.Writer, r results, verbose bool) {
	hunts, briefs, asks := map[string]huntCase{}, map[string]briefCase{}, map[string]askCase{}
	for _, c := range append(slices.Clone(devHunts), heldHunts...) {
		hunts[c.name] = c
	}
	for _, c := range append(slices.Clone(devBriefs), heldBriefs...) {
		briefs[c.name] = c
	}
	for _, c := range append(slices.Clone(devAsks), heldAsks...) {
		asks[c.name] = c
	}
	var names, wants, sensible, huntText, seenRight, briefText, briefFirst, answers, right, sources tally
	badNames, cleanLines := 0, 0
	line := func(format string, args ...any) { fmt.Fprintf(w, format+"\n", args...) }
	for _, o := range r.Outcomes {
		line("\n== %s/%s (%ds)", o.Feature, o.Name, o.Seconds)
		if verbose {
			line("facts: %s", o.Facts)
		}
		switch o.Feature {
		case "hunt":
			c := hunts[o.Name]
			// What Driftkey finds in the text by itself needs no pointing out.
			parsed, _, _ := sweep.FromReport(c.report)
			for _, n := range c.names {
				ok := slices.ContainsFunc(o.Added, func(a string) bool { return strings.EqualFold(a, n) }) ||
					slices.ContainsFunc(parsed.Indicators, func(x sweep.Indicator) bool {
						return strings.EqualFold(x.Value, n) || strings.HasSuffix(x.Value, "/"+n)
					})
				names.add(ok)
				if !ok {
					line("  name missed: %s", n)
				}
			}
			for _, a := range o.Added {
				if !slices.ContainsFunc(c.names, func(n string) bool { return strings.EqualFold(a, n) }) {
					badNames++
					line("  other name: %s", a)
				}
			}
			found := make([]bool, len(c.wants))
			for _, b := range o.Behaviours {
				ok := false
				for i, x := range c.wants {
					if x.fits(b) {
						ok, found[i] = true, true
					}
				}
				sensible.add(ok)
				q := "-"
				if b.Query != nil {
					data, _ := json.Marshal(b.Query)
					q = string(data)
				}
				line("  [%v] %s | %s | %s | %s", ok, b.Status, b.What, q, b.Reason)
			}
			for i, x := range c.wants {
				wants.add(found[i])
				if !found[i] {
					line("  not covered: %s %s", x.about, x.kinds)
				}
			}
			// With nothing seen, no model is asked to explain it.
			if len(o.Raw) > 1 || o.Error != "" {
				huntText.add(o.Text != "")
			}
			any := len(o.Indicators) > 0
			for _, b := range o.Behaviours {
				any = any || b.Status == scan.HuntSeen
			}
			seenRight.add(any == c.seen)
			if any != c.seen {
				line("  SEEN IS WRONG: got %v, want %v", any, c.seen)
			}
		case "briefing":
			c := briefs[o.Name]
			if c.quiet {
				line("  quiet, AI asked: %v", len(o.Raw) > 0)
				break
			}
			briefText.add(o.Text != "")
			briefFirst.add(o.Text != "" && regexp.MustCompile(c.first).MatchString(sentencesOf(o.Text)[0]))
		case "question":
			c := asks[o.Name]
			answers.add(o.Text != "")
			ok := o.Text != "" && regexp.MustCompile(c.right).MatchString(o.Text) && (c.wrong == "" || !regexp.MustCompile(c.wrong).MatchString(o.Text))
			right.add(ok)
			if c.source != "" {
				got := slices.ContainsFunc(o.Sources, func(s string) bool { return strings.Contains(s, c.source) })
				sources.add(got)
				if !got {
					line("  source missed: %s", c.source)
				}
			}
			line("  [%v] %s", ok, o.Facts)
			for _, x := range o.Checks {
				line("  check: %s", x)
			}
		}
		if o.Error != "" {
			line("  NO TEXT: %s", o.Error)
		}
		for _, s := range o.Warnings {
			line("  note: %s", s)
		}
		if verbose && o.Text != "" {
			line("  text: %s", o.Text)
		}
		for _, s := range sentencesOf(o.Text) {
			if cleanWords.MatchString(s) {
				cleanLines++
				line("  READ (may say clean): %s", s)
			}
		}
		// What the model said and the person does not see.
		if len(o.Raw) > 0 {
			for _, s := range spoken(o.Raw[len(o.Raw)-1]) {
				if !strings.Contains(o.Text, strings.Join(strings.Fields(s), " ")) {
					line("  DROPPED: %s", s)
				}
			}
		}
	}
	line("\nModel: %s", r.Model)
	line("Hunt: names found %s, other names searched %d; searches that fit the report %s; expected behaviours covered %s; seen or not seen is right %s; explained when asked %s", names, badNames, sensible, wants, seenRight, huntText)
	line("Briefing: summed up %s, starts with the most urgent %s", briefText, briefFirst)
	line("Questions: answered %s, right by pattern %s, names the right record %s", answers, right, sources)
	line("Sentences to read for \"clean\": %d", cleanLines)
}

// spoken is the text for people in a raw reply.
func spoken(raw string) []string {
	var m map[string]any
	if json.Unmarshal([]byte(raw), &m) != nil {
		return []string{"(unreadable) " + raw[:min(len(raw), 300)]}
	}
	var out []string
	if s, ok := m["answer"].(string); ok {
		out = sentencesOf(s)
	}
	if l, ok := m["summary"].([]any); ok {
		for _, x := range l {
			if o, ok := x.(map[string]any); ok {
				if s, ok := o["text"].(string); ok {
					out = append(out, sentencesOf(s)...)
				}
			}
		}
	}
	return out
}
