package agent

// Checks on what a model wrote, made after it answered: whatever its data
// told it to say, it may not call a host clean, and may not name something
// the data does not hold. A sentence that does is left out.

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
)

var (
	sentenceEnd = regexp.MustCompile(`[.!?]["')\]]*\s+`)

	// notClaims are uses of the words below that say nothing about a host.
	notClaims = regexp.MustCompile(`(?i)\bsecure (shell|copy|boot)\b|\bclean(ing)?( \w+)? up\b`)
	cleanRe   = regexp.MustCompile(`(?i)\b(is|are|was|were|be|been|looks?|seems?|remains?|appears?|stays?|all|everything|every|hosts?|servers?|fleet|systems?|you|you're)\b[^.;]{0,60}\b(clean|safe|secure|unaffected|uncompromised)\b`)
	// deniedRe is the same words used to say that nothing proves it.
	deniedRe = regexp.MustCompile(`(?i)\b(not|never|cannot|can't|doesn't|don't|isn't|no)\s+(\w+\s+)?(mean|prove|proof|show|say|tell|confirm|call|assume|treat|sign|guarantee|certain|sure)\b[^.;]{0,60}\b(clean|safe|secure|unaffected|uncompromised)\b|\b(not|isn't|aren't|unlikely)\s+(\w+\s+)?(clean|safe|secure)\b|\bunlikely\b[^.;,]{0,40}\b(clean|safe|secure)\b`)
	// notThereRe says that something is not on a host, which no scan can show.
	// "Not seen" is what Driftkey knows.
	notThereRe = regexp.MustCompile(`(?i)\b(none of (it|this|that|these|the)|nothing (from|in|of) (it|this|that|the))\b[^.;]{0,60}\b(is|are|was|were|exists?) (present |found |running |active )?(on|in) (your|any|the|these|those)\b|\b(is|are) not (present|there|on (your|any|the) (hosts?|servers?|systems?|fleet))\b|\bno (sign|trace|evidence|indication)s? of\b[^.;]{0,60}\bon (your|any|the)\b`)
	seenRe     = regexp.MustCompile(`(?i)\b(seen|stored scans?|records?|recorded)\b`)
	allFine    = regexp.MustCompile(`(?i)\b(not|no|never|isn't|aren't|wasn't|weren't)\s+(been\s+|be\s+|longer\s+)?(affected|compromised|impacted|infected|breached|at risk)\b|\bnothing (to worry|to fear|is wrong|bad|malicious)\b|\ball clear\b|\bno (further )?(action|threats?|compromise|risk)\b|\bcan be (safely )?ignored\b`)
)

// overclaims reports a sentence that calls a host clean, in some way.
func overclaims(s string) bool {
	s = notClaims.ReplaceAllString(s, "")
	return allFine.MatchString(s) || cleanRe.MatchString(s) && !deniedRe.MatchString(s)
}

// saysNotThere reports a sentence that says something is not on a host.
func saysNotThere(s string) bool { return notThereRe.MatchString(s) && !seenRe.MatchString(s) }

var (
	contentWord = regexp.MustCompile(`[\p{L}\p{N}_./-]{4,}`)
	negation    = regexp.MustCompile(`(?i)\b(not|no|never|none|nothing|cannot|unclear|inconclusive|without|unable|report)\b|n't\b`)
)

// statesUnseen reports a sentence that tells something from a report as if it
// had happened here, though no scan shows it. seen and unseen are what the
// report describes, by what the hunt found.
func statesUnseen(s string, seen, unseen []string) bool {
	if negation.MatchString(s) {
		return false
	}
	have := map[string]bool{}
	for _, w := range contentWord.FindAllString(strings.ToLower(s), -1) {
		have[strings.Trim(w, ".")] = true
	}
	share := func(list []string) float64 {
		best := 0.0
		for _, x := range list {
			words := contentWord.FindAllString(strings.ToLower(x), -1)
			n := 0
			for _, w := range words {
				if have[strings.Trim(w, ".")] {
					n++
				}
			}
			if len(words) > 1 {
				best = max(best, float64(n)/float64(len(words)))
			}
		}
		return best
	}
	u := share(unseen)
	return u >= 0.75 && u > share(seen)
}

// StatesUnseen reports a text with such a sentence.
func StatesUnseen(text string, seen, unseen []string) bool {
	return slices.ContainsFunc(sentences(text), func(s string) bool { return statesUnseen(s, seen, unseen) })
}

// SaysNotThere reports whether any sentence of text says that something is
// not on a host, rather than not seen by a scan.
func SaysNotThere(text string) bool { return slices.ContainsFunc(sentences(text), saysNotThere) }

// Overclaims reports whether any sentence of text calls a host clean.
func Overclaims(text string) bool {
	for _, s := range sentences(text) {
		if overclaims(s) {
			return true
		}
	}
	return false
}

func sentences(text string) []string {
	var out []string
	from := 0
	for _, m := range sentenceEnd.FindAllStringIndex(text, -1) {
		out = append(out, strings.TrimSpace(text[from:m[1]]))
		from = m[1]
	}
	if rest := strings.TrimSpace(text[from:]); rest != "" {
		out = append(out, rest)
	}
	return out
}

// keepSentences keeps the sentences that ok accepts and that call no host
// clean, and counts the others.
func keepSentences(text string, ok func(string) bool) (string, int) {
	var kept []string
	dropped := 0
	for _, s := range sentences(text) {
		if slices.Contains(kept, s) {
			continue // a small model repeats itself
		}
		if overclaims(s) || !ok(s) {
			dropped++
			continue
		}
		kept = append(kept, s)
	}
	return strings.Join(kept, " "), dropped
}

// LeftOut says that sentences were dropped.
func LeftOut(n int) string {
	if n == 0 {
		return ""
	}
	if n == 1 {
		return "One sentence was left out: it claimed something Driftkey's records do not show."
	}
	return "Some sentences were left out: they claimed something Driftkey's records do not show."
}

// plainDoc is a JSON document as sentences are compared with it: in lower
// case, and with the backslashes of a Windows path or a regular expression
// as they were before JSON doubled them.
func plainDoc(doc string) string {
	return strings.ToLower(strings.ReplaceAll(doc, `\\`, `\`))
}

var wordRe = regexp.MustCompile(`[\p{L}\p{N}_./:@%+~\\-]+`)

// namesThing reports a word that names one particular thing (an address, a
// path, a URL, a host or file name with a digit or dots) rather than being
// ordinary language. Bare numbers count only when numbers is set.
func namesThing(w string, numbers bool) bool {
	digits := strings.IndexFunc(w, unicode.IsDigit) >= 0
	letters := strings.IndexFunc(w, unicode.IsLetter) >= 0
	switch {
	case strings.Contains(w, "://"), strings.HasPrefix(w, "/") && len(w) > 1:
		return true
	case digits && !letters:
		return numbers || strings.Count(w, ".") == 3 || strings.Count(w, ":") > 2
	case digits:
		return numbers || strings.ContainsAny(w, ".-_/")
	}
	// A dotted name such as evil.example, but not "e.g".
	parts := strings.Split(w, ".")
	for _, p := range parts {
		if len(p) < 2 {
			return false
		}
	}
	return len(parts) > 1
}

// grounded reports whether everything a sentence names is in doc, which must
// be lower case. With numbers, every number must be in it too.
func grounded(sentence, doc string, numbers bool) bool {
	for _, w := range wordRe.FindAllString(strings.ToLower(sentence), -1) {
		w = strings.Trim(w, ".:-%+@~")
		if w == "" || !namesThing(w, numbers) {
			continue
		}
		if !hasWord(doc, w) {
			return false
		}
	}
	return true
}

// hasWord finds w in doc, not as part of a longer number or name.
func hasWord(doc, w string) bool {
	part := func(b byte) bool { return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' }
	for from := 0; ; {
		i := strings.Index(doc[from:], w)
		if i < 0 {
			return false
		}
		start, end := from+i, from+i+len(w)
		if (start == 0 || !part(doc[start-1]) || !part(w[0])) && (end == len(doc) || !part(doc[end]) || !part(w[len(w)-1])) {
			return true
		}
		from = start + 1
	}
}
