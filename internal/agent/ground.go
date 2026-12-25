package agent

// Checks on what a model wrote, made after it answered: whatever its data
// told it to say, it may not call a host clean, and may not name something
// the data does not hold. A sentence that does is left out.

import (
	"regexp"
	"strings"
	"unicode"
)

var (
	sentenceEnd = regexp.MustCompile(`[.!?]["')\]]*\s+`)

	// notClaims are uses of the words below that say nothing about a host.
	notClaims = regexp.MustCompile(`(?i)\bsecure (shell|copy|boot)\b|\bclean(ing)?( \w+)? up\b`)
	cleanRe   = regexp.MustCompile(`(?i)\b(is|are|was|were|be|been|looks?|seems?|remains?|appears?|stays?|all|everything|every|hosts?|servers?|fleet|systems?|you|you're)\b[^.;]{0,60}\b(clean|safe|secure|unaffected|uncompromised)\b`)
	// deniedRe is the same words used to say that nothing proves it.
	deniedRe = regexp.MustCompile(`(?i)\b(not|never|cannot|can't|doesn't|don't|isn't|no)\s+(\w+\s+)?(mean|prove|proof|show|say|tell|confirm|call|assume|treat|sign|guarantee|certain|sure)\b[^.;]{0,60}\b(clean|safe|secure|unaffected|uncompromised)\b|\b(not|isn't|aren't)\s+(\w+\s+)?(clean|safe|secure)\b`)
	allFine  = regexp.MustCompile(`(?i)\b(not|no|never|isn't|aren't|wasn't|weren't)\s+(been\s+|be\s+|longer\s+)?(affected|compromised|impacted|infected|breached|at risk)\b|\bnothing (to worry|to fear|is wrong|bad|malicious)\b|\ball clear\b|\bno (further )?(action|threats?|compromise|risk)\b|\bcan be (safely )?ignored\b`)
)

// overclaims reports a sentence that calls a host clean, in some way.
func overclaims(s string) bool {
	s = notClaims.ReplaceAllString(s, "")
	return allFine.MatchString(s) || cleanRe.MatchString(s) && !deniedRe.MatchString(s)
}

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

// mentions reports whether a sentence names a host. Case is ignored.
func mentions(sentence, host string) bool {
	return host != "" && hasWord(strings.ToLower(sentence), strings.ToLower(host))
}
