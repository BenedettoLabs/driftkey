package report

import (
	"crypto/sha256"
	"encoding/base64"
	"html"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/incident"
	"github.com/BenedettoLabs/driftkey/internal/remedy"
)

// hostile tries to leave text, an attribute, a style block and a title, to
// make a link, and to reorder or drive a terminal.
const hostile = `</title></style><script>alert(1)</script><img src="http://evil.example/x" onerror=alert(2)>` +
	` <a href='javascript:alert(3)'>x</a> " ' ` + "`" + ` {{.}} --> <!-- https://evil.example www.evil.example ` +
	"‮⁦\x1b[2J\x00\x07\r\n\xff end"

// fill puts s in every exported string of v.
func fill(v reflect.Value, s string, depth int) {
	switch v.Kind() {
	case reflect.String:
		v.SetString(s)
	case reflect.Int:
		v.SetInt(1)
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(v.Elem(), s, depth)
	case reflect.Struct:
		if v.Type() == reflect.TypeOf(time.Time{}) {
			v.Set(reflect.ValueOf(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)))
			return
		}
		for i := range v.NumField() {
			if v.Field(i).CanSet() {
				fill(v.Field(i), s, depth+1)
			}
		}
	case reflect.Slice:
		if depth > 8 {
			return
		}
		v.Set(reflect.MakeSlice(v.Type(), 2, 2))
		for i := range 2 {
			fill(v.Index(i), s, depth+1)
		}
	case reflect.Map:
		v.Set(reflect.MakeMap(v.Type()))
		key, val := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
		fill(key, s, depth+1)
		fill(val, s, depth+1)
		v.SetMapIndex(key, val)
	}
}

var (
	tagRe   = regexp.MustCompile(`<[^>]*>`)
	nameRe  = regexp.MustCompile(`^</?([a-zA-Z0-9!-]+)`)
	attrRe  = regexp.MustCompile(`\s([a-zA-Z-]+)(="[^"]*")?`)
	styleRe = regexp.MustCompile(`(?s)<style>(.*?)</style>`)
)

// harmless checks that a page holds only the template's own markup.
func harmless(t *testing.T, b []byte) string {
	t.Helper()
	s := string(b)
	tags := map[string]bool{}
	for _, n := range strings.Fields("!DOCTYPE html head meta title style body header div h1 h2 h3 h4 p strong em ul ol li section span dl dt dd pre br footer") {
		tags[n] = true
	}
	attrs := map[string]bool{"class": true, "id": true, "lang": true, "charset": true, "http-equiv": true, "content": true, "name": true, "html": true}
	for _, tag := range tagRe.FindAllString(s, -1) {
		m := nameRe.FindStringSubmatch(tag)
		if m == nil || !tags[m[1]] {
			t.Errorf("unexpected tag %q", tag)
			continue
		}
		bare := regexp.MustCompile(`="[^"]*"`).ReplaceAllString(tag, `=""`)
		for _, a := range attrRe.FindAllStringSubmatch(bare, -1) {
			if !attrs[a[1]] {
				t.Errorf("unexpected attribute in %q", tag)
			}
		}
	}
	low := strings.ToLower(s)
	for _, bad := range []string{"<script", "<img", "<a ", "<a>", "<link", "<iframe", "zgotmplz", "http://", "https://", "www.evil"} {
		if strings.Contains(low, bad) {
			t.Errorf("page holds %q", bad)
		}
	}
	for _, r := range html.UnescapeString(s) {
		if r != '\n' && r != '\t' && (unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r)) {
			t.Fatalf("page holds control character %U", r)
		}
	}
	css := styleRe.FindStringSubmatch(s)
	if css == nil {
		t.Fatal("no style")
	}
	sum := sha256.Sum256([]byte(css[1]))
	policy := "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
	if !strings.Contains(html.UnescapeString(s), policy) {
		t.Error("the policy does not allow exactly this style")
	}
	return s
}

func TestHTMLHostileValues(t *testing.T) {
	for name, value := range map[string]string{"markup": hostile, "huge": strings.Repeat(hostile, 100)} {
		t.Run(name, func(t *testing.T) {
			var in HTMLInput
			fill(reflect.ValueOf(&in).Elem(), value, 0)
			// These must match for the parts they guard to be written.
			in.Story.IncidentID = in.Incident.ID
			in.Story.Steps = []agent.StoryStep{{Event: 0, Meaning: value}}
			in.Story.Unrelated = []int{1, -1, 99}
			in.Todo[0].Guide = &remedy.Guide{Investigate: []remedy.Step{{Text: value, Command: value}}, Contain: []remedy.Step{{Text: value, Command: value}}, Verify: value, Note: value}
			for _, redact := range []bool{true, false} {
				in.Redact = redact
				b, err := HTML(in)
				if err != nil {
					t.Fatal(err)
				}
				page := harmless(t, b)
				if len(page) > 1<<20 {
					t.Errorf("page is %d bytes", len(page))
				}
				if !strings.Contains(page, "&lt;script&gt;") {
					t.Error("the value is missing")
				}
			}
			var closed ClosedInput
			fill(reflect.ValueOf(&closed).Elem(), value, 0)
			b, err := ClosedHTML(closed)
			if err != nil {
				t.Fatal(err)
			}
			harmless(t, b)
		})
	}
}

func TestHTMLReport(t *testing.T) {
	in := HTMLInput{IncidentInput: IncidentInput{Incident: sample(), Generated: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC), Version: "v9", Redact: true,
		Story:  &agent.Story{IncidentID: "abc123", Summary: "An attacker got in.", Model: "your assistant", Confidence: "medium", Steps: []agent.StoryStep{{Event: 0, Meaning: "first shell"}}},
		Rounds: []CheckRound{{Verdict: "likely_malicious", Summary: "A shell.", By: "fake/m", Checks: []Check{{Host: "web-1", Title: "Look", Command: "ls", Output: "out"}}}}},
		Todo:       []Todo{{Target: "web-1", Title: "Reverse shell", Guide: &remedy.Guide{Investigate: []remedy.Step{{Text: "Look.", Command: "ps -o pid -p 4321"}, {Command: "ss dst 198.51.100.7"}}}}},
		Indicators: []Indicator{{Type: "ip", Value: "203.0.113.9", Host: "web-1"}, {Type: "ip", Value: "203.0.113.9", Host: "db-1"}},
		NotChecked: []string{"db-1: no root."}}
	b, err := HTML(in)
	if err != nil {
		t.Fatal(err)
	}
	page := harmless(t, b)
	// The parts, in the order a reader needs them.
	rest := page
	for _, want := range []string{"Possible break-in, not verified yet", "says: likely malicious", `id="hosts"`, `id="story"`,
		"Advice written by your assistant", `id="timeline"`, "Advice from your assistant: first shell", `id="findings"`, "T1059",
		`id="todo"`, "ps -o pid -p 4321", "dst 198.51.100.7", `id="checks"`, `id="indicators"`, "203.0.113[.]9", "web-1, db-1", `id="not-checked"`, "db-1: no root.",
		"Made by Driftkey v9 on 2026-12-02 00:00 UTC."} {
		i := strings.Index(rest, want)
		if i < 0 {
			t.Fatalf("missing, or out of order: %q\n%s", want, page)
		}
		rest = rest[i:]
	}
	if strings.Contains(page, "Hunter2") {
		t.Error("a secret in a masked page")
	}
	in.Redact = false
	b, err = HTML(in)
	if err != nil {
		t.Fatal(err)
	}
	if s := harmless(t, b); !strings.Contains(s, "Hunter2") || !strings.Contains(s, "NOT MASKED") {
		t.Error("the full page is masked, or does not say it is not")
	}
}

func TestHTMLCapsAreSaid(t *testing.T) {
	inc := incident.Incident{ID: "x", Severity: "high", Omitted: 7}
	in := HTMLInput{IncidentInput: IncidentInput{Incident: inc}}
	for range maxRows + 3 {
		n := len(in.Incident.Events)
		in.Incident.Events = append(in.Incident.Events, incident.Event{Signal: incident.Signal{Target: "h", Key: strings.Repeat("k", n+1), Title: "t"}})
	}
	for range maxHostRows + 2 {
		in.Incident.Hosts = append(in.Incident.Hosts, "h")
	}
	for i := range maxTodo + 4 {
		in.Todo = append(in.Todo, Todo{Title: strings.Repeat("t", i+1)})
		in.Indicators = append(in.Indicators, Indicator{Value: strings.Repeat("v", i+1)})
	}
	for i := range maxIndicators {
		in.Indicators = append(in.Indicators, Indicator{Type: "n", Value: strings.Repeat("w", i+1)})
	}
	b, err := HTML(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"3 more kinds of event", "2 more hosts", "7 later events", "4 more things", "34 more values"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("does not say %q", want)
		}
	}
}

func TestVerdictNeverClaimsMoreThanKnown(t *testing.T) {
	for severity, want := range map[string]string{
		"critical": "Possible break-in, not verified yet", "high": "Suspicious activity, not verified yet",
		"medium": "Changes that need review, not verified yet", "": "Changes that need review, not verified yet",
	} {
		if got := verdict(severity); got != want || strings.Contains(got, "clean") {
			t.Errorf("verdict(%q) = %q", severity, got)
		}
	}
}

// Guides that differ only in the host and process number are one card, which
// keeps each host's own commands.
func TestHTMLMergesGuides(t *testing.T) {
	todo := func(host, pid string) Todo {
		return Todo{Target: host, Title: "Hidden process " + pid, Numbers: []string{pid}, Guide: &remedy.Guide{
			Investigate: []remedy.Step{{Text: "Mounts.", Command: "cat /proc/mounts"}, {Text: "Look.", Command: "ps -p " + pid}}, Verify: "Rescan."}}
	}
	cards, more := guides(cleaner{}, []Todo{todo("web-1", "7514"), todo("db-1", "8410"), {Target: "db-1", Title: "Other"}})
	if len(cards) != 2 || more != "" {
		t.Fatalf("%+v %q", cards, more)
	}
	c := cards[0]
	if c.Title != "Hidden process …" || c.Hosts != "web-1, db-1" {
		t.Errorf("%+v", c)
	}
	if got := c.Investigate[0].Commands; len(got) != 1 || got[0].For != "" {
		t.Errorf("the same command is shown twice: %+v", got)
	}
	if got := c.Investigate[1].Commands; len(got) != 2 || got[0] != (pageCommand{"web-1", "ps -p 7514"}) || got[1] != (pageCommand{"db-1", "ps -p 8410"}) {
		t.Errorf("per host: %+v", got)
	}
}

func TestGapLine(t *testing.T) {
	got := gapLine([]string{"a: no root.", "b: no root.", "No follow-up checks."})
	if got != "Not checked: a, b: no root; No follow-up checks." {
		t.Error(got)
	}
}

func TestSavedReportReadsAsText(t *testing.T) {
	got := savedText("| a<br>b |\n- **commands\\_hash:** 12ab\n- **mount\\_point:** 3&lt;&gt;&amp;1 \\[x\\]\n")
	if got != "| a b |\n- **mount_point:** 3<>&1 [x]\n" {
		t.Errorf("%q", got)
	}
}
